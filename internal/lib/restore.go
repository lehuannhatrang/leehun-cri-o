package lib

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	metadata "github.com/checkpoint-restore/checkpointctl/lib"
	"github.com/checkpoint-restore/go-criu/v7/stats"
	rspec "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/opencontainers/runtime-tools/generate"
	"github.com/sirupsen/logrus"
	"go.podman.io/common/pkg/crutils"
	"go.podman.io/storage/pkg/archive"

	"github.com/cri-o/cri-o/internal/annotations"
	"github.com/cri-o/cri-o/internal/lib/sandbox"
	"github.com/cri-o/cri-o/internal/log"
	"github.com/cri-o/cri-o/internal/oci"
	libconfig "github.com/cri-o/cri-o/pkg/config"
	"tags.cncf.io/container-device-interface/pkg/cdi"
)

// criuDeviceRestorerScript is the path to the CRIU action script that
// remounts devices into the container after a CRIU restore.
// This is set at build time via -ldflags to match the install PREFIX.
// Defaults to /usr/libexec/crio/criu-device-restorer.sh for production builds.
var criuDeviceRestorerScript = "/usr/libexec/crio/criu-device-restorer.sh"

const (

	// deviceMappingFile is the name of the JSON file written into the CRIU
	// image directory containing host-to-container device mappings.
	deviceMappingFile = "device-mapping.json"

	// criuConfigFile is the name of the CRIU configuration file CRI-O writes
	// for a restored container. It lives in the container directory rather
	// than in the checkpoint directory because the org.criu.config annotation
	// pointing at it survives the restore: the OCI runtime hands the same
	// file to CRIU again when the container is checkpointed, and a dangling
	// path there makes the runtime silently drop the node's own CRIU
	// configuration. See buildCheckpointCRIUConfig.
	criuConfigFile = "criu.conf"

	// hamiDRALabel is the pod label that marks a pod as managed by the
	// HAMi DRA driver. When set to "true", HAMi creates one per-allocation
	// directory under one of the configured HAMi vGPU mount prefixes (see
	// RuntimeConfig.HAMiVGPUMountPrefixes) and bind-mounts it into the
	// container; the directory name embeds a value (container UUID or
	// ResourceClaim UID) that changes each time the pod/claim is
	// (re)created, so during checkpoint/restore we must remap the original
	// path via CRIU's ext-mount-map.
	hamiDRALabel = "hami.io/dra"

	// hamiSharedCacheEnv is the variable libvgpu reads the path of its shared
	// accounting region from.
	hamiSharedCacheEnv = "CUDA_DEVICE_MEMORY_SHARED_CACHE"

	// nvidiaVisibleDevicesEnv selects the GPUs of a container by name for the
	// NVIDIA container runtime, either as CDI names or as plain UUIDs/indices.
	nvidiaVisibleDevicesEnv = "NVIDIA_VISIBLE_DEVICES"
)

// ContainerRestore restores a checkpointed container.
func (c *ContainerServer) ContainerRestore(
	ctx context.Context,
	config *metadata.ContainerConfig,
	opts *ContainerCheckpointOptions,
) (string, error) {
	var ctr *oci.Container

	var err error

	ctr, err = c.LookupContainer(ctx, config.ID)
	if err != nil {
		return "", fmt.Errorf("failed to find container %s: %w", config.ID, err)
	}

	cStatus := ctr.State()
	if cStatus.Status == oci.ContainerStateRunning {
		return "", fmt.Errorf("cannot restore running container %s", ctr.ID())
	}

	// Get config.json
	// This file is generated twice by earlier code. Once in BundlePath() and
	// once in Dir(). This code takes the version from Dir(), modifies it and
	// overwrites both versions (Dir() and BundlePath())
	ctrSpec, err := generate.NewFromFile(filepath.Join(ctr.Dir(), "config.json"))
	if err != nil {
		return "", err
	}
	// During checkpointing the container is unmounted. This mounts the container again.
	mountPoint, err := c.StorageImageServer().GetStore().Mount(ctr.ID(), ctrSpec.Config.Linux.MountLabel)
	if err != nil {
		log.Debugf(ctx, "Failed to mount container %q: %v", ctr.ID(), err)

		return "", err
	}

	log.Debugf(ctx, "Container mountpoint %v", mountPoint)
	log.Debugf(ctx, "Sandbox %v", ctr.Sandbox())
	log.Debugf(ctx, "Specgen.Config.Annotations[io.kubernetes.cri-o.SandboxID] %v", ctrSpec.Config.Annotations["io.kubernetes.cri-o.SandboxID"])

	sb, err := c.LookupSandbox(ctr.Sandbox())
	if err != nil {
		return "", err
	}

	// hamiCheckpointDests captures the paths the HAMi vGPU directories were
	// mounted at inside the checkpointed container. CRIU restores every mount
	// at the path recorded in the checkpoint, so these are the mountpoints the
	// restored container ends up with, while HAMi hands this pod a freshly
	// allocated, differently named host directory to back them with.
	var hamiCheckpointDests []string

	// hamiCheckpointSharedCache is the HAMi shared-region path the checkpointed
	// processes carry in their environment. The restored processes keep using
	// it, so exec'ed processes have to be pointed at the very same file.
	var hamiCheckpointSharedCache string

	// hamiVGPUPrefixes is the operator-configurable set of directory prefixes
	// under which HAMi creates the per-allocation directories that must be
	// remapped on restore.
	hamiVGPUPrefixes := c.hamiVGPUMountPrefixes()

	// Decided once, before the checkpoint is unpacked: reading spec.dump is
	// only worth it for a container HAMi hands a vGPU directory to, or one
	// whose HAMi-core shared region (volcano-vgpu-device-plugin keeps it below
	// a fixed mountpoint) or GPUs must be carried over.
	hamiRestore := isHAMiPod(sb) || specHasHAMiVGPUMount(&ctrSpec, hamiVGPUPrefixes) ||
		specEnvValue(&ctrSpec, hamiSharedCacheEnv) != ""
	needDumpSpec := hamiRestore || specRequestsGPUs(&ctrSpec)

	// checkpointedDevices are the CDI-managed device nodes the checkpointed
	// container had in its spec. Those the restored container is not given
	// again are removed from it after the restore.
	var checkpointedDevices []string

	if ctr.RestoreArchivePath() != "" || ctr.RestoreStorageImageID() != nil {
		if ctr.RestoreStorageImageID() != nil {
			log.Debugf(ctx, "Restoring from %v", ctr.RestoreStorageImageID())
			// This is not out-of-process, but it is at least out of the CRI-O codebase; containers/storage uses raw strings.
			imageMountPoint, err := c.StorageImageServer().GetStore().MountImage(ctr.RestoreStorageImageID().IDStringForOutOfProcessConsumptionOnly(), nil, "")
			if err != nil {
				return "", err
			}

			logrus.Debugf("Checkpoint image mounted at %v", imageMountPoint)

			defer func() {
				// This is not out-of-process, but it is at least out of the CRI-O codebase; containers/storage uses raw strings.
				_, err := c.StorageImageServer().GetStore().UnmountImage(ctr.RestoreStorageImageID().IDStringForOutOfProcessConsumptionOnly(), true)
				if err != nil {
					log.Errorf(ctx, "Failed to unmount checkpoint image: %q", err)
				}
			}()

			// Import all checkpoint files except ConfigDumpFile and SpecDumpFile. We
			// generate new container config files to enable to specifying a new
			// container name.
			checkpoint := []string{
				"artifacts",
				metadata.CheckpointDirectory,
				metadata.DevShmCheckpointTar,
				metadata.RootFsDiffTar,
				metadata.DeletedFilesFile,
				metadata.PodOptionsFile,
				metadata.PodDumpFile,
				stats.StatsDump,
				"bind.mounts",
				annotations.LogPath,
			}
			for _, name := range checkpoint {
				src := filepath.Join(imageMountPoint, name)
				dst := filepath.Join(ctr.Dir(), name)

				if err := archive.NewDefaultArchiver().CopyWithTar(src, dst); err != nil {
					logrus.Debugf("Can't import '%s' from checkpoint image", name)
				}
			}

			// Pick up the HAMi vGPU mountpoints before we drop access to
			// the checkpoint image.
			if needDumpSpec {
				if dumpSpec := readCheckpointSpecFromImage(ctx, imageMountPoint); dumpSpec != nil {
					hamiCheckpointDests = extractHAMiVGPUDestinations(dumpSpec, hamiVGPUPrefixes)
					hamiCheckpointSharedCache = extractHAMiSharedCache(dumpSpec)
					checkpointedDevices = cdiManagedDevicePaths(dumpSpec.Linux)
				}
			}
		} else {
			if err := crutils.CRImportCheckpointWithoutConfig(ctr.Dir(), ctr.RestoreArchivePath()); err != nil {
				return "", err
			}

			if needDumpSpec {
				if dumpSpec := readCheckpointSpecFromArchive(ctx, ctr.RestoreArchivePath()); dumpSpec != nil {
					hamiCheckpointDests = extractHAMiVGPUDestinations(dumpSpec, hamiVGPUPrefixes)
					hamiCheckpointSharedCache = extractHAMiSharedCache(dumpSpec)
					checkpointedDevices = cdiManagedDevicePaths(dumpSpec.Linux)
				}
			}
		}

		if err := c.restoreFileSystemChanges(ctr, mountPoint); err != nil {
			return "", err
		}

		_, err = os.Stat(filepath.Join(ctr.Dir(), annotations.LogPath))
		if err == nil {
			src, err := os.Open(filepath.Join(ctr.Dir(), annotations.LogPath))
			if err != nil {
				return "", fmt.Errorf("error opening log file %q: %w", annotations.LogPath, err)
			}

			defer src.Close()

			destLogPath := ctrSpec.Config.Annotations[annotations.LogPath]

			destLog, err := os.Create(destLogPath)
			if err != nil {
				return "", fmt.Errorf("error opening log file %q: %w", destLogPath, err)
			}

			defer destLog.Close()

			_, err = io.Copy(destLog, src)
			if err != nil {
				return "", fmt.Errorf("copying log file to %q failed: %w", destLogPath, err)
			}
		}

		_, err = os.Stat(filepath.Join(ctr.Dir(), "bind.mounts"))
		if err == nil {
			// If the file does not exist we assume it is an older checkpoint archive
			// without this type of file and we just ignore it. Possible failures are
			// caught in the next block.
			var externalBindMounts []ExternalBindMount

			_, err := metadata.ReadJSONFile(&externalBindMounts, ctr.Dir(), "bind.mounts")
			if err != nil {
				return "", err
			}

			for _, e := range externalBindMounts {
				if func() bool {
					for _, m := range ctrSpec.Config.Mounts {
						if (m.Destination == e.Destination) && (m.Source != e.Source) {
							// If the source differs this means that the external mount
							// source has already been fixed up earlier by the restore
							// code and no need to deal with it here.
							// Good example is the /etc/resolv.conf bind mount is now
							// pointing to the new /etc/resolv.conf of the new pod.
							return true
						}
					}

					return false
				}() {
					continue
				}

				_, err = os.Lstat(e.Source)
				if err != nil {
					// Even if this looks suspicious it is was CRI-O does during
					// container create. For each missing bind mount source CRI-O
					// creates a directory. For restore that is problematic as
					// CRIU will fail to bind mount a directory on a file.
					// Therefore during restore CRI-O does not create a directory
					// for each missing bind mount source. We track external bind
					// mounts in the checkpoint archive and can now recreate missing
					// files or directories.
					// This is especially useful if restoring a Kubernetes container
					// outside of Kubernetes.
					if e.FileType == "directory" {
						if err := os.MkdirAll(e.Source, os.FileMode(e.Permissions)); err != nil {
							return "", fmt.Errorf(
								"failed to recreate directory %q for container %s: %w",
								e.Source,
								ctr.ID(),
								err,
							)
						}
					} else {
						if err := os.MkdirAll(filepath.Dir(e.Source), 0o700); err != nil {
							return "", err
						}

						source, err := os.OpenFile(
							e.Source,
							os.O_RDONLY|os.O_CREATE,
							os.FileMode(e.Permissions),
						)
						if err != nil {
							return "", fmt.Errorf(
								"failed to recreate file %q for container %s: %w",
								e.Source,
								ctr.ID(),
								err,
							)
						}

						source.Close()
					}

					log.Debugf(ctx, "Created missing external bind mount %q %q\n", e.FileType, e.Source)
				}
			}
		}

		for _, m := range ctrSpec.Config.Mounts {
			// This checks if all bind mount sources exist.
			// We cannot create missing bind mount sources automatically
			// as the source and destination need to be of the same type.
			// CRIU will fail restoring if the external bind mount source
			// is a directory but the internal destination is a file.
			// As destinations can be in nested bind mounts, which are only
			// correctly setup by runc/crun during container restore, we
			// cannot figure out the file type of the destination.
			// At this point we will fail and tell the user to create
			// the missing bind mount source file/directory.
			// With the code to create directories or files as necessary
			// this should not happen anymore. Still keeping the code
			// for backwards compatibility.
			if m.Type != bindMount {
				continue
			}

			_, err := os.Lstat(m.Source)
			if err != nil {
				return "", fmt.Errorf(
					"the bind mount source %s is missing. %s",
					m.Source,
					"Please create the corresponding file or directory",
				)
			}
		}
	}

	// We need to adapt the to be restored container to the sandbox created for this container.

	// The container will be restored in another sandbox. Adapt to
	// namespaces of the new sandbox
	for i, n := range ctrSpec.Config.Linux.Namespaces {
		if n.Path == "" {
			// The namespace in the original container did not point to
			// an existing interface. Leave it as it is.
			// CRIU will restore the namespace
			continue
		}

		for _, np := range sb.NamespacePaths() {
			if string(np.Type()) == string(n.Type) {
				ctrSpec.Config.Linux.Namespaces[i].Path = np.Path()

				break
			}
		}
	}

	// Update Sandbox Name
	ctrSpec.AddAnnotation(annotations.SandboxName, sb.Name())
	// Update Sandbox ID
	ctrSpec.AddAnnotation(annotations.SandboxID, ctr.Sandbox())

	mData := fmt.Sprintf(
		"k8s_%s_%s_%s_%s0",
		ctr.Name(),
		sb.KubeName(),
		sb.Namespace(),
		sb.Metadata().GetUid(),
	)
	ctrSpec.AddAnnotation(annotations.Name, mData)

	ctr.SetSandbox(ctr.Sandbox())

	// nvidia-container-runtime intercepts "runc create" but not "runc restore",
	// so GPU CDI state (devices, cgroup rules, hooks) must be injected here.
	injectCDIDevicesForRestore(ctx, &ctrSpec, c.restoreGPUCDIKinds())

	// CDI hands the container the vGPU directory HAMi allocated for this pod,
	// but CRIU brings the mount back at the path the checkpoint recorded. Move
	// the spec onto that path, keeping the new host directory as its source, so
	// the runtime, CRIU and the restored processes all agree on one mountpoint.
	hamiMounts := alignHAMiVGPUMounts(ctx, &ctrSpec, hamiCheckpointDests, hamiVGPUPrefixes)
	rewriteHAMiVGPUEnv(&ctrSpec, hamiMounts)
	restoreHAMiSharedCacheEnv(ctx, &ctrSpec, hamiCheckpointSharedCache)

	// GPUs handed over by a runtime hook are bind mounts CRIU replays from
	// the checkpoint, outside config.json. Point them at the GPUs injected
	// above, and at this node, before CRIU reads the mount image.
	devices := gpuRestoreDevices{CheckpointedSpec: checkpointedDevices}

	if _, err := os.Stat(ctr.CheckpointPath()); err == nil {
		rewrite, err := rewriteCheckpointGPUMounts(ctx, ctr.CheckpointPath(),
			newGPURestoreTarget(ctx, specDevicePaths(&ctrSpec), specDeviceMinors(&ctrSpec)), c.mountSourceRemapper)
		if err != nil {
			return "", fmt.Errorf("failed to adapt the checkpointed GPU mounts: %w", err)
		}

		devices.CheckpointedBound = rewrite.CheckpointedDevices
		devices.Bound = rewrite.BoundDevices
		devices.AutodetectedMounts = rewrite.Autodetected
	}

	// Generate device mapping metadata and CRIU config for the action script.
	// This must happen before saving config.json so the annotation is included.
	deviceMappingPath, criuConfigPath, err := writeDeviceRestoreMetadata(ctx, ctr, &ctrSpec, hamiMounts, devices)
	if err != nil {
		return "", fmt.Errorf("failed to write device restore metadata: %w", err)
	}

	saveOptions := generate.ExportOptions{}
	if err := ctrSpec.SaveToFile(filepath.Join(ctr.Dir(), "config.json"), saveOptions); err != nil {
		return "", err
	}

	if err := ctrSpec.SaveToFile(filepath.Join(ctr.BundlePath(), "config.json"), saveOptions); err != nil {
		return "", err
	}

	// Exec'ed processes take their environment from the in-memory spec, which
	// still holds the one built for a fresh start. Keep it in line with the
	// config.json the restored container runs with, or the HAMi remapping
	// above never reaches them.
	syncExecEnv(ctr, &ctrSpec)

	restoreErr := c.runtime.RestoreContainer(
		ctx,
		ctr,
		sb.CgroupParent(),
		sb.MountLabel(),
	)

	// Clean up device mapping and CRIU config files regardless of success/failure.
	cleanupDeviceRestoreMetadata(ctx, deviceMappingPath, criuConfigPath, devices.AutodetectedMounts)

	if err := os.Remove(filepath.Join(ctr.CheckpointPath(), deviceRemovalFile)); err != nil && !os.IsNotExist(err) {
		log.Warnf(ctx, "Failed to clean up %s: %v", deviceRemovalFile, err)
	}

	if restoreErr != nil {
		return "", fmt.Errorf("failed to restore container %s: %w", ctr.ID(), restoreErr)
	}

	if err := c.ContainerStateToDisk(ctx, ctr); err != nil {
		log.Warnf(ctx, "Unable to write containers %s state to disk: %v", ctr.ID(), err)
	}

	if !opts.Keep {
		// Delete all checkpoint related files. At this point, in theory, all files
		// should exist. Still ignoring errors for now as the container should be
		// restored and running. Not erroring out just because some cleanup operation
		// failed. Starting with the checkpoint directory
		err = os.RemoveAll(ctr.CheckpointPath())
		if err != nil {
			log.Debugf(ctx, "Non-fatal: removal of checkpoint directory (%s) failed: %v", ctr.CheckpointPath(), err)
		}

		cleanup := [...]string{
			metadata.RestoreLogFile,
			metadata.DumpLogFile,
			stats.StatsDump,
			stats.StatsRestore,
			metadata.NetworkStatusFile,
			metadata.RootFsDiffTar,
			metadata.DeletedFilesFile,
		}
		for _, del := range cleanup {
			var file string
			if del == metadata.RestoreLogFile || del == stats.StatsRestore {
				// Checkpointing uses runc and it is possible to tell runc
				// the location of the log file using '--work-path'.
				// Restore goes through conmon and conmon does (not yet?)
				// expose runc's '--work-path' which means that temporary
				// restore files are put into BundlePath().
				file = filepath.Join(ctr.BundlePath(), del)
			} else {
				file = filepath.Join(ctr.Dir(), del)
			}

			err = os.Remove(file)
			if err != nil {
				log.Debugf(ctx, "Non-fatal: removal of checkpoint file (%s) failed: %v", file, err)
			}
		}
	}

	return ctr.ID(), nil
}

func (c *ContainerServer) restoreFileSystemChanges(ctr *oci.Container, mountPoint string) error {
	if err := crutils.CRApplyRootFsDiffTar(ctr.Dir(), mountPoint); err != nil {
		return err
	}

	if err := crutils.CRRemoveDeletedFiles(ctr.ID(), ctr.Dir(), mountPoint); err != nil {
		return err
	}

	return nil
}

// deviceMapping represents a single host-to-container device mapping entry
// written to the device-mapping.json file for the CRIU action script.
type deviceMapping struct {
	// HostPath is the device path on the host (e.g., /dev/nvidia0).
	HostPath string `json:"host_path"`
	// ContainerPath is the expected device path inside the container.
	ContainerPath string `json:"container_path"`
	// Type is the device type (e.g., "c" for char, "b" for block).
	Type string `json:"type"`
	// Major is the device major number on the host.
	Major int64 `json:"major"`
	// Minor is the device minor number on the host.
	Minor int64 `json:"minor"`
	// FileMode is the device file permissions (e.g., 0666).
	FileMode os.FileMode `json:"file_mode,omitempty"`
}

// buildDeviceExtMountMapLines returns one "ext-mount-map <path>:<path>" line
// per device in mappings.
//
// A checkpoint taken from a container that was itself restored by a CRI-O
// build whose action script bind-mounted every device onto itself carries one
// extra mount entry per device under /dev. CRIU records those as external
// mounts keyed by the device path and refuses to restore them without a
// mapping, failing with "No mapping for <id>:<path> mountpoint". Mapping each
// device path onto itself lets those checkpoints restore; CRIU ignores
// ext-mount-map entries that the checkpoint does not reference, so the lines
// are harmless for checkpoints that never carried the extra mounts.
func buildDeviceExtMountMapLines(mappings []deviceMapping) string {
	var (
		b    strings.Builder
		seen = make(map[string]bool)
	)

	for _, m := range mappings {
		if m.ContainerPath == "" || m.HostPath == "" || seen[m.ContainerPath] {
			continue
		}

		seen[m.ContainerPath] = true

		fmt.Fprintf(&b, "ext-mount-map %s:%s\n", m.ContainerPath, m.HostPath)
	}

	return b.String()
}

// injectCDIDevicesForRestore merges the CDI devices named by
// NVIDIA_VISIBLE_DEVICES (and CDI annotations) into the OCI spec via
// cdi.InjectDevices.
//
// NVIDIA_VISIBLE_DEVICES may name CDI devices directly
// ("k8s.device-plugin.nvidia.com/gpu=GPU-..."), as KAI scheduler and the NVIDIA
// device plugin in CDI mode do, or carry plain names ("GPU-<uuid>", "0"), as
// device plugins using the environment variable strategy do (for example
// volcano-vgpu-device-plugin). Plain names are resolved against gpuKinds, the
// first kind that knows a name winning; "all", "none", "void" and an empty
// value select nothing here, since a CUDA base image sets "all" for containers
// that hold no GPU at all.
//
// The CDI spec of a GPU sets NVIDIA_VISIBLE_DEVICES itself (to "void"); the
// allocation's own value is put back afterwards so the variable keeps naming
// the GPUs this container holds.
func injectCDIDevicesForRestore(ctx context.Context, ctrSpec *generate.Generator, gpuKinds []string) {
	if ctrSpec.Config.Process == nil {
		return
	}

	visible := specEnvValue(ctrSpec, nvidiaVisibleDevicesEnv)

	var (
		cdiNames []string
		plain    []string
	)

	for _, dev := range gpuNamesOf(visible) {
		// CDI qualified name: <vendor>/<class>=<name>
		if idx := strings.LastIndex(dev, "="); idx != -1 && strings.Contains(dev[:idx], "/") {
			cdiNames = append(cdiNames, dev)
		} else {
			plain = append(plain, dev)
		}
	}

	// Also check CDI device annotations (older DRA drivers use these)
	if annots := ctrSpec.Config.Annotations; annots != nil {
		_, annotated, err := cdi.ParseAnnotations(annots)
		if err == nil {
			cdiNames = append(cdiNames, annotated...)
		}
	}

	if len(cdiNames) == 0 && len(plain) == 0 {
		return
	}

	if err := cdi.Refresh(); err != nil {
		log.Warnf(ctx, "CDI registry refresh had errors: %v", err)
	}

	for _, name := range plain {
		if qualified := resolvePlainGPUName(cdi.GetDefaultCache(), name, gpuKinds); qualified != "" {
			cdiNames = append(cdiNames, qualified)
		} else {
			log.Warnf(ctx, "GPU %q from %s is not a device of any CDI kind in %v; it is not injected on restore",
				name, nvidiaVisibleDevicesEnv, gpuKinds)
		}
	}

	if len(cdiNames) == 0 {
		return
	}

	// Deduplicate
	seen := make(map[string]bool)
	var unique []string
	for _, name := range cdiNames {
		if !seen[name] {
			seen[name] = true
			unique = append(unique, name)
		}
	}
	cdiNames = unique

	unresolved, err := cdi.InjectDevices(ctrSpec.Config, cdiNames...)
	if err != nil {
		log.Warnf(ctx, "CDI device injection for restore failed: %v (unresolved: %v)", err, unresolved)
		return
	}

	if len(plain) > 0 && specEnvValue(ctrSpec, nvidiaVisibleDevicesEnv) != visible {
		setSpecEnv(ctrSpec, nvidiaVisibleDevicesEnv, visible)
	}

	log.Infof(ctx, "CDI devices injected for restore: %v", cdiNames)
}

// gpuNamesOf splits an NVIDIA_VISIBLE_DEVICES value into device names. Values
// that do not select specific devices yield none.
func gpuNamesOf(value string) []string {
	switch strings.TrimSpace(value) {
	case "", "void", "none", "all":
		return nil
	}

	var names []string

	for _, dev := range strings.Split(value, ",") {
		if dev = strings.TrimSpace(dev); dev != "" {
			names = append(names, dev)
		}
	}

	return names
}

// cdiDeviceLookup is the part of the CDI cache resolvePlainGPUName needs.
type cdiDeviceLookup interface {
	GetDevice(name string) *cdi.Device
}

// resolvePlainGPUName returns the qualified CDI name of the first kind in kinds
// that has a device called name, or an empty string.
func resolvePlainGPUName(cache cdiDeviceLookup, name string, kinds []string) string {
	for _, kind := range kinds {
		qualified := kind + "=" + name
		if cache.GetDevice(qualified) != nil {
			return qualified
		}
	}

	return ""
}

// specRequestsGPUs reports whether the restored spec is given GPUs, either as
// CDI-managed device nodes already (DRA, CDI devices of the create request) or
// by name in NVIDIA_VISIBLE_DEVICES.
func specRequestsGPUs(ctrSpec *generate.Generator) bool {
	if ctrSpec == nil || ctrSpec.Config == nil {
		return false
	}

	if len(cdiManagedDevicePaths(ctrSpec.Config.Linux)) > 0 {
		return true
	}

	return len(gpuNamesOf(specEnvValue(ctrSpec, nvidiaVisibleDevicesEnv))) > 0
}

// cdiManagedDevicePaths returns the CDI-managed device nodes of a spec.
func cdiManagedDevicePaths(l *rspec.Linux) []string {
	if l == nil {
		return nil
	}

	var paths []string

	for _, d := range l.Devices {
		if IsCDIManagedDevicePath(d.Path) {
			paths = append(paths, d.Path)
		}
	}

	return paths
}

// specDevicePaths returns the device node paths of the spec.
func specDevicePaths(ctrSpec *generate.Generator) []string {
	if ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Linux == nil {
		return nil
	}

	paths := make([]string, 0, len(ctrSpec.Config.Linux.Devices))
	for _, d := range ctrSpec.Config.Linux.Devices {
		paths = append(paths, d.Path)
	}

	return paths
}

// specDeviceMinors maps the device node paths of the spec to their minor
// numbers.
func specDeviceMinors(ctrSpec *generate.Generator) map[string]int64 {
	minors := make(map[string]int64)

	if ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Linux == nil {
		return minors
	}

	for _, d := range ctrSpec.Config.Linux.Devices {
		minors[d.Path] = d.Minor
	}

	return minors
}

// specEnvValue returns the value of the last definition of name in the spec's
// process environment, which is the one a process sees.
func specEnvValue(ctrSpec *generate.Generator, name string) string {
	if ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Process == nil {
		return ""
	}

	value := ""

	for _, env := range ctrSpec.Config.Process.Env {
		if v, ok := strings.CutPrefix(env, name+"="); ok {
			value = v
		}
	}

	return value
}

// setSpecEnv sets name to value in the spec's process environment: the first
// definition is replaced in place, later ones are removed, and the variable is
// appended when the spec has none.
func setSpecEnv(ctrSpec *generate.Generator, name, value string) {
	env := make([]string, 0, len(ctrSpec.Config.Process.Env)+1)
	set := false

	for _, e := range ctrSpec.Config.Process.Env {
		if !strings.HasPrefix(e, name+"=") {
			env = append(env, e)

			continue
		}

		if !set {
			env = append(env, name+"="+value)
			set = true
		}
	}

	if !set {
		env = append(env, name+"="+value)
	}

	ctrSpec.Config.Process.Env = env
}

// gpuRestoreDevices tells writeDeviceRestoreMetadata which GPU device nodes
// the checkpoint brings along and which ones bind mounts provide.
type gpuRestoreDevices struct {
	// CheckpointedSpec are the CDI-managed device nodes of the checkpointed
	// spec, which CRIU restores as nodes of the /dev tmpfs.
	CheckpointedSpec []string
	// CheckpointedBound are the device nodes the checkpoint provided through
	// bind mounts a runtime hook added.
	CheckpointedBound []string
	// Bound are the device nodes bind mounts still provide in the restored
	// container.
	Bound []string
	// AutodetectedMounts tells whether the checkpoint has external mounts
	// CRIU detected itself (see gpuMountRewrite.Autodetected).
	AutodetectedMounts bool
}

// staleDevices returns the checkpointed device nodes the restored container is
// not given again, given the device nodes it is given.
func (d gpuRestoreDevices) staleDevices(current []string) []string {
	var stale []string

	for _, p := range slices.Concat(d.CheckpointedSpec, d.CheckpointedBound) {
		if slices.Contains(current, p) || slices.Contains(d.Bound, p) || slices.Contains(stale, p) {
			continue
		}

		stale = append(stale, p)
	}

	return stale
}

// writeDeviceRestoreMetadata generates device-mapping.json inside the
// checkpoint directory and the CRIU config file inside the container
// directory, and injects the org.criu.config annotation into the OCI spec so
// the runtime passes the config to CRIU.
//
// hamiMounts, when non-empty, pairs the HAMi vGPU mountpoints recorded in the
// checkpoint with the host directories of this run (see alignHAMiVGPUMounts)
// and turns them into CRIU ext-mount-map entries, so the mounts marked
// external in the checkpoint are re-bound from the directories HAMi allocated
// now. Device paths get an ext-mount-map entry as well, see
// buildDeviceExtMountMapLines.
//
// Returns paths to the created files (empty strings if no devices to map).
func writeDeviceRestoreMetadata(ctx context.Context, ctr *oci.Container, ctrSpec *generate.Generator, hamiMounts []hamiVGPUMount, devices gpuRestoreDevices) (string, string, error) {
	hamiExtMountLines := buildHAMiExtMountMapLines(hamiMounts)

	// Build device mapping entries from the OCI spec.
	var mappings []deviceMapping
	if ctrSpec.Config.Linux != nil {
		for _, d := range ctrSpec.Config.Linux.Devices {
			var mode os.FileMode
			if d.FileMode != nil {
				mode = *d.FileMode
			}
			mappings = append(mappings, deviceMapping{
				HostPath:      d.Path,
				ContainerPath: d.Path,
				Type:          d.Type,
				Major:         d.Major,
				Minor:         d.Minor,
				FileMode:      mode,
			})
		}
	}

	extMountLines := buildDeviceExtMountMapLines(mappings) + hamiExtMountLines

	// A node a bind mount of the checkpoint provides is a mountpoint in the
	// restored container: CRIU binds it, through the ext-mount-map line
	// above, and the action script must not try to recreate it.
	mappings = slices.DeleteFunc(mappings, func(m deviceMapping) bool {
		return slices.Contains(devices.Bound, m.ContainerPath)
	})

	// Nodes of GPUs the container held at checkpoint time and is not given
	// again. The device cgroup denies them anyway, but left in place they
	// make the container look as if it still had that GPU.
	stale := devices.staleDevices(specDevicePaths(ctrSpec))

	// Verify the action script exists on disk. Without it nothing consumes
	// device-mapping.json, but CRIU still needs to see the ext-mount-map
	// entries, otherwise restore fails with "No mapping for ... mountpoint".
	if _, err := os.Stat(criuDeviceRestorerScript); err != nil {
		log.Warnf(ctx, "CRIU device restorer script not found at %s, skipping device node restore: %v",
			criuDeviceRestorerScript, err)

		mappings = nil
		stale = nil
	}

	// The configuration written below replaces the node's runc.conf, so it
	// has to allow the automatically detected external mounts itself.
	if devices.AutodetectedMounts {
		extMountLines += "ext-mount-map auto\n"
	}

	if len(mappings) == 0 && len(stale) == 0 && extMountLines == "" {
		log.Debugf(ctx, "No devices to map for container %s, skipping device restore metadata", ctr.ID())
		return "", "", nil
	}

	checkpointDir := ctr.CheckpointPath()

	var mappingPath string
	if len(mappings) > 0 {
		mappingJSON, err := json.MarshalIndent(mappings, "", "  ")
		if err != nil {
			return "", "", fmt.Errorf("marshal device mappings: %w", err)
		}

		mappingPath = filepath.Join(checkpointDir, deviceMappingFile)
		if err := os.WriteFile(mappingPath, mappingJSON, 0o600); err != nil {
			return "", "", fmt.Errorf("write %s: %w", mappingPath, err)
		}

		log.Infof(ctx, "Wrote device mapping (%d devices) to %s", len(mappings), mappingPath)
	}

	if len(stale) > 0 {
		removalJSON, err := json.MarshalIndent(stale, "", "  ")
		if err != nil {
			return "", "", fmt.Errorf("marshal stale devices: %w", err)
		}

		removalPath := filepath.Join(checkpointDir, deviceRemovalFile)
		if err := os.WriteFile(removalPath, removalJSON, 0o600); err != nil {
			return "", "", fmt.Errorf("write %s: %w", removalPath, err)
		}

		log.Infof(ctx, "Wrote %d stale device node(s) to remove to %s", len(stale), removalPath)
	}

	// Write a CRIU config file that enables the action script and sets
	// restore options. CRIU reads this via --config and treats each line
	// as a command-line option (without the leading "--").
	//
	// Options:
	//   action-script:           invoke the device restorer script at post-restore
	//   tcp-close:               close stale TCP connections instead of re-establishing them
	//   skip-in-flight:          skip in-flight TCP data during restore (avoids retransmit errors)
	//   log-file:                write CRIU-internal log to /tmp/criu.log for debugging
	//   ghost-limit:             raise ghost file size limit to 100 MiB (needed for large tmpfs/device files)
	//   enable-external-masters: allow external master links in mount tree (common with bind mounts)
	//   ext-mount-map:           remap external mounts captured at checkpoint time
	//                            (used for HAMi vGPU directories whose UUID
	//                            changes on every pod creation)
	var criuConfigContent string
	if _, err := os.Stat(criuDeviceRestorerScript); err == nil {
		criuConfigContent = fmt.Sprintf(
			"action-script %s\ntcp-close\nskip-in-flight\nlog-file /tmp/criu.log\nghost-limit 104857600\nenable-external-masters\n",
			criuDeviceRestorerScript,
		)
	} else {
		criuConfigContent = "tcp-close\nskip-in-flight\nlog-file /tmp/criu.log\nghost-limit 104857600\nenable-external-masters\n"
	}

	criuConfigContent += extMountLines

	configPath := filepath.Join(ctr.Dir(), criuConfigFile)
	if err := os.WriteFile(configPath, []byte(criuConfigContent), 0o600); err != nil {
		// Clean up the mapping file we already wrote.
		if mappingPath != "" {
			os.Remove(mappingPath)
		}
		return "", "", fmt.Errorf("write %s: %w", configPath, err)
	}

	log.Infof(ctx, "Wrote CRIU config to %s", configPath)

	// Inject the org.criu.config annotation so the OCI runtime passes
	// the CRIU config file path to CRIU during restore.
	ctrSpec.AddAnnotation(annotations.CRIUConfigAnnotation, configPath)

	return mappingPath, configPath, nil
}

// hamiVGPUMountPrefixes returns the operator-configured HAMi vGPU mount
// prefixes, falling back to the built-in defaults when the config is unset or
// empty so that HAMi pods can still be restored on a default installation.
func (c *ContainerServer) hamiVGPUMountPrefixes() []string {
	if c.config != nil && len(c.config.HAMiVGPUMountPrefixes) > 0 {
		return c.config.HAMiVGPUMountPrefixes
	}

	return libconfig.DefaultHAMiVGPUMountPrefixes
}

// restoreGPUCDIKinds returns the operator-configured CDI kinds plain GPU names
// are resolved against on restore, falling back to the built-in defaults.
func (c *ContainerServer) restoreGPUCDIKinds() []string {
	if c.config != nil && len(c.config.RestoreGPUCDIKinds) > 0 {
		return c.config.RestoreGPUCDIKinds
	}

	return libconfig.DefaultRestoreGPUCDIKinds
}

// isHAMiPod reports whether the sandbox carries the HAMi DRA label that
// marks a pod as managed by the HAMi DRA driver.
func isHAMiPod(sb *sandbox.Sandbox) bool {
	if sb == nil {
		return false
	}

	return sb.Labels()[hamiDRALabel] == "true"
}

// specHasHAMiVGPUMount reports whether the spec bind-mounts a HAMi vGPU
// per-allocation directory, i.e. whether HAMi's CDI spec was applied to it.
//
// This catches HAMi containers whose pod lacks the hami.io/dra label: the
// label is set by the HAMi mutating webhook, so pods in namespaces the webhook
// skips, pods created while it was down and pods declaring the
// ResourceClaim themselves never get it. Without it the vGPU mount is not
// remapped and CRIU fails with "No mapping for <id>:(null) mountpoint".
func specHasHAMiVGPUMount(ctrSpec *generate.Generator, prefixes []string) bool {
	if ctrSpec == nil || ctrSpec.Config == nil {
		return false
	}

	for _, m := range ctrSpec.Config.Mounts {
		if hasHAMiVGPUPrefix(m.Source, prefixes) || hasHAMiVGPUPrefix(m.Destination, prefixes) {
			return true
		}
	}

	return false
}

// hamiVGPUMount pairs the path a HAMi vGPU directory is mounted at inside the
// container with the host directory backing it during this run.
//
// CRIU restores every mount at the path recorded in the checkpoint and only
// redirects its source, so Destination is the value carried over from the
// checkpoint and stays the same for the whole checkpoint lineage, while Source
// changes with every pod because HAMi names the directory after a UUID.
type hamiVGPUMount struct {
	Destination string
	Source      string
}

// readCheckpointSpecFromImage reads spec.dump from an already-mounted
// checkpoint OCI image. Returns nil when it cannot be read.
func readCheckpointSpecFromImage(ctx context.Context, imageMountPoint string) *rspec.Spec {
	var dumpSpec rspec.Spec

	if _, err := metadata.ReadJSONFile(&dumpSpec, imageMountPoint, metadata.SpecDumpFile); err != nil {
		log.Warnf(ctx, "Failed to read spec.dump for HAMi vGPU remap: %v", err)

		return nil
	}

	return &dumpSpec
}

// readCheckpointSpecFromArchive extracts spec.dump from a checkpoint tar
// archive (without disturbing the main restore extraction, which omits
// spec.dump). Returns nil when it cannot be read.
func readCheckpointSpecFromArchive(ctx context.Context, archivePath string) *rspec.Spec {
	tmpDir, err := os.MkdirTemp("", "crio-hami-spec-")
	if err != nil {
		log.Warnf(ctx, "Failed to create temp dir for HAMi spec.dump: %v", err)

		return nil
	}

	defer os.RemoveAll(tmpDir)

	if err := crutils.CRImportCheckpointConfigOnly(tmpDir, archivePath); err != nil {
		log.Warnf(ctx, "Failed to extract spec.dump from checkpoint archive %s: %v", archivePath, err)

		return nil
	}

	var dumpSpec rspec.Spec

	if _, err := metadata.ReadJSONFile(&dumpSpec, tmpDir, metadata.SpecDumpFile); err != nil {
		log.Warnf(ctx, "Failed to read spec.dump for HAMi vGPU remap: %v", err)

		return nil
	}

	return &dumpSpec
}

// hasHAMiVGPUPrefix reports whether the given path lives under one of the
// configured HAMi vGPU per-allocation directory prefixes.
func hasHAMiVGPUPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}

	return false
}

// extractHAMiVGPUDestinations returns the mountpoints of the HAMi vGPU bind
// mounts (those whose destination is rooted at one of the configured prefixes)
// found in the given spec.
//
// The destination is what matters rather than the source: a checkpoint taken
// from an already restored container records the host directory of that run as
// the source while the directory is mounted at the path inherited from the
// first checkpoint, and only the latter is the mountpoint CRIU keys its
// external mounts on.
func extractHAMiVGPUDestinations(s *rspec.Spec, prefixes []string) []string {
	var paths []string

	for _, m := range s.Mounts {
		if hasHAMiVGPUPrefix(m.Destination, prefixes) {
			paths = append(paths, m.Destination)
		}
	}

	return paths
}

// alignHAMiVGPUMounts points the HAMi vGPU mounts of the restored spec back at
// the mountpoints recorded in the checkpoint and returns the resulting
// mountpoint-to-host-directory pairs.
//
// HAMi allocates a new UUID-named directory for every pod, so the restore
// request carries a different path than the checkpoint. CRIU only redirects the
// source of an external mount, which leaves the directory mounted at the
// checkpointed path inside the restored container. Leaving the spec on the
// freshly allocated path would make the OCI runtime derive CRIU's
// external-mount key from a path that is not mounted, and the next checkpoint
// would abort with "has unreachable sharing" because the mount is a slave of a
// peer group living outside the container.
//
// Returns nil when there is nothing to pair; the spec is left untouched then.
func alignHAMiVGPUMounts(ctx context.Context, ctrSpec *generate.Generator, checkpointedDests, prefixes []string) []hamiVGPUMount {
	if len(checkpointedDests) == 0 || ctrSpec == nil || ctrSpec.Config == nil {
		return nil
	}

	var candidates []int

	for i, m := range ctrSpec.Config.Mounts {
		if hasHAMiVGPUPrefix(m.Source, prefixes) || hasHAMiVGPUPrefix(m.Destination, prefixes) {
			candidates = append(candidates, i)
		}
	}

	if len(candidates) == 0 {
		log.Warnf(ctx, "HAMi pod has %d checkpointed vGPU mount(s) (%v) but none in the restored spec; skipping vGPU remap",
			len(checkpointedDests), checkpointedDests)

		return nil
	}

	var (
		mounts []hamiVGPUMount
		used   = make(map[int]bool, len(candidates))
	)

	for _, dest := range checkpointedDests {
		i := pickHAMiVGPUMatch(dest, candidates, ctrSpec.Config.Mounts, used)
		if i < 0 {
			log.Warnf(ctx, "No vGPU mount left in the restored spec for checkpointed HAMi mountpoint %s", dest)

			continue
		}

		used[i] = true

		source := ctrSpec.Config.Mounts[i].Source
		ctrSpec.Config.Mounts[i].Destination = dest

		mounts = append(mounts, hamiVGPUMount{Destination: dest, Source: source})
		log.Infof(ctx, "HAMi vGPU mount kept at the checkpointed mountpoint %s, backed by %s", dest, source)
	}

	return mounts
}

// pickHAMiVGPUMatch returns the index of the vGPU mount to pair with the given
// checkpointed mountpoint. It prefers an unused candidate whose container-name
// suffix matches, and otherwise falls back to the first unused candidate, which
// covers both the common single-vGPU container and a checkpoint taken on a host
// running a different HAMi directory layout. Returns -1 when no candidate is
// left.
func pickHAMiVGPUMatch(dest string, candidates []int, mounts []rspec.Mount, used map[int]bool) int {
	if suffix := hamiContainerNameSuffix(dest); suffix != "" {
		for _, i := range candidates {
			if used[i] {
				continue
			}

			if hamiContainerNameSuffix(mounts[i].Source) == suffix {
				return i
			}
		}
	}

	for _, i := range candidates {
		if !used[i] {
			return i
		}
	}

	return -1
}

// hamiContainerNameSuffix returns the container-name part of a HAMi vGPU
// directory path. HAMi names the directory "<UUID>_<container_name>"; the
// UUID is 36 characters followed by an underscore. An empty string is
// returned when the basename does not match this convention.
func hamiContainerNameSuffix(p string) string {
	base := filepath.Base(p)

	const uuidLen = 36

	if len(base) > uuidLen+1 && base[uuidLen] == '_' {
		return base[uuidLen+1:]
	}

	return ""
}

// buildHAMiExtMountMapLines returns one "ext-mount-map <mountpoint>:<source>"
// line per HAMi vGPU mount, telling CRIU which host directory to bind at the
// mountpoint the checkpoint recorded.
func buildHAMiExtMountMapLines(mounts []hamiVGPUMount) string {
	var b strings.Builder

	for _, m := range mounts {
		fmt.Fprintf(&b, "ext-mount-map %s:%s\n", m.Destination, m.Source)
	}

	return b.String()
}

// rewriteHAMiVGPUEnv points the environment variables HAMi injects for this run
// at the mountpoint the vGPU directory actually has inside the restored
// container. The processes coming back from the checkpoint carry the
// checkpointed value already; without this, anything exec'ed into the container
// afterwards would look for the vGPU cache below a path that is not mounted.
func rewriteHAMiVGPUEnv(ctrSpec *generate.Generator, mounts []hamiVGPUMount) {
	if ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Process == nil {
		return
	}

	for _, m := range mounts {
		if m.Source == m.Destination {
			continue
		}

		for i, env := range ctrSpec.Config.Process.Env {
			ctrSpec.Config.Process.Env[i] = strings.ReplaceAll(env, m.Source, m.Destination)
		}
	}
}

// syncExecEnv copies the process environment of the restored spec into the
// container's in-memory spec, which is what exec'ed processes are started
// with. The rest of the in-memory spec is left as it is.
func syncExecEnv(ctr *oci.Container, ctrSpec *generate.Generator) {
	if ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Process == nil {
		return
	}

	spec := ctr.Spec()
	if spec.Process == nil {
		return
	}

	process := *spec.Process
	process.Env = slices.Clone(ctrSpec.Config.Process.Env)
	spec.Process = &process

	ctr.SetSpec(&spec)
}

// extractHAMiSharedCache returns the value of the HAMi shared-region variable
// recorded in the given spec, or an empty string when it is not set.
func extractHAMiSharedCache(s *rspec.Spec) string {
	if s == nil || s.Process == nil {
		return ""
	}

	for _, env := range s.Process.Env {
		if value, ok := strings.CutPrefix(env, hamiSharedCacheEnv+"="); ok {
			return value
		}
	}

	return ""
}

// restoreHAMiSharedCacheEnv sets the HAMi shared-region variable of the
// restored spec to the value the checkpointed processes carry.
//
// libvgpu (HAMi-core) keeps its per-container accounting in one shared file
// whose name changes with every allocation: HAMi DRA names it after a fresh
// UUID, volcano-vgpu-device-plugin after the GPU it hands out. Exec'ed
// processes would otherwise open a second, differently named file next to the
// one the restored processes use: two regions with separate accounting. The
// memory and SM limits are left alone, so a process exec'ed into the restored
// container still carries the limits of the current allocation.
//
// The checkpointed value is only taken over when its directory is a mountpoint
// of the restored container, which is where HAMi DRA (after
// alignHAMiVGPUMounts) and the volcano device plugin both keep it.
func restoreHAMiSharedCacheEnv(ctx context.Context, ctrSpec *generate.Generator, checkpointed string) {
	if checkpointed == "" || ctrSpec == nil || ctrSpec.Config == nil || ctrSpec.Config.Process == nil {
		return
	}

	current := specEnvValue(ctrSpec, hamiSharedCacheEnv)
	if current == "" || current == checkpointed {
		return
	}

	if !slices.ContainsFunc(ctrSpec.Config.Mounts, func(m rspec.Mount) bool {
		return filepath.Clean(m.Destination) == filepath.Dir(checkpointed)
	}) {
		log.Warnf(ctx, "Checkpointed %s=%s is not below a mountpoint of the restored container; leaving it unchanged",
			hamiSharedCacheEnv, checkpointed)

		return
	}

	setSpecEnv(ctrSpec, hamiSharedCacheEnv, checkpointed)
	log.Infof(ctx, "HAMi shared region of exec'ed processes set to the checkpointed %s", checkpointed)
}

// buildCheckpointCRIUConfig returns the CRIU configuration that applies once
// the restore is over.
//
// The org.criu.config annotation becomes part of the container's runtime state,
// so the OCI runtime hands the very same file to CRIU again when the restored
// container is checkpointed. The file must therefore not keep the restore-only
// action script, the log redirection or the ext-mount-map entries of the
// previous run: on a dump an ext-mount-map key is the mountpoint and its value
// is what CRIU records in the image, so stale entries would rewrite the
// external mounts of the new checkpoint. The raised ghost-file limit is worth
// keeping, as a restored container is dumped with the same large device and
// tmpfs files as the original one.
//
// A container whose checkpoint had external mounts CRIU detected itself (bind
// mounts a runtime hook added outside config.json) still has them, and they
// can only be dumped again the way they were dumped before: detected
// automatically, with external masters allowed.
func buildCheckpointCRIUConfig(autodetectedMounts bool) string {
	config := "ghost-limit 104857600\n"

	if autodetectedMounts {
		config += "enable-external-masters\nexternal mnt[]\next-mount-map auto\n"
	}

	return config
}

// cleanupDeviceRestoreMetadata drops the restore-only device mapping and
// replaces the restore configuration with the one that applies to a checkpoint.
//
// The configuration file is deliberately kept: the org.criu.config annotation
// referring to it stays in the container's runtime state, and a path that no
// longer resolves makes the OCI runtime fall back to no configuration at all
// instead of the node default, which costs every restored container the
// options an operator set in /etc/criu.
func cleanupDeviceRestoreMetadata(ctx context.Context, mappingPath, configPath string, autodetectedMounts bool) {
	if mappingPath != "" {
		if err := os.Remove(mappingPath); err != nil && !os.IsNotExist(err) {
			log.Warnf(ctx, "Failed to clean up device mapping file %s: %v", mappingPath, err)
		} else {
			log.Debugf(ctx, "Cleaned up device mapping file %s", mappingPath)
		}
	}

	if configPath != "" {
		if err := os.WriteFile(configPath, []byte(buildCheckpointCRIUConfig(autodetectedMounts)), 0o600); err != nil {
			log.Warnf(ctx, "Failed to rewrite CRIU config file %s for checkpointing: %v", configPath, err)
		} else {
			log.Debugf(ctx, "Rewrote CRIU config file %s for checkpointing", configPath)
		}
	}
}
