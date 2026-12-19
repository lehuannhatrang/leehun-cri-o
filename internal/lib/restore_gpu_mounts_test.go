package lib

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/checkpoint-restore/go-criu/v7/crit/images/mnt"
	rspec "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/opencontainers/runtime-tools/generate"
	"google.golang.org/protobuf/proto"
	"tags.cncf.io/container-device-interface/pkg/cdi"
)

// hookMount builds a bind mount the way CRIU records one it detected itself.
func hookMount(id, parent uint32, mountpoint, root, source string) *mnt.MntEntry {
	return &mnt.MntEntry{
		Fstype:          proto.Uint32(uint32(mnt.Fstype_AUTO)),
		MntId:           proto.Uint32(id),
		RootDev:         proto.Uint32(5),
		ParentMntId:     proto.Uint32(parent),
		Flags:           proto.Uint32(0),
		Root:            proto.String(root),
		Mountpoint:      proto.String(mountpoint),
		Source:          proto.String(source),
		Options:         proto.String("rw"),
		ExtKey:          proto.String(criuAutodetectedMountKey),
		MasterId:        proto.Uint32(2),
		Fsname:          proto.String(""),
		InternalSharing: proto.Bool(false),
	}
}

// plainMount builds a mount that is not an external one.
func plainMount(id, parent uint32, fstype mnt.Fstype, mountpoint string) *mnt.MntEntry {
	return &mnt.MntEntry{
		Fstype:      proto.Uint32(uint32(fstype)),
		MntId:       proto.Uint32(id),
		RootDev:     proto.Uint32(9),
		ParentMntId: proto.Uint32(parent),
		Flags:       proto.Uint32(0),
		Root:        proto.String("/"),
		Mountpoint:  proto.String(mountpoint),
		Source:      proto.String("tmpfs"),
		Options:     proto.String("rw"),
	}
}

// legacyHookMounts is the mount table of a container the NVIDIA runtime hook
// handed GPU 0 (bus 0000:1b:00.0), trimmed to the parts that matter here.
func legacyHookMounts() []*mnt.MntEntry {
	return []*mnt.MntEntry{
		plainMount(1, 0, mnt.Fstype_AUTO, "/"),
		plainMount(2, 1, mnt.Fstype_PROC, "/proc"),
		plainMount(3, 1, mnt.Fstype_TMPFS, "/dev"),
		plainMount(4, 2, mnt.Fstype_TMPFS, "/proc/driver/nvidia"),
		hookMount(5, 4, "/proc/driver/nvidia/gpus/0000:1b:00.0", "/driver/nvidia/gpus/0000:1b:00.0", "/proc/driver/nvidia/gpus/0000:1b:00.0"),
		hookMount(6, 3, "/dev/nvidia0", "/nvidia0", "/dev/nvidia0"),
		hookMount(7, 3, "/dev/nvidiactl", "/nvidiactl", "/dev/nvidiactl"),
		hookMount(8, 3, "/dev/nvidia-uvm", "/nvidia-uvm", "/dev/nvidia-uvm"),
		hookMount(9, 1, "/usr/lib/x86_64-linux-gnu/libcuda.so.1", "/usr/lib/x86_64-linux-gnu/libcuda.so.999.1", "//usr/lib/x86_64-linux-gnu/libcuda.so.999.1"),
		hookMount(10, 1, "/tmp/nvidia-mps", "/tmp/nvidia-mps-does-not-exist", "//tmp/nvidia-mps-does-not-exist"),
	}
}

func mountpoints(entries []*mnt.MntEntry) []string {
	var mps []string
	for _, e := range entries {
		mps = append(mps, e.GetMountpoint())
	}

	return mps
}

func findMount(entries []*mnt.MntEntry, mountpoint string) *mnt.MntEntry {
	for _, e := range entries {
		if e.GetMountpoint() == mountpoint {
			return e
		}
	}

	return nil
}

func TestCRIUMountImageRoundTrip(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mountpoints-13.img")
	header := []byte{0x54, 0x56, 0x43, 0x19, 0x28, 0x39, 0x56, 0x55}

	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	want := legacyHookMounts()
	if err := writeCRIUMountImage(file, header, want); err != nil {
		t.Fatal(err)
	}

	gotHeader, got, err := readCRIUMountImage(file)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(gotHeader, header) {
		t.Fatalf("header changed: %x", gotHeader)
	}

	if len(got) != len(want) {
		t.Fatalf("expected %d entries, got %d", len(want), len(got))
	}

	for i := range want {
		if !proto.Equal(got[i], want[i]) {
			t.Fatalf("entry %d changed: %v", i, got[i])
		}
	}
}

// Same node, another GPU: the old GPU's node and its proc directory go, along
// with the tmpfs mask that only had room for the old GPU. The shared control
// nodes stay bind mounts.
func TestRewriteGPUMountEntriesOtherGPU(t *testing.T) {
	target := gpuRestoreTarget{Minors: []int64{1}, BusIDs: map[int64]string{1: "0000:1d:00.0"}}

	out, changed, report := rewriteGPUMountEntries(context.Background(), legacyHookMounts(), target, nil)
	if !changed {
		t.Fatal("expected the mounts to change")
	}

	for _, gone := range []string{"/dev/nvidia0", "/proc/driver/nvidia/gpus/0000:1b:00.0", "/proc/driver/nvidia"} {
		if findMount(out, gone) != nil {
			t.Errorf("expected %s to be left out, mounts are %v", gone, mountpoints(out))
		}
	}

	for _, kept := range []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/proc", "/dev"} {
		if findMount(out, kept) == nil {
			t.Errorf("expected %s to stay, mounts are %v", kept, mountpoints(out))
		}
	}

	if want := []string{"/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"}; !reflect.DeepEqual(report.CheckpointedDevices, want) {
		t.Errorf("checkpointed devices: expected %v, got %v", want, report.CheckpointedDevices)
	}

	if !report.Autodetected {
		t.Error("expected the autodetected mounts to be reported")
	}

	if want := []string{"/dev/nvidiactl", "/dev/nvidia-uvm"}; !reflect.DeepEqual(report.BoundDevices, want) {
		t.Errorf("bound devices: expected %v, got %v", want, report.BoundDevices)
	}
}

// Same GPU (another node's GPU 0 at the same bus id, or the same GPU with
// other limits): nothing to do.
func TestRewriteGPUMountEntriesSameGPU(t *testing.T) {
	target := gpuRestoreTarget{Minors: []int64{0}, BusIDs: map[int64]string{0: "0000:1b:00.0"}}

	entries := legacyHookMounts()
	entries = slices.DeleteFunc(entries, func(e *mnt.MntEntry) bool { return e.GetMountpoint() == "/tmp/nvidia-mps" })

	out, changed, report := rewriteGPUMountEntries(context.Background(), entries, target, nil)
	if changed {
		t.Fatalf("expected no change, mounts are %v", mountpoints(out))
	}

	if len(out) != len(entries) {
		t.Fatalf("expected %d mounts, got %v", len(entries), mountpoints(out))
	}

	if !slices.Contains(report.BoundDevices, "/dev/nvidia0") {
		t.Errorf("expected /dev/nvidia0 to stay bound, got %v", report.BoundDevices)
	}
}

// Another node whose only GPU has minor 0 too, at another bus id: the device
// node mount stays, the proc mask goes.
func TestRewriteGPUMountEntriesSameMinorOtherBus(t *testing.T) {
	target := gpuRestoreTarget{Minors: []int64{0}, BusIDs: map[int64]string{0: "0000:01:00.0"}}

	out, _, _ := rewriteGPUMountEntries(context.Background(), legacyHookMounts(), target, nil)

	if findMount(out, "/dev/nvidia0") == nil {
		t.Errorf("expected /dev/nvidia0 to stay, mounts are %v", mountpoints(out))
	}

	if findMount(out, "/proc/driver/nvidia") != nil {
		t.Errorf("expected the proc mask to go, mounts are %v", mountpoints(out))
	}
}

// Without the bus ids of the new GPUs the mask cannot be shown to match, so it
// goes.
func TestRewriteGPUMountEntriesUnknownBus(t *testing.T) {
	target := gpuRestoreTarget{Minors: []int64{0}, BusIDs: map[int64]string{}}

	out, _, _ := rewriteGPUMountEntries(context.Background(), legacyHookMounts(), target, nil)

	if findMount(out, "/proc/driver/nvidia") != nil {
		t.Errorf("expected the proc mask to go, mounts are %v", mountpoints(out))
	}
}

// A mask that holds more than the GPU directories is kept.
func TestRewriteGPUMountEntriesMaskWithOtherMounts(t *testing.T) {
	entries := append(legacyHookMounts(),
		hookMount(11, 4, "/proc/driver/nvidia/params", "/driver/nvidia/params", "/proc/driver/nvidia/params"))
	target := gpuRestoreTarget{Minors: []int64{1}, BusIDs: map[int64]string{1: "0000:1d:00.0"}}

	out, _, _ := rewriteGPUMountEntries(context.Background(), entries, target, nil)

	if findMount(out, "/proc/driver/nvidia") == nil {
		t.Errorf("expected the proc mask to stay, mounts are %v", mountpoints(out))
	}

	if findMount(out, "/proc/driver/nvidia/gpus/0000:1b:00.0") != nil {
		t.Errorf("expected the old GPU directory to go, mounts are %v", mountpoints(out))
	}
}

// Mounts whose host source is missing go to the remapper: replaced, dropped
// or left alone as it decides. Mounts with an existing source and mounts
// listed in config.json are never handed to it.
func TestRewriteGPUMountEntriesRemap(t *testing.T) {
	var asked []string

	remap := func(_ context.Context, source string) (string, bool) {
		asked = append(asked, source)

		switch filepath.Base(source) {
		case "libcuda.so.999.1":
			return "/usr/lib/x86_64-linux-gnu/libcuda.so.999.2", false
		case "nvidia-mps-does-not-exist":
			return "", true
		}

		return "", false
	}

	entries := append(legacyHookMounts(), &mnt.MntEntry{
		Fstype:      proto.Uint32(uint32(mnt.Fstype_AUTO)),
		MntId:       proto.Uint32(12),
		RootDev:     proto.Uint32(5),
		ParentMntId: proto.Uint32(1),
		Flags:       proto.Uint32(0),
		Root:        proto.String("/no/such/dir"),
		Mountpoint:  proto.String("/etc/hosts"),
		Source:      proto.String("/no/such/dir"),
		Options:     proto.String("rw"),
		ExtKey:      proto.String("/etc/hosts"),
	})

	out, changed, _ := rewriteGPUMountEntries(context.Background(), entries, gpuRestoreTarget{}, remap)
	if !changed {
		t.Fatal("expected the mounts to change")
	}

	if want := []string{"/usr/lib/x86_64-linux-gnu/libcuda.so.999.1", "/tmp/nvidia-mps-does-not-exist"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("remapper asked about %v, expected %v", asked, want)
	}

	lib := findMount(out, "/usr/lib/x86_64-linux-gnu/libcuda.so.1")
	if lib == nil || lib.GetSource() != "/usr/lib/x86_64-linux-gnu/libcuda.so.999.2" ||
		lib.GetRoot() != "/usr/lib/x86_64-linux-gnu/libcuda.so.999.2" {
		t.Errorf("expected libcuda to be bound from the new build, got %v", lib)
	}

	if findMount(out, "/tmp/nvidia-mps") != nil {
		t.Errorf("expected /tmp/nvidia-mps to be left out, mounts are %v", mountpoints(out))
	}

	// Without GPUs in the target the GPU mounts are left alone.
	if findMount(out, "/dev/nvidia0") == nil || findMount(out, "/proc/driver/nvidia") == nil {
		t.Errorf("expected the GPU mounts to stay without a GPU target, mounts are %v", mountpoints(out))
	}
}

func TestRewriteCheckpointGPUMounts(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mountpoints-13.img")
	header := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	if err := os.WriteFile(file, nil, 0o640); err != nil {
		t.Fatal(err)
	}

	if err := writeCRIUMountImage(file, header, legacyHookMounts()); err != nil {
		t.Fatal(err)
	}

	target := gpuRestoreTarget{Minors: []int64{2}, BusIDs: map[int64]string{2: "0000:3d:00.0"}}

	report, err := rewriteCheckpointGPUMounts(context.Background(), dir, target, nil)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(report.CheckpointedDevices, "/dev/nvidia0") || slices.Contains(report.BoundDevices, "/dev/nvidia0") {
		t.Errorf("unexpected report %+v", report)
	}

	_, got, err := readCRIUMountImage(file)
	if err != nil {
		t.Fatal(err)
	}

	if findMount(got, "/dev/nvidia0") != nil {
		t.Errorf("expected the rewritten image without /dev/nvidia0, got %v", mountpoints(got))
	}

	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o640 {
		t.Errorf("expected the image to keep its permissions, got %v", info.Mode().Perm())
	}
}

func TestNvidiaBusIDsByMinor(t *testing.T) {
	dir := t.TempDir()

	for bus, info := range map[string]string{
		"0000:1b:00.0": "Model: \t\t Tesla V100\nIRQ:   \t\t 100\nDevice Minor: \t 0\n",
		"0000:1d:00.0": "Model: \t\t Tesla V100\nDevice Minor: \t 1\n",
	} {
		if err := os.MkdirAll(filepath.Join(dir, bus), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(dir, bus, "information"), []byte(info), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := nvidiaBusIDsByMinor(dir)
	if err != nil {
		t.Fatal(err)
	}

	if want := map[int64]string{0: "0000:1b:00.0", 1: "0000:1d:00.0"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestNewGPURestoreTarget(t *testing.T) {
	saved := nvidiaProcGPUsDir
	t.Cleanup(func() { nvidiaProcGPUsDir = saved })

	nvidiaProcGPUsDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(nvidiaProcGPUsDir, "0000:3f:00.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(nvidiaProcGPUsDir, "0000:3f:00.0", "information"), []byte("Device Minor: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := newGPURestoreTarget(context.Background(),
		[]string{"/dev/nvidiactl", "/dev/nvidia3", "/dev/dri/card4"},
		map[string]int64{"/dev/nvidiactl": 255, "/dev/nvidia3": 3, "/dev/dri/card4": 4})

	want := gpuRestoreTarget{Minors: []int64{3}, BusIDs: map[int64]string{3: "0000:3f:00.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %+v, got %+v", want, got)
	}
}

func TestGPUNamesOf(t *testing.T) {
	for value, want := range map[string][]string{
		"":                       nil,
		"void":                   nil,
		"none":                   nil,
		"all":                    nil,
		"GPU-a":                  {"GPU-a"},
		"GPU-a, GPU-b,":          {"GPU-a", "GPU-b"},
		"nvidia.com/gpu=0,GPU-c": {"nvidia.com/gpu=0", "GPU-c"},
	} {
		if got := gpuNamesOf(value); !reflect.DeepEqual(got, want) {
			t.Errorf("gpuNamesOf(%q): expected %v, got %v", value, want, got)
		}
	}
}

type fakeCDICache map[string]bool

func (f fakeCDICache) GetDevice(name string) *cdi.Device {
	if f[name] {
		return &cdi.Device{}
	}

	return nil
}

func TestResolvePlainGPUName(t *testing.T) {
	cache := fakeCDICache{"nvidia.com/gpu=GPU-a": true, "example.com/gpu=GPU-b": true}
	kinds := []string{"nvidia.com/gpu", "example.com/gpu"}

	if got := resolvePlainGPUName(cache, "GPU-a", kinds); got != "nvidia.com/gpu=GPU-a" {
		t.Errorf("expected nvidia.com/gpu=GPU-a, got %q", got)
	}

	if got := resolvePlainGPUName(cache, "GPU-b", kinds); got != "example.com/gpu=GPU-b" {
		t.Errorf("expected example.com/gpu=GPU-b, got %q", got)
	}

	if got := resolvePlainGPUName(cache, "GPU-c", kinds); got != "" {
		t.Errorf("expected no match, got %q", got)
	}
}

func TestSpecEnvHelpers(t *testing.T) {
	g := &generate.Generator{Config: &rspec.Spec{Process: &rspec.Process{Env: []string{
		"A=1", "NVIDIA_VISIBLE_DEVICES=GPU-a", "B=2", "NVIDIA_VISIBLE_DEVICES=GPU-b",
	}}}}

	if got := specEnvValue(g, "NVIDIA_VISIBLE_DEVICES"); got != "GPU-b" {
		t.Fatalf("expected the last definition, got %q", got)
	}

	setSpecEnv(g, "NVIDIA_VISIBLE_DEVICES", "GPU-c")

	if want := []string{"A=1", "NVIDIA_VISIBLE_DEVICES=GPU-c", "B=2"}; !reflect.DeepEqual(g.Config.Process.Env, want) {
		t.Fatalf("expected %v, got %v", want, g.Config.Process.Env)
	}

	setSpecEnv(g, "C", "3")

	if got := specEnvValue(g, "C"); got != "3" {
		t.Fatalf("expected C=3 appended, got %v", g.Config.Process.Env)
	}

	if !specRequestsGPUs(g) {
		t.Error("expected a spec naming a GPU to request GPUs")
	}

	if specRequestsGPUs(&generate.Generator{Config: &rspec.Spec{Process: &rspec.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}}}}) {
		t.Error("expected NVIDIA_VISIBLE_DEVICES=all alone not to request GPUs")
	}
}

func TestStaleDevices(t *testing.T) {
	d := gpuRestoreDevices{
		CheckpointedSpec:  []string{"/dev/nvidia0", "/dev/nvidiactl", "/dev/dri/card1"},
		CheckpointedBound: []string{"/dev/nvidia0", "/dev/nvidia-uvm", "/dev/nvidia2"},
		Bound:             []string{"/dev/nvidia-uvm"},
	}

	got := d.staleDevices([]string{"/dev/nvidia1", "/dev/nvidiactl", "/dev/dri/card2"})

	if want := []string{"/dev/nvidia0", "/dev/dri/card1", "/dev/nvidia2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

// Once restored, the container has its devices in the spec, so the next
// checkpoint records the hook-made device binds keyed by their own path
// rather than as automatically detected. They are still device binds.
func TestRewriteGPUMountEntriesKeyedDeviceBinds(t *testing.T) {
	keyed := func(m *mnt.MntEntry) *mnt.MntEntry {
		m.ExtKey = proto.String(m.GetMountpoint())

		return m
	}

	entries := []*mnt.MntEntry{
		plainMount(1, 0, mnt.Fstype_AUTO, "/"),
		plainMount(3, 1, mnt.Fstype_TMPFS, "/dev"),
		keyed(hookMount(6, 3, "/dev/nvidia0", "/nvidia0", "udev")),
		keyed(hookMount(7, 3, "/dev/nvidiactl", "/nvidiactl", "udev")),
		keyed(hookMount(8, 1, "/etc/hosts", "/hosts", "/dev/sda2")),
	}
	target := gpuRestoreTarget{Minors: []int64{1}, BusIDs: map[int64]string{1: "0000:1d:00.0"}}

	out, changed, report := rewriteGPUMountEntries(context.Background(), entries, target, nil)
	if !changed || findMount(out, "/dev/nvidia0") != nil {
		t.Fatalf("expected /dev/nvidia0 to be left out, mounts are %v", mountpoints(out))
	}

	if report.Autodetected {
		t.Error("expected no autodetected mounts")
	}

	if want := []string{"/dev/nvidia0", "/dev/nvidiactl"}; !reflect.DeepEqual(report.CheckpointedDevices, want) {
		t.Errorf("checkpointed devices: expected %v, got %v", want, report.CheckpointedDevices)
	}

	if want := []string{"/dev/nvidiactl"}; !reflect.DeepEqual(report.BoundDevices, want) {
		t.Errorf("bound devices: expected %v, got %v", want, report.BoundDevices)
	}
}
