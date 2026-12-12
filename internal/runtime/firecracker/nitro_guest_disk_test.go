package firecracker

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A confidential create the measured guest could not build is refused
// before any slot, VM or file: an image named by a tag (the guest checks
// the drive against the create's digest), an overlay (the image drive
// takes its slot), and a builder that cannot write image drives.
func TestCheckConfidentialCreate(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		want string
	}{
		{"an image by tag", models.CreateSandboxRequest{Image: "alpine:3.20"}, "must be named by its digest"},
		{"a local image", models.CreateSandboxRequest{Image: "oci-archive:/x.tar@" + testDigest}, "must be named by its digest"},
		{"an overlay", models.CreateSandboxRequest{Image: "alpine@" + testDigest, OverlaySizeGB: 4}, "no overlay"},
		{"a command with a NUL byte", models.CreateSandboxRequest{Image: "alpine@" + testDigest, ContainerCommand: []string{"sh", "-c", "a\x00b"}}, models.ErrContainerCommandNUL.Error()},
		{"a command with no program", models.CreateSandboxRequest{Image: "alpine@" + testDigest, ContainerCommand: []string{""}}, models.ErrContainerCommandNoProgram.Error()},
		{"a command longer than the KVM backend takes", models.CreateSandboxRequest{Image: "alpine@" + testDigest, ContainerCommand: []string{"sh", strings.Repeat("x", models.MaxFirecrackerCommandJSONBytes)}}, "a Firecracker VM takes at most 768"},
	} {
		req := tc.req
		req.Runtime, req.MemoryMB = models.RuntimeFirecrackerNitro, 512
		_, err := f.driver.Create(context.Background(), req, "sb-ref", "tok", nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Create = %v, want %q", tc.name, err, tc.want)
		}
	}
	if f.pool.alloc != 0 || len(f.rootfs.drives) != 0 {
		t.Fatalf("a refused create took %d slots and built %d drives", f.pool.alloc, len(f.rootfs.drives))
	}
	// A builder with no image drives.
	f.driver.rootfs = rootfsOnly{}
	if err := f.driver.checkConfidentialCreate("sb-1", models.CreateSandboxRequest{Image: "alpine@" + testDigest}); !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("checkConfidentialCreate with no image drives = %v", err)
	}
	// Nothing on any other node.
	f.driver.cfg.NitroMode = "direct"
	if err := f.driver.checkConfidentialCreate("sb-1", models.CreateSandboxRequest{Image: "alpine:3.20", OverlaySizeGB: 4}); err != nil {
		t.Fatalf("direct mode: %v", err)
	}
}

// rootfsOnly is a builder without BuildImageDrive.
type rootfsOnly struct{}

func (rootfsOnly) Build(context.Context, RootfsBuildRequest) (*RootfsResult, error) {
	return nil, errors.New("unused")
}

// A failed image drive fails the create, which unwinds: the slot goes
// back, no VM runs, the run folder is gone.
func TestCreate_NitroConfidentialImageDriveFails(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	f.rootfs.driveErr = errors.New("skopeo: manifest unknown")
	_, err := f.driver.Create(sbruntime.WithCreateOwner(context.Background(), "u"), models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
	}, "sb-fail", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "image drive: skopeo: manifest unknown") {
		t.Fatalf("Create = %v", err)
	}
	if f.pool.alloc != f.pool.release || f.vmm.started {
		t.Fatalf("slots %d/%d released, VM started %v", f.pool.release, f.pool.alloc, f.vmm.started)
	}
	if st, _ := f.driver.Inspect(context.Background(), "sb-fail"); st != nil {
		t.Fatalf("a failed create left a VM: %+v", st)
	}
}

// The disk is a sparse file of the create's size, ten GiB when it names
// none; the drive's size bounds BOOT's wait.
func TestBuildConfidentialDisks(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	dir := t.TempDir()
	for _, tc := range []struct {
		gb   int
		want int64
	}{{0, 10 << 30}, {3, 3 << 30}} {
		disk := filepath.Join(dir, "disk")
		drive, err := f.driver.buildConfidentialDisks(context.Background(),
			models.CreateSandboxRequest{Image: "alpine@" + testDigest, DiskGB: tc.gb}, disk, filepath.Join(dir, imageDriveFileName))
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(disk); err != nil || fi.Size() != tc.want {
			t.Fatalf("disk_gb %d: disk %v (%v), want %d bytes", tc.gb, fi, err, tc.want)
		}
		if drive.Agent != testAgentDigest || drive.SizeBytes != 11 {
			t.Fatalf("drive %+v", drive)
		}
	}
	if _, err := f.driver.buildConfidentialDisks(context.Background(), models.CreateSandboxRequest{Image: "alpine@" + testDigest},
		filepath.Join(dir, "no", "such", "disk"), filepath.Join(dir, imageDriveFileName)); err == nil || !strings.Contains(err.Error(), "the confidential disk") {
		t.Fatalf("a disk that cannot be made = %v", err)
	}
}

func TestGuestBootTimeout(t *testing.T) {
	for size, want := range map[int64]time.Duration{
		0:         time.Minute,
		64 << 20:  time.Minute + 32*time.Second,
		1 << 40:   30 * time.Minute,
		800 << 20: time.Minute + 400*time.Second,
	} {
		if got := guestBootTimeout(size); got != want {
			t.Errorf("guestBootTimeout(%d) = %s, want %s", size, got, want)
		}
	}
}

// The wait for the init's dial grows with the guest's memory, which the
// kernel zeroes before the init starts (init_on_free=1): 30 s, plus 4 s for
// every GiB, at most 30 minutes.
func TestGuestInitDialTimeout(t *testing.T) {
	for _, tc := range []struct {
		memMiB int
		want   time.Duration
	}{
		{0, 30 * time.Second},
		{-1, 30 * time.Second},
		{nitroMinMemoryMiB, 31 * time.Second},
		{1024, 34 * time.Second},
		{2048, 38 * time.Second},
		{16 << 10, 94 * time.Second},
		{256 << 10, 30*time.Second + 1024*time.Second},
		{442 << 10, 30*time.Second + 1768*time.Second},
		{443 << 10, 30 * time.Minute},
		{math.MaxInt, 30 * time.Minute}, // past the 1<<30 MiB clamp on any int size
	} {
		if got := guestInitDialTimeout(tc.memMiB); got != tc.want {
			t.Errorf("guestInitDialTimeout(%d) = %s, want %s", tc.memMiB, got, tc.want)
		}
	}
}

// A KMS boot's DISK waits at least as long as the guest may spend on its
// two AWS calls, STS then KMS, each with all its retries, on top of the
// disk work: else the driver gives up on a guest that is still retrying.
// The guest's numbers are read from its own source, so a change there that
// is not made here fails this test.
func TestGuestDiskTimeoutCoversTheAWSBudget(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "aerolvm-guest-init", "aws.go"))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name, unit string) int {
		m := regexp.MustCompile(`(?m)^\s*` + name + `\s*=\s*(\d+)` + unit + `\s*$`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("aws.go has no %s", name)
		}
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	tries, call, wait := read("awsTries", ""), read("awsCallTimeout", `\s*\*\s*time\.Second`), read("awsRetryWait", `\s*\*\s*time\.Second`)
	if tries != guestAWSTries || time.Duration(call)*time.Second != guestAWSCallTimeout || time.Duration(wait)*time.Second != guestAWSRetryWait {
		t.Fatalf("the guest retries %d times, %ds a call, %ds apart; this driver counts %d, %s, %s",
			tries, call, wait, guestAWSTries, guestAWSCallTimeout, guestAWSRetryWait)
	}
	// One call: every try times out, with the waits between them.
	perCall := time.Duration(tries*call)*time.Second + time.Duration(tries*(tries-1)/2*wait)*time.Second
	for _, size := range []int64{0, 64 << 20, 1 << 40} {
		kms := guestMeasure{KMS: &confidential.KMS{}}
		if got, want := guestDiskTimeout(size, kms.awsCalls()), guestBootTimeout(size)+2*perCall; got < want {
			t.Errorf("a KMS DISK of a %d-byte drive waits %s, under the disk work plus two AWS calls (%s)", size, got, want)
		}
		// A sealed env adds DeriveSharedSecret.
		kms.SealedEnv = []byte("box")
		if got, want := guestDiskTimeout(size, kms.awsCalls()), guestBootTimeout(size)+3*perCall; got < want {
			t.Errorf("a KMS DISK with a sealed env of a %d-byte drive waits %s, under the disk work plus three AWS calls (%s)", size, got, want)
		}
		if got := guestDiskTimeout(size, (guestMeasure{}).awsCalls()); got != guestBootTimeout(size) {
			t.Errorf("a DISK without KMS waits %s, want %s", got, guestBootTimeout(size))
		}
	}
}

// The agent's environment without an address is its token and port.
func TestToolboxEnvVarsWithoutANetwork(t *testing.T) {
	env := toolboxEnvVars("tok", &TapSlot{})
	if len(env) != 2 || env["SB_TOOLBOX_TOKEN"] != "tok" || env["SB_TOOLBOX_PORT"] != "2280" {
		t.Fatalf("env %v", env)
	}
}
