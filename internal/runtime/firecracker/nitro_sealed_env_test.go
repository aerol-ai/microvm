package firecracker

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	testEnvKey = "arn:aws:kms:eu-west-1:111122223333:key/0987dcba-09ab-cd34-ef56-0987654321ba"
	// sealedEnvCanary is the sealed env's value: nothing on the host may hold it.
	sealedEnvCanary = "canary-driver-sealed-env-value"
)

// sealTestEnv seals {API_TOKEN: sealedEnvCanary} to a new env key for a sandbox
// of testDigest, run as team:acme with the image's own program, under
// keyARN.
func sealTestEnv(t *testing.T, keyARN string) []byte {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	box, err := envbox.Seal(rand.Reader, spki, envbox.Header{KeyARN: keyARN, Image: testDigest, Profile: "sealed", Owner: "team:acme",
		Command: envbox.CommandImage}, map[string]string{"API_TOKEN": sealedEnvCanary})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// sealedEnvFixture is a KMS node that opens sealed env.
func sealedEnvFixture(t *testing.T, init *fakeInit) (*driverFixture, *fakeReleaser) {
	t.Helper()
	f, r := kmsFixture(t, init)
	f.driver.cfg.ConfidentialEnvKeyARN = testEnvKey
	return f, r
}

func sealedEnvCreate(f *driverFixture, id string, box []byte) (*models.SandboxRuntimeState, error) {
	ctx := sbruntime.WithCreateOwner(context.Background(), "team:acme")
	return f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		Identity:     &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: testKMSRole},
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: box},
	}, id, "tok", nil)
}

// noCanaryUnder fails if any file under dir holds the sealed env's value.
// The run folder holds the VM's 10 GiB sparse rootfs and overlay: reading
// them whole (os.ReadFile) took 10 GiB each, which macOS's compressed zero
// pages hid and which ended CI's Linux runner. So it reads only the files'
// data ranges (dataRanges, SEEK_DATA/SEEK_HOLE), a MiB at a time.
func noCanaryUnder(t *testing.T, dir string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return nil
		}
		if holds, err := fileHolds(path, []byte(sealedEnvCanary)); err != nil {
			t.Errorf("read %s: %v", path, err)
		} else if holds {
			t.Errorf("%s holds the sealed env's value", path)
		}
		return nil
	})
}

// fileHolds reports whether the file at path holds needle. A hole reads
// as zeros and needle holds no zero byte, so no match spans a hole; within
// a range, each MiB overlaps the next by len(needle)-1 bytes.
func fileHolds(path string, needle []byte) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	buf := make([]byte, sparseBufSize+len(needle)-1)
	for _, r := range dataRanges(f, st.Size()) {
		for pos := r.start; pos < r.end; pos += sparseBufSize {
			n, err := f.ReadAt(buf[:min(int64(len(buf)), r.end-pos)], pos)
			if bytes.Contains(buf[:n], needle) {
				return true, nil
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return false, err
			}
		}
	}
	return false, nil
}

// The canary scan still finds the value across a MiB boundary and after a
// hole, and finds nothing in a sparse file without it.
func TestFileHoldsFindsTheCanary(t *testing.T) {
	needle := []byte(sealedEnvCanary)
	for _, c := range []struct {
		name string
		size int64 // the file's length: past the written bytes is a hole
		at   int64 // where the value is written; -1 for nowhere
		want bool
	}{
		{"across a MiB boundary", 3 * sparseBufSize, sparseBufSize - 5, true},
		{"after a hole", 64 << 20, 40 << 20, true},
		{"at the end", 2 * sparseBufSize, 2*sparseBufSize - int64(len(needle)), true},
		{"nowhere", 64 << 20, -1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "disk.img")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt([]byte("ext4 superblock stand-in"), 0); err != nil {
				t.Fatal(err)
			}
			if c.at >= 0 {
				if _, err := f.WriteAt(needle, c.at); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Truncate(c.size); err != nil {
				t.Fatal(err)
			}
			f.Close()
			if got, err := fileHolds(path, needle); err != nil || got != c.want {
				t.Fatalf("fileHolds = %v, %v; want %v", got, err, c.want)
			}
		})
	}
	if _, err := fileHolds(filepath.Join(t.TempDir(), "gone"), needle); err == nil {
		t.Fatal("a missing file read as clean")
	}
}

// A create with a sealed env hands the guest the box in BOOT and measures
// its digest into PCR16 (env=); the box goes with the VM, its stopped
// disk and the start's BOOT, so the program gets its env back after a
// Stop and Start. DISK makes one more AWS call (DeriveSharedSecret). The
// host only ever holds the box: its value is in no file of the node.
func TestCreate_NitroConfidentialSealedEnv(t *testing.T) {
	init := &fakeInit{}
	f, _ := sealedEnvFixture(t, init)
	box := sealTestEnv(t, testEnvKey)
	if _, err := sealedEnvCreate(f, "sb-env", box); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !bytes.Equal(init.boots[0].SealedEnv, box) {
		t.Fatal("BOOT did not carry the sealed env")
	}
	m, ok := f.driver.guestMeasureOf("sb-env")
	if !ok || !bytes.Equal(m.SealedEnv, box) || m.awsCalls() != 3 {
		t.Fatalf("measure kept %+v", m)
	}
	if got := m.texts()[0]; !strings.HasSuffix(got, " env="+envbox.Digest(box)) {
		t.Fatalf("PCR16 text %q", got)
	}
	got := f.driver.attestRecorder.(*attestRecorder).results()
	if len(got) != 1 || !got[0].Verified {
		t.Fatalf("recorded %+v", got)
	}
	ctx := context.Background()
	if err := f.driver.Stop(ctx, "sb-env"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	manifest, err := f.driver.readSandboxSnapshotManifest("sb-env")
	if err != nil || manifest.GuestMeasure == nil || !bytes.Equal(manifest.GuestMeasure.SealedEnv, box) {
		t.Fatalf("the stopped folder's manifest lost the sealed env (%v)", err)
	}
	if err := f.driver.moveManifestRefusal("sb-env", manifest); err != nil {
		t.Fatalf("a node with the env key refuses the move: %v", err)
	}
	f.client.drives = map[string]firecracker.Drive{}
	if _, err := f.driver.StartWithIdentityEnv(ctx, "sb-env", "sb-env", "tok", func(context.Context) (map[string]string, error) { return nil, nil }); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(init.boots) != 2 || !bytes.Equal(init.boots[1].SealedEnv, box) {
		t.Fatal("the start's BOOT did not carry the sealed env")
	}
	noCanaryUnder(t, f.driver.cfg.RunDir)
}

// A sealed env this node's guest could not open is refused before any
// drive or VM: a node without KMS, the env key or the sealed profile, a
// box sealed to another env key, and one that is not a box.
func TestCreate_NitroConfidentialSealedEnvRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *driverFixture)
		box  func(t *testing.T) []byte
		want string
	}{
		{"no env key here", func(f *driverFixture) { f.driver.cfg.ConfidentialEnvKeyARN = "" }, nil, "does not open a sealed env"},
		{"an open node", func(f *driverFixture) { f.driver.cfg.NitroProfile = "open" }, nil, "does not open a sealed env"},
		{"another env key", nil, func(t *testing.T) []byte {
			return sealTestEnv(t, strings.Replace(testEnvKey, "0987dcba", "aaaaaaaa", 1))
		}, "confidential_unavailable: the sealed env is sealed to env key"},
		{"not a box", nil, func(*testing.T) []byte { return []byte("not a box") }, "sealed env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init := &fakeInit{}
			f, _ := sealedEnvFixture(t, init)
			if tc.edit != nil {
				tc.edit(f)
			}
			box := sealTestEnv(t, testEnvKey)
			if tc.box != nil {
				box = tc.box(t)
			}
			_, err := sealedEnvCreate(f, "sb-env", box)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(init.boots) != 0 || f.rootfs.builds+len(f.rootfs.drives) != 0 {
				t.Fatalf("Create = %v, want %q, and no drive or boot", err, tc.want)
			}
		})
	}
	// No KMS at all: the KMS checks refuse it first or the env check does,
	// either way before a VM.
	f, _ := sealedEnvFixture(t, &fakeInit{})
	f.driver.cfg.ConfidentialKMSKeyARN = ""
	if err := f.driver.checkSealedEnv("sb-1", sealTestEnv(t, testEnvKey)); !errors.Is(err, errNoSealedEnv) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("checkSealedEnv without KMS = %v", err)
	}
}

// A stopped sandbox with a sealed env starts, or moves to, only a node
// that opens it with the same env key: elsewhere its program would boot
// without its env.
func TestNitroConfidentialSealedEnvStartRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *driverFixture)
		want string
		// is is the error the refusal wraps, which sets its HTTP status
		// (apihttp: 501 not implemented, 409 confidential_unavailable).
		is error
	}{
		{"a node without the env key", func(f *driverFixture) { f.driver.cfg.ConfidentialEnvKeyARN = "" }, "does not open a sealed env",
			models.ErrRuntimeNotImplemented},
		{"a node with another env key", func(f *driverFixture) {
			f.driver.cfg.ConfidentialEnvKeyARN = strings.Replace(testEnvKey, "0987dcba", "bbbbbbbb", 1)
		}, "sealed to env key", models.ErrConfidentialUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init := &fakeInit{}
			f, _ := sealedEnvFixture(t, init)
			if _, err := sealedEnvCreate(f, "sb-env", sealTestEnv(t, testEnvKey)); err != nil {
				t.Fatal(err)
			}
			if err := f.driver.Stop(context.Background(), "sb-env"); err != nil {
				t.Fatal(err)
			}
			tc.edit(f)
			m, err := f.driver.readSandboxSnapshotManifest("sb-env")
			if err != nil {
				t.Fatal(err)
			}
			if err := f.driver.moveManifestRefusal("sb-env", m); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("moveManifestRefusal = %v, want %q", err, tc.want)
			}
			f.client.restOrder = nil
			_, err = f.driver.StartWithIdentityEnv(context.Background(), "sb-env", "sb-env", "tok", func(context.Context) (map[string]string, error) { return nil, nil })
			if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, tc.is) || len(init.boots) != 1 || len(f.client.restOrder) != 0 {
				t.Fatalf("Start = %v, want %q (%v), and no VM", err, tc.want, tc.is)
			}
		})
	}
}

// The box rides the measure's JSON (the stopped folder's manifest, the
// VM record) and BOOT's, as base64; a measure without one writes neither
// field, so records and BOOT lines from before sealed env read the same.
func TestGuestMeasureSealedEnvJSON(t *testing.T) {
	raw, err := json.Marshal(guestMeasure{SandboxID: "sb"})
	if err != nil || strings.Contains(string(raw), "sealed_env") {
		t.Fatalf("a measure without a sealed env: %s (%v)", raw, err)
	}
	boot, err := json.Marshal(guestBootConfig{})
	if err != nil || strings.Contains(string(boot), "sealed_env") {
		t.Fatalf("a BOOT without a sealed env: %s (%v)", boot, err)
	}
	if (guestMeasure{}).awsCalls() != 0 || (guestMeasure{KMS: &confidential.KMS{}}).awsCalls() != 2 {
		t.Fatal("awsCalls")
	}
}

// A start or create this node refuses for its KMS key, its issuer or its
// env key names the sandbox's own key (the caller's) and never this
// node's: the API sends these refusals whole, and a worker's key can be
// another customer's (a node shares only a fingerprint of it). This node's
// values go to its log, with the sandbox's id.
func TestConfidentialRefusalsNameNoNodeKey(t *testing.T) {
	const (
		nodeKMS    = "arn:aws:kms:eu-west-1:999988887777:key/node-kms-secret"
		nodeIssuer = "https://issuer.node-only.example/x"
		nodeEnv    = "arn:aws:kms:eu-west-1:999988887777:key/node-env-secret"
		kmsLine    = "refused a confidential sandbox whose disk key this node's KMS key or issuer cannot open"
		envLine    = "refused a sealed env sealed to another env key than this node's"
	)
	for _, tc := range []struct {
		name   string
		edit   func(f *driverFixture)
		create bool // refused at create, not at start
		own    string
		leaks  []string
		// logMsg names the refusal's own log line: its fields are checked
		// on that line alone, as other lines of a start name the sandbox too.
		logMsg string
	}{
		{"start: another KMS key", func(f *driverFixture) { f.driver.cfg.ConfidentialKMSKeyARN = nodeKMS }, false, testKMSKey, []string{nodeKMS, "999988887777"}, kmsLine},
		{"start: another issuer", func(f *driverFixture) { f.driver.cfg.IdentityIssuerURL = nodeIssuer }, false, testKMSKey, []string{nodeIssuer, "node-only"}, kmsLine},
		{"start: another env key", func(f *driverFixture) { f.driver.cfg.ConfidentialEnvKeyARN = nodeEnv }, false, testEnvKey, []string{nodeEnv, "999988887777"}, envLine},
		{"create: another env key", func(f *driverFixture) { f.driver.cfg.ConfidentialEnvKeyARN = nodeEnv }, true, testEnvKey, []string{nodeEnv, "999988887777"}, envLine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := sealedEnvFixture(t, &fakeInit{})
			// The create's toolbox probe runs in a goroutine of its own and
			// logs: into logs, while the test reads them (-race, 1 run in 30
			// to 40). It is log-only, and nothing here checks it.
			f.driver.toolboxTCPProbe = func(context.Context, string, string, *TapSlot, bool) {}
			var logs bytes.Buffer
			f.driver.logger = slog.New(slog.NewTextHandler(&logs, nil))
			var err error
			if tc.create {
				tc.edit(f)
				_, err = sealedEnvCreate(f, "sb-env", sealTestEnv(t, testEnvKey))
			} else {
				if _, err := sealedEnvCreate(f, "sb-env", sealTestEnv(t, testEnvKey)); err != nil {
					t.Fatal(err)
				}
				if err := f.driver.Stop(context.Background(), "sb-env"); err != nil {
					t.Fatal(err)
				}
				tc.edit(f)
				_, err = f.driver.StartWithIdentityEnv(context.Background(), "sb-env", "sb-env", "tok", func(context.Context) (map[string]string, error) { return nil, nil })
			}
			if !errors.Is(err, models.ErrConfidentialUnavailable) || !strings.Contains(err.Error(), tc.own) || !strings.Contains(err.Error(), "this node uses another") {
				t.Fatalf("refusal = %v, want confidential_unavailable naming the sandbox's own key %s", err, tc.own)
			}
			line := logLineWith(logs.String(), tc.logMsg)
			for _, leak := range tc.leaks {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("the refusal names this node's %q: %v", leak, err)
				}
				if !strings.Contains(line, leak) {
					t.Errorf("the refusal's log line lacks %q: %q\n%s", leak, line, logs.String())
				}
			}
			if !strings.Contains(line, "sandbox_id=sb-env") {
				t.Errorf("the refusal's log line does not name the sandbox: %q\n%s", line, logs.String())
			}
		})
	}
}

// logLineWith is the first line of logs that holds msg, or "": a check of
// one log line's fields that other lines cannot satisfy for it.
func logLineWith(logs, msg string) string {
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, msg) {
			return line
		}
	}
	return ""
}
