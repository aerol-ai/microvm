package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeReleaser stands in for the service: a nonce, then the token sealed
// to the guest's key (here, any bytes: the fake init only passes them on).
type fakeReleaser struct {
	mu       sync.Mutex
	nonceErr error
	relErr   error
	nonces   []string
	releases []string
	answers  [][]byte
}

func (r *fakeReleaser) GuestReleaseNonce(_ context.Context, sandboxID string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nonces = append(r.nonces, sandboxID)
	if r.nonceErr != nil {
		return nil, r.nonceErr
	}
	return bytes.Repeat([]byte{0x4E}, 41), nil
}

func (r *fakeReleaser) ReleaseGuestToken(_ context.Context, sandboxID string, nonce, nsmAnswer []byte) (sbruntime.GuestRelease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releases = append(r.releases, sandboxID)
	r.answers = append(r.answers, nsmAnswer)
	if r.relErr != nil {
		return sbruntime.GuestRelease{}, r.relErr
	}
	if !bytes.Equal(nonce, bytes.Repeat([]byte{0x4E}, 41)) {
		return sbruntime.GuestRelease{}, errors.New("another nonce")
	}
	return sbruntime.GuestRelease{Sealed: []byte("sealed for " + sandboxID), Expires: time.Now().Add(time.Hour)}, nil
}

// kmsFixture is a confidential node with SB_CONFIDENTIAL_KMS_KEY_ARN and a
// sealed profile, its releaser and its fake init.
func kmsFixture(t *testing.T, init *fakeInit) (*driverFixture, *fakeReleaser) {
	t.Helper()
	f := confidentialFixture(t, init)
	f.driver.cfg.NitroProfile = "sealed"
	f.driver.cfg.ConfidentialKMSKeyARN = testKMSKey
	f.driver.cfg.IdentityIssuerURL = "https://id.example.com"
	r := &fakeReleaser{}
	f.driver.SetGuestReleaser(r)
	return f, r
}

// kmsCreate creates id on a KMS node; diskGB, when given, is the request's
// disk size (the default is confidentialDefaultDiskGB).
func kmsCreate(f *driverFixture, id string, diskGB ...int) (*models.SandboxRuntimeState, error) {
	ctx := sbruntime.WithCreateOwner(context.Background(), "team:acme")
	req := models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: testKMSRole},
	}
	if len(diskGB) > 0 {
		req.DiskGB = diskGB[0]
	}
	return f.driver.Create(ctx, req, id, "tok", nil)
}

// A create on a KMS node: BOOT names where the disk key lives and the
// sealed profile; the attestation is on a server's nonce; DISK carries the
// token the server sealed to the guest's key; the wrapped disk key the
// guest's first boot made is kept with the VM.
func TestCreate_NitroConfidentialWithKMS(t *testing.T) {
	init := &fakeInit{}
	f, r := kmsFixture(t, init)
	if _, err := kmsCreate(f, "sb-kms"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	boot := init.boots[0]
	if boot.KMS == nil || boot.KMS.KeyARN != testKMSKey || boot.KMS.RoleARN != testKMSRole || boot.KMS.Region != "eu-west-1" ||
		boot.Profile != "sealed" || boot.WrappedKey != "" {
		t.Fatalf("BOOT %+v", boot)
	}
	if strings.Join(init.reqs, ",") != "BOOT,ATTEST,DISK,DONE" || len(r.nonces) != 1 || len(r.releases) != 1 {
		t.Fatalf("requests %v, nonces %v, releases %v", init.reqs, r.nonces, r.releases)
	}
	if init.sealed[0] != base64.StdEncoding.EncodeToString([]byte("sealed for sb-kms")) {
		t.Fatalf("DISK carried %q, not the sealed token", init.sealed[0])
	}
	m, ok := f.driver.guestMeasureOf("sb-kms")
	if !ok || m.WrappedKey != base64.StdEncoding.EncodeToString([]byte("wrapped by "+testKMSKey)) || m.KMS == nil {
		t.Fatalf("measure kept %+v", m)
	}
	got := f.driver.attestRecorder.(*attestRecorder).results()
	if len(got) != 1 || !got[0].Verified || got[0].PCR19 != wantPCR(m.KMS.Text()) || got[0].Nonce != strings.Repeat("4e", 41) {
		t.Fatalf("recorded %+v", got)
	}
}

// What a KMS node refuses or fails on.
func TestCreate_NitroConfidentialWithKMSFails(t *testing.T) {
	t.Run("no role to assume", func(t *testing.T) {
		f, _ := kmsFixture(t, &fakeInit{})
		_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
			Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		}, "sb-kms", "tok", nil)
		if !errors.Is(err, errConfidentialKMSIdentity) || f.rootfs.builds+len(f.rootfs.drives) != 0 {
			t.Fatalf("Create = %v", err)
		}
	})
	t.Run("nothing releases on this node", func(t *testing.T) {
		f, _ := kmsFixture(t, &fakeInit{})
		f.driver.SetGuestReleaser(nil)
		if _, err := kmsCreate(f, "sb-kms"); err == nil || !strings.Contains(err.Error(), "nothing releases") {
			t.Fatalf("Create = %v", err)
		}
	})
	for _, tc := range []struct {
		name  string
		init  *fakeInit
		edit  func(r *fakeReleaser)
		want  string
		check string
	}{
		{"no nonce from a server", &fakeInit{}, func(r *fakeReleaser) { r.nonceErr = errors.New("no server") }, "a nonce for the release: no server", "release_refused"},
		{"the server refuses the release", &fakeInit{}, func(r *fakeReleaser) { r.relErr = errors.New("PCR16 is not image") }, "the release of the sandbox's token: PCR16", "release_refused"},
		{"a first boot with no wrapped key", &fakeInit{ready: "READY"}, nil, "gave no wrapped disk key", "guest_failed"},
		{"a wrapped key that is not base64", &fakeInit{ready: "READY !!"}, nil, "gave no wrapped disk key", "guest_failed"},
		{"the guest hangs up at DISK", &fakeInit{hangUpOn: "DISK"}, nil, "DISK: ", "guest_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := kmsFixture(t, tc.init)
			if tc.edit != nil {
				tc.edit(r)
			}
			if _, err := kmsCreate(f, "sb-kms"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Create = %v, want %q", err, tc.want)
			}
			if got := f.driver.attestRecorder.(*attestRecorder).results(); len(got) != 1 || got[0].Check != tc.check {
				t.Fatalf("recorded %+v, want %s", got, tc.check)
			}
			if _, ok := f.driver.guestMeasureOf("sb-kms"); ok {
				t.Fatal("a failed create kept a measure")
			}
		})
	}
}

// On a KMS node a confidential sandbox stops and starts. The stop keeps
// the encrypted disk, and the manifest keeps the measure with the wrapped
// disk key (never the image drive). The start boots the measured guest
// again: the same PCR16-19 measures but this node's agent, on a drive that
// holds only the agent, with the wrapped key in BOOT and the token
// released again on a server's nonce; the guest makes no new key.
func TestNitroConfidentialKMSStopAndStart(t *testing.T) {
	init := &fakeInit{}
	f, r := kmsFixture(t, init)
	ctx := context.Background()
	if _, err := kmsCreate(f, "sb-kms"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	created, _ := f.driver.guestMeasureOf("sb-kms")
	if err := f.driver.Stop(ctx, "sb-kms"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	m, err := f.driver.readSandboxSnapshotManifest("sb-kms")
	if err != nil || m.GuestMeasure == nil || *m.GuestMeasure.KMS != *created.KMS || m.GuestMeasure.WrappedKey != created.WrappedKey || m.HasOverlay {
		t.Fatalf("manifest %+v (%v)", m, err)
	}
	if err := f.driver.Stop(ctx, "sb-kms"); err != nil {
		t.Fatalf("a retried Stop: %v", err)
	}
	f.client.drives = map[string]firecracker.Drive{}
	state, err := f.driver.StartWithIdentityEnv(ctx, "sb-kms", "sb-kms", "tok", func(context.Context) (map[string]string, error) { return nil, nil })
	if err != nil || state.Status != models.SandboxStatusStarted {
		t.Fatalf("Start = %+v, %v", state, err)
	}
	if len(init.boots) != 2 || len(r.nonces) != 2 || len(r.releases) != 2 {
		t.Fatalf("boots %d, nonces %v, releases %v", len(init.boots), r.nonces, r.releases)
	}
	boot := init.boots[1]
	agent := sha256.Sum256([]byte("x")) // the fixture's toolboxd
	if boot.WrappedKey != created.WrappedKey || *boot.KMS != *created.KMS || boot.Image != created.Image || boot.Profile != "sealed" ||
		boot.Agent != "sha256:"+hex.EncodeToString(agent[:]) {
		t.Fatalf("the start's BOOT %+v, the create's measure %+v", boot, created)
	}
	if strings.Join(init.reqs, ",") != "BOOT,ATTEST,DISK,DONE,BOOT,ATTEST,DISK,DONE" || init.sealed[1] != base64.StdEncoding.EncodeToString([]byte("sealed for sb-kms")) {
		t.Fatalf("requests %v, DISK %v", init.reqs, init.sealed)
	}
	drive, ok := f.client.drives[imageDriveID]
	if !ok || !drive.IsReadOnly {
		t.Fatalf("drives %+v: want the read-only agent drive", f.client.drives)
	}
	if got, ok := f.driver.guestMeasureOf("sb-kms"); !ok || got.WrappedKey != created.WrappedKey || got.Agent != boot.Agent {
		t.Fatalf("the started VM's measure %+v", got)
	}
	if got := f.driver.attestRecorder.(*attestRecorder).results(); len(got) != 2 || !got[1].Verified {
		t.Fatalf("recorded %+v", got)
	}
}

// A start whose guest hangs up at DISK fails, and the failure is
// recorded as the guest's.
func TestNitroConfidentialKMSStartGuestFails(t *testing.T) {
	init := &fakeInit{hangUpOn: "DISK", hangUpBoot: 2}
	f, _ := kmsFixture(t, init)
	ctx := context.Background()
	if _, err := kmsCreate(f, "sb-kms"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.driver.Stop(ctx, "sb-kms"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	f.client.drives = map[string]firecracker.Drive{}
	if _, err := f.driver.StartWithIdentityEnv(ctx, "sb-kms", "sb-kms", "tok", func(context.Context) (map[string]string, error) { return nil, nil }); err == nil || !strings.Contains(err.Error(), "DISK: ") {
		t.Fatalf("Start = %v", err)
	}
	if got := f.driver.attestRecorder.(*attestRecorder).results(); len(got) != 2 || got[1].Verified || got[1].Check != "guest_failed" {
		t.Fatalf("recorded %+v", got)
	}
}

// What a confidential start refuses before it spends anything: a disk
// stopped with no wrapped key, a node whose key or issuer changed since,
// a node that releases nothing. A changed key or issuer is the caller's to
// act on (start it where they are the create's): confidential_unavailable,
// which the API sends whole, as for the sealed env's key.
func TestNitroConfidentialStartRefuses(t *testing.T) {
	for _, tc := range []struct {
		name        string
		edit        func(f *driverFixture, m *sandboxSnapshotManifest)
		want        string
		unavailable bool
	}{
		{"no wrapped key", func(_ *driverFixture, m *sandboxSnapshotManifest) { m.GuestMeasure.WrappedKey = "" }, "cannot stop or start", false},
		{"no measure", func(_ *driverFixture, m *sandboxSnapshotManifest) { m.GuestMeasure = nil }, "cannot stop or start", false},
		{"another key", func(f *driverFixture, _ *sandboxSnapshotManifest) {
			f.driver.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/another"
		}, "this node uses another KMS key or issuer", true},
		{"another issuer", func(f *driverFixture, _ *sandboxSnapshotManifest) {
			f.driver.cfg.IdentityIssuerURL = "https://id2.example.com"
		}, "SB_IDENTITY_ISSUER_URL are the create's", true},
		{"nothing releases", func(f *driverFixture, _ *sandboxSnapshotManifest) { f.driver.SetGuestReleaser(nil) }, "nothing releases", false},
		{"no agent", func(f *driverFixture, _ *sandboxSnapshotManifest) { f.driver.cfg.ToolboxBinaryPath = "" }, "SB_TOOLBOX_BINARY_PATH", false},
		{"the agent is gone", func(f *driverFixture, _ *sandboxSnapshotManifest) {
			f.driver.cfg.ToolboxBinaryPath = filepath.Join(f.driver.cfg.ToolboxBinaryPath+".gone", "toolboxd")
		}, "the agent drive", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init := &fakeInit{}
			f, _ := kmsFixture(t, init)
			if _, err := kmsCreate(f, "sb-kms"); err != nil {
				t.Fatal(err)
			}
			if err := f.driver.Stop(context.Background(), "sb-kms"); err != nil {
				t.Fatal(err)
			}
			m, err := f.driver.readSandboxSnapshotManifest("sb-kms")
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(f, m)
			_, _, _, _, _, manifestPath := f.driver.sandboxSnapshotPaths("sb-kms")
			raw, _ := json.Marshal(m)
			if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			f.client.restOrder = nil
			_, err = f.driver.StartWithIdentityEnv(context.Background(), "sb-kms", "sb-kms", "tok", func(context.Context) (map[string]string, error) { return nil, nil })
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(init.boots) != 1 || len(f.client.restOrder) != 0 {
				t.Fatalf("Start = %v, want %q, and no VM", err, tc.want)
			}
			if errors.Is(err, models.ErrConfidentialUnavailable) != tc.unavailable {
				t.Fatalf("Start = %v: confidential_unavailable %v, want %v", err, !tc.unavailable, tc.unavailable)
			}
		})
	}
}

// The agent drive holds one entry, the agent, and its hash.
func TestWriteAgentDrive(t *testing.T) {
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "toolboxd")
	if err := os.WriteFile(agentPath, []byte("the agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "image.drive")
	size, agent, err := writeAgentDrive(agentPath, path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("the agent"))
	st, _ := os.Stat(path)
	if agent != "sha256:"+hex.EncodeToString(sum[:]) || size != st.Size() || size%512 != 0 {
		t.Fatalf("size %d (file %d), agent %s", size, st.Size(), agent)
	}
	raw, _ := os.ReadFile(path)
	tr := tar.NewReader(bytes.NewReader(raw))
	hdr, err := tr.Next()
	if err != nil || hdr.Name != "agent" || hdr.Typeflag != tar.TypeReg {
		t.Fatalf("entry %+v, %v", hdr, err)
	}
	body, _ := io.ReadAll(tr)
	if string(body) != "the agent" {
		t.Fatalf("body %q", body)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("a second entry: %v", err)
	}
	// A file or a link left at the path is replaced, never written through.
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if again, _, err := writeAgentDrive(agentPath, path); err != nil || again != size {
		t.Fatalf("over a link: %d, %v", again, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("wrote through a link: %q", b)
	}
	// It needs the agent.
	if _, _, err := writeAgentDrive(filepath.Join(dir, "missing"), filepath.Join(dir, "other")); err == nil {
		t.Fatal("no agent, yet a drive")
	}
	// A folder left at the path is not emptied; a path in no folder and an
	// agent that is a folder make no drive.
	full := filepath.Join(dir, "full")
	if err := os.MkdirAll(filepath.Join(full, "kept"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ agent, path string }{
		"a folder at the path": {agentPath, full},
		"no folder":            {agentPath, filepath.Join(dir, "gone", "image.drive")},
		"an agent folder":      {full, filepath.Join(dir, "from-a-folder.drive")},
	} {
		if _, _, err := writeAgentDrive(tc.agent, tc.path); err == nil {
			t.Errorf("%s: a drive was written", name)
		}
	}
	if _, err := os.Stat(filepath.Join(full, "kept")); err != nil {
		t.Fatalf("the folder at the path lost its file: %v", err)
	}
}

// bootOpener is the service's runtime.EgressOpener as the driver sees it:
// it records the address the driver reported and what the guest had been
// asked when the driver asked for the egress.
type bootOpener struct {
	init *fakeInit
	err  error

	mu       sync.Mutex
	known    []string
	released []string
	opened   []string // init's requests so far, at each OpenEgress
}

func (o *bootOpener) AddressKnown(ip string) {
	o.mu.Lock()
	o.known = append(o.known, ip)
	o.mu.Unlock()
}

func (o *bootOpener) ReleasingAddress(ip string) {
	o.mu.Lock()
	o.released = append(o.released, ip)
	o.mu.Unlock()
}

func (o *bootOpener) OpenEgress(context.Context) error {
	o.init.mu.Lock()
	reqs := strings.Join(o.init.reqs, ",")
	o.init.mu.Unlock()
	o.mu.Lock()
	o.opened = append(o.opened, reqs)
	o.mu.Unlock()
	return o.err
}

// A KMS guest calls STS and KMS on DISK, inside the create and the start:
// each time the driver asks for the sandbox's egress after it reported the
// address and before it sends DISK. Asked for nothing else, and a refusal
// fails the boot before DISK.
func TestNitroConfidentialKMSOpensEgressBeforeDisk(t *testing.T) {
	init := &fakeInit{}
	f, _ := kmsFixture(t, init)
	o := &bootOpener{init: init}
	ctx := sbruntime.WithAddressObserver(sbruntime.WithCreateOwner(context.Background(), "team:acme"), o)
	req := models.CreateSandboxRequest{Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: testKMSRole}}
	state, err := f.driver.Create(ctx, req, "sb-kms", "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(o.known) != 1 || o.known[0] != state.ContainerIP || len(o.opened) != 1 || o.opened[0] != "BOOT,ATTEST" {
		t.Fatalf("create: reported %v (VM at %s), opened with the guest at %v", o.known, state.ContainerIP, o.opened)
	}
	if err := f.driver.Stop(context.Background(), "sb-kms"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	f.client.drives = map[string]firecracker.Drive{}
	state, err = f.driver.StartWithIdentityEnv(ctx, "sb-kms", "sb-kms", "tok", func(context.Context) (map[string]string, error) { return nil, nil })
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(o.known) != 2 || o.known[1] != state.ContainerIP || len(o.opened) != 2 || o.opened[1] != "BOOT,ATTEST,DISK,DONE,BOOT,ATTEST" {
		t.Fatalf("start: reported %v (VM at %s), opened with the guest at %v", o.known, state.ContainerIP, o.opened)
	}

	// The egress cannot be opened: no DISK, and the create fails.
	init2 := &fakeInit{}
	f2, _ := kmsFixture(t, init2)
	o2 := &bootOpener{init: init2, err: errors.New("the gateway did not take the address")}
	ctx2 := sbruntime.WithAddressObserver(sbruntime.WithCreateOwner(context.Background(), "team:acme"), o2)
	if _, err := f2.driver.Create(ctx2, req, "sb-kms2", "tok", nil); err == nil || !strings.Contains(err.Error(), o2.err.Error()) {
		t.Fatalf("Create = %v, want the opener's error", err)
	}
	if strings.Contains(strings.Join(init2.reqs, ","), "DISK") || len(o2.released) != 1 {
		t.Fatalf("the guest was asked %v; released %v", init2.reqs, o2.released)
	}
}
