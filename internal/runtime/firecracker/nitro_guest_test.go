package firecracker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	nat "github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
)

// wantPCR is a PCR measured once with text, computed here on its own:
// SHA-384(48 zero bytes || SHA-384(text)), AWS's recipe for PCR0-4.
func wantPCR(text string) string {
	inner := sha512.Sum384([]byte(text))
	outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	return hex.EncodeToString(outer[:])
}

const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

const (
	testKMSRole = "arn:aws:iam::111122223333:role/team-acme"
	testKMSKey  = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
)

// imageText is PCR16's text for a guest that verified the image digest
// with the fake builder's agent and runs the image's own command.
func imageText(digest string) string {
	return "aerolvm-image/3 disk=guest-verified digest=" + digest + " agent=" + testAgentDigest + " cmd=image env=none"
}

// testCmdText is PCR16's cmd= for argv, computed here on its own: the
// SHA-256 of "aerolvm-argv/1", the count and each argument, each count
// and length a big-endian uint32.
func testCmdText(argv []string) string {
	if len(argv) == 0 {
		return "image"
	}
	b := []byte("aerolvm-argv/1")
	b = binary.BigEndian.AppendUint32(b, uint32(len(argv)))
	for _, a := range argv {
		b = binary.BigEndian.AppendUint32(b, uint32(len(a)))
		b = append(b, a...)
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestGuestMeasure(t *testing.T) {
	d := &Driver{}
	m, err := d.newGuestMeasure(models.CreateSandboxRequest{Image: "docker.io/library/alpine@" + testDigest}, "sb-1", "team:acme")
	if err != nil || !reflect.DeepEqual(m, guestMeasure{SandboxID: "sb-1", Owner: "team:acme", Image: testDigest, Profile: "open"}) {
		t.Fatalf("measure = %+v, %v", m, err)
	}
	m.Agent = testAgentDigest
	texts := m.texts()
	want := [4]string{
		imageText(testDigest),
		"aerolvm-profile/1 name=open",
		"aerolvm-sandbox/1 id=sb-1 owner=team:acme",
		"aerolvm-kms/1 none",
	}
	if texts != want {
		t.Fatalf("texts = %q, want %q", texts, want)
	}
	for i, p := range m.pcrs() {
		if p != wantPCR(want[i]) {
			t.Errorf("PCR%d = %s, want %s", 16+i, p, wantPCR(want[i]))
		}
	}
	// No owner: an empty one.
	m, _ = d.newGuestMeasure(models.CreateSandboxRequest{Image: "alpine@" + testDigest}, "sb-2", "")
	if got := m.texts(); got[2] != "aerolvm-sandbox/1 id=sb-2 owner=" {
		t.Fatalf("texts = %q", got)
	}
	// A sealed node with KMS: the profile and where the disk key lives.
	k := &Driver{cfg: Config{Backend: config.FirecrackerBackendNitro, NitroMode: config.FirecrackerNitroModeConfidential,
		NitroProfile: "sealed", ConfidentialKMSKeyARN: testKMSKey, IdentityIssuerURL: "https://id.example.com"}}
	m, err = k.newGuestMeasure(models.CreateSandboxRequest{Image: "alpine@" + testDigest,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: testKMSRole}}, "sb-3", "team:acme")
	if err != nil || m.Profile != "sealed" || m.KMS == nil || m.KMS.Region != "eu-west-1" || m.KMS.RoleARN != testKMSRole {
		t.Fatalf("a KMS measure = %+v, %v", m, err)
	}
	if got := m.texts(); got[3] != "aerolvm-kms/1 region=eu-west-1 role="+testKMSRole+" key="+testKMSKey+" issuer=https://id.example.com" {
		t.Fatalf("PCR19's text = %q", got[3])
	}
	for name, req := range map[string]models.CreateSandboxRequest{
		"no identity":           {Image: "alpine@" + testDigest},
		"no role":               {Image: "alpine@" + testDigest, Identity: &models.IdentityRequest{RoleTag: "deploy"}},
		"a role that is a user": {Image: "alpine@" + testDigest, Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:user/x"}},
	} {
		if _, err := k.newGuestMeasure(req, "sb-4", ""); err == nil {
			t.Errorf("%s: a KMS measure", name)
		}
	}
	if got := measurePCR("x"); got != wantPCR("x") || len(got) != 96 {
		t.Fatalf("measurePCR = %s", got)
	}
}

func TestPulledDigest(t *testing.T) {
	for image, want := range map[string]string{
		"alpine@" + testDigest:                      testDigest,
		"ghcr.io/acme/app:1.0@" + testDigest:        testDigest,
		"docker://alpine@" + testDigest:             testDigest,
		"alpine:3.20":                               "",
		"alpine@sha256:short":                       "",
		"alpine@sha512:" + strings.Repeat("1", 128): "",
		"oci-archive:/x/img.tar@" + testDigest:      "",
		"":                                          "",
	} {
		if got := pulledDigest(image); got != want {
			t.Errorf("pulledDigest(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestGuestBootConfig(t *testing.T) {
	slot := &TapSlot{TapName: "fctap0", GuestIP: "172.16.0.6", HostIP: "172.16.0.5", CIDR: "172.16.0.4/30", VsockCID: 7}
	m := guestMeasure{SandboxID: "sb-1", Owner: "o", Image: testDigest, Agent: testAgentDigest, Profile: "open"}
	cfg, err := guestBoot(m, slot, "tok'en")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SandboxID != "sb-1" || cfg.Owner != "o" || cfg.Image != testDigest || cfg.Agent != testAgentDigest || cfg.Profile != "open" ||
		cfg.Disk != "vda" || cfg.ImageDrive != "vdb" || cfg.KMS != nil || cfg.WrappedKey != "" {
		t.Fatalf("config %+v", cfg)
	}
	if cfg.Network != (guestBootNetwork{MAC: "02:00:00:00:00:07", Address: "172.16.0.6/30", Gateway: "172.16.0.5"}) {
		t.Fatalf("network %+v", cfg.Network)
	}
	// The variables of the env file a KVM VM gets baked into its disk, as
	// a map: no shell reads them.
	want := map[string]string{"SB_TOOLBOX_TOKEN": "tok'en", "SB_TOOLBOX_PORT": "2280", "SB_TOOLBOX_GUEST_IP": "172.16.0.6",
		"SB_TOOLBOX_GATEWAY_IP": "172.16.0.5", "SB_TOOLBOX_NETMASK": "255.255.255.252", "SB_TOOLBOX_PREFIX_LEN": "30"}
	if fmt.Sprint(cfg.AgentEnv) != fmt.Sprint(want) || cfg.ResolvConf == "" {
		t.Fatalf("agent env %v (want %v), resolv %q", cfg.AgentEnv, want, cfg.ResolvConf)
	}
	if _, err := guestBoot(m, &TapSlot{}, "tok"); err == nil {
		t.Fatal("a slot with no address gave a boot config")
	}
}

// testGuestCA is the test Nitro PKI that signs the fake init's documents,
// its signing certificate in date for a year either side of now. The
// driver under test pins its root (attestingDriver).
var testGuestCA = sync.OnceValue(func() *nat.CA {
	now := time.Now()
	return nat.NewCA(&testing.T{}, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
})

// fakeInit plays cmd/aerolvm-guest-init's side of the talk on the VM's
// vsock.sock_5000. Its zero value answers as a good init does, with a
// document testGuestCA signs: the published PCR0-2 and PCR6, the BOOT's
// PCR16-18, the nonce asked for, made now.
type fakeInit struct {
	hello    string // the hello line; "" is protocol 5
	measured string // the answer to BOOT; "" is the right PCRs
	doc      string // the answer to ATTEST; "" is a signed document
	ready    string // the answer to DISK; "" is READY (with a wrapped key on a first boot with KMS)
	bye      string // the answer to DONE; "" is BYE
	silent   bool   // dial, then say nothing
	hold     time.Duration
	// hangUpOn: the request the init hangs up on instead of answering,
	// on boot hangUpBoot (0: every boot).
	hangUpOn   string
	hangUpBoot int
	// docEdit changes the document before it is signed; nsm, when set, is
	// the NSM's whole answer instead.
	docEdit func(*nat.Doc)
	nsm     func(nonce []byte) []byte

	mu     sync.Mutex
	boots  []guestBootConfig
	reqs   []string
	sealed []string // each DISK's argument
}

// pcrsFor are the PCR16-19 values a good guest of cfg measures.
// testEnvText is PCR16's env= as the guest writes it: none, or the box's
// sha256, worked out here by hand.
func testEnvText(box []byte) string {
	if len(box) == 0 {
		return "none"
	}
	sum := sha256.Sum256(box)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func pcrsFor(cfg guestBootConfig) [4]string {
	kms := "aerolvm-kms/1 none"
	if cfg.KMS != nil {
		kms = cfg.KMS.Text()
	}
	return [4]string{
		wantPCR("aerolvm-image/3 disk=guest-verified digest=" + cfg.Image + " agent=" + cfg.Agent + " cmd=" + testCmdText(cfg.Command) + " env=" + testEnvText(cfg.SealedEnv)),
		wantPCR("aerolvm-profile/1 name=" + cfg.Profile),
		wantPCR("aerolvm-sandbox/1 id=" + cfg.SandboxID + " owner=" + cfg.Owner),
		wantPCR(kms),
	}
}

// nsmAnswer is the NSM's answer to an ATTEST with nonce (hex) after the
// last BOOT.
func (g *fakeInit) nsmAnswer(nonceHex string) []byte {
	nonce, _ := hex.DecodeString(nonceHex)
	if g.nsm != nil {
		return g.nsm(nonce)
	}
	g.mu.Lock()
	var cfg guestBootConfig
	if len(g.boots) > 0 {
		cfg = g.boots[len(g.boots)-1]
	}
	g.mu.Unlock()
	pcrs := map[int][]byte{}
	for i, h := range pcrsFor(cfg) {
		pcrs[16+i] = hexBytes(h)
	}
	for i, h := range publishedGuestPCRs {
		pcrs[i] = hexBytes(h)
	}
	d := nat.Doc{Timestamp: time.Now(), PCRs: pcrs, Nonce: nonce}
	if g.docEdit != nil {
		g.docEdit(&d)
	}
	return nat.NSMAnswer(testGuestCA().Sign(&testing.T{}, d))
}

func hexBytes(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		panic(err)
	}
	return b
}

// attestRecorder keeps every result the driver records.
type attestRecorder struct {
	mu  sync.Mutex
	got []sbruntime.GuestAttestation
}

func (r *attestRecorder) RecordGuestAttestation(_ context.Context, rec sbruntime.GuestAttestation) {
	r.mu.Lock()
	r.got = append(r.got, rec)
	r.mu.Unlock()
}

func (r *attestRecorder) results() []sbruntime.GuestAttestation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// attestingDriver makes d check documents against testGuestCA's root and
// record into a new recorder.
func attestingDriver(d *Driver) *attestRecorder {
	d.guestAttest.root = testGuestCA().RootSHA256()
	rec := &attestRecorder{}
	d.SetGuestAttestationRecorder(rec)
	return rec
}

func (g *fakeInit) serve(t *testing.T, path string) {
	var c net.Conn
	var err error
	for i := 0; i < 400; i++ {
		if c, err = net.Dial("unix", path); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Errorf("fake init: dial %s: %v", path, err)
		return
	}
	defer c.Close()
	if g.silent {
		time.Sleep(g.hold)
		return
	}
	hello := g.hello
	if hello == "" {
		hello = "AEROLVM-GUEST-INIT 6 6.18.62"
	}
	if _, err := c.Write([]byte(hello + "\n")); err != nil {
		return
	}
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		g.mu.Lock()
		g.reqs = append(g.reqs, strings.SplitN(line, " ", 2)[0])
		boot := len(g.boots)
		g.mu.Unlock()
		if g.hangUpOn != "" && strings.SplitN(line, " ", 2)[0] == g.hangUpOn && (g.hangUpBoot == 0 || g.hangUpBoot == boot) {
			return
		}
		var answer string
		switch cmd, arg, _ := strings.Cut(line, " "); cmd {
		case "BOOT":
			raw, _ := base64.StdEncoding.DecodeString(arg)
			var cfg guestBootConfig
			if err := json.Unmarshal(raw, &cfg); err != nil {
				answer = "ERR boot config: not JSON"
				break
			}
			g.mu.Lock()
			g.boots = append(g.boots, cfg)
			g.mu.Unlock()
			answer = g.measured
			if answer == "" {
				p := pcrsFor(cfg)
				answer = "MEASURED " + strings.Join(p[:], " ")
			}
		case "ATTEST":
			answer = g.doc
			if answer == "" {
				answer = "DOC " + base64.StdEncoding.EncodeToString(g.nsmAnswer(arg))
			}
		case "DISK":
			g.mu.Lock()
			g.sealed = append(g.sealed, arg)
			cfg := g.boots[len(g.boots)-1]
			g.mu.Unlock()
			answer = g.ready
			if answer == "" {
				answer = "READY"
				if cfg.KMS != nil && cfg.WrappedKey == "" {
					answer += " " + base64.StdEncoding.EncodeToString([]byte("wrapped by "+cfg.KMS.KeyARN))
				}
			}
		case "DONE":
			answer = g.bye
			if answer == "" {
				answer = "BYE"
			}
		default:
			answer = "ERR unknown request"
		}
		if _, err := c.Write([]byte(answer + "\n")); err != nil {
			return
		}
	}
}

// shortDir is a folder whose paths fit a Unix socket's 104 bytes on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "fcg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// confidentialFixture is a driver fixture on a Nitro node in confidential
// mode, whose fake VM runs init (a fake aerolvm-guest-init) at
// InstanceStart.
func confidentialFixture(t *testing.T, init *fakeInit) *driverFixture {
	t.Helper()
	f := newDriverFixture(t)
	f.driver.cfg.RunDir = shortDir(t)
	f.driver.cfg.Backend = "nitro"
	f.driver.cfg.NitroMode = "confidential"
	attestingDriver(f.driver)
	dir := t.TempDir()
	f.driver.cfg.NitroEIF = filepath.Join(dir, "nitro-guest_x86_64.eif")
	f.driver.cfg.ToolboxBinaryPath = filepath.Join(dir, "toolboxd")
	for _, p := range []string{f.driver.cfg.NitroEIF, f.driver.cfg.ToolboxBinaryPath} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	f.client.onAction = func(a firecracker.Action) {
		if a.ActionType != firecracker.ActionInstanceStart || !f.driver.confidential() {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			init.serve(t, filepath.Join(f.vmm.runDir, hostVsockUDSName+"_5000"))
		}()
	}
	return f
}

// A confidential create boots the measured guest as it is (the EIF, no
// boot args, no root= drive), hands its init the sandbox over vsock, and
// keeps the boot's attestation next to the VM; the disk gets only the
// agent, not the per-sandbox files the init writes itself.
func TestCreate_NitroConfidentialBootsTheMeasuredGuest(t *testing.T) {
	init := &fakeInit{}
	f := confidentialFixture(t, init)
	var logs bytes.Buffer
	f.driver.logger = slog.New(slog.NewTextHandler(&logs, nil))
	// The create's TCP probe runs on after Create returns and logs into the
	// same buffer the test reads: a data race under -race (1 run in 8 on
	// main at da075be86). The probe is not under test here.
	f.driver.toolboxTCPProbe = func(context.Context, string, string, *TapSlot, bool) {}
	timed, timing := createtiming.With(context.Background())
	ctx := sbruntime.WithCreateOwner(timed, "team:acme")
	state, err := f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
	}, "sb-conf", "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if state.ContainerIP != "172.16.0.2" {
		t.Fatalf("state = %+v", state)
	}
	c := f.client
	if c.bs == nil || c.bs.KernelImagePath != f.driver.cfg.NitroEIF || c.bs.BootArgs != "" || c.bs.InitrdPath != "" {
		t.Fatalf("boot source %+v: want the EIF, no boot args, no initrd", c.bs)
	}
	if root := c.drives[rootDriveID]; root.IsRootDevice || root.PathOnHost == "" {
		t.Fatalf("root drive %+v: the init mounts it, so no root= for it", root)
	}
	if c.enclave == nil || c.enclave.DirectMode || c.enclave.DebugMode || !c.enclave.CPUOvercommit {
		t.Fatalf("enclave %+v: want confidential, no debug, overcommit", c.enclave)
	}
	if enc, start := slices.Index(c.restOrder, "PutEnclave"), slices.Index(c.restOrder, "Action:"+firecracker.ActionInstanceStart); enc < 0 || enc != start-1 {
		t.Fatalf("PUT /enclave must be the last call before InstanceStart: %v", c.restOrder)
	}
	// No disk built by the host: the image drive (by digest, the agent
	// last) and an empty disk, the image drive read-only in the second
	// slot.
	if f.rootfs.builds != 0 || len(f.rootfs.drives) != 1 {
		t.Fatalf("rootfs builds %d, image drives %d: want 0 and 1", f.rootfs.builds, len(f.rootfs.drives))
	}
	if d := f.rootfs.drives[0]; d.ImageRef != "docker://alpine@"+testDigest || d.Digest != testDigest || d.AgentPath != f.driver.cfg.ToolboxBinaryPath {
		t.Fatalf("image drive request %+v", d)
	}
	if img := c.drives[imageDriveID]; !img.IsReadOnly || !strings.HasSuffix(img.PathOnHost, imageDriveFileName) || img.IsRootDevice {
		t.Fatalf("image drive %+v", img)
	}
	if _, ok := c.drives[overlayDriveID]; ok {
		t.Fatal("a confidential VM got an overlay drive")
	}
	if len(init.boots) != 1 {
		t.Fatalf("BOOT sent %d times", len(init.boots))
	}
	b := init.boots[0]
	if b.SandboxID != "sb-conf" || b.Owner != "team:acme" || b.Image != testDigest || b.Profile != "open" || b.Disk != "vda" ||
		b.ImageDrive != "vdb" || b.Network.Address != "172.16.0.2/30" || b.Network.Gateway != "172.16.0.1" || b.AgentEnv["SB_TOOLBOX_TOKEN"] != "tok" {
		t.Fatalf("boot config %+v", b)
	}
	if got := strings.Join(init.reqs, ","); got != "BOOT,ATTEST,DISK,DONE" {
		t.Fatalf("the driver sent %s, want BOOT, ATTEST, DISK, DONE", got)
	}
	raw, err := os.ReadFile(filepath.Join(f.vmm.runDir, guestAttestationName))
	if err != nil {
		t.Fatal(err)
	}
	var att guestAttestation
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatal(err)
	}
	answer, _ := base64.StdEncoding.DecodeString(att.Document)
	cose, err := nitroattest.FromNSMAnswer(answer)
	if err != nil {
		t.Fatalf("the record's document: %v", err)
	}
	sum := sha256.Sum256(cose)
	if att.SandboxID != "sb-conf" || att.Hello != "AEROLVM-GUEST-INIT 6 6.18.62" || len(att.Nonce) != 64 ||
		!att.Verified || att.DocumentSHA256 != hex.EncodeToString(sum[:]) ||
		att.PCRs["18"] != wantPCR("aerolvm-sandbox/1 id=sb-conf owner=team:acme") ||
		att.Texts["16"] != imageText(testDigest) || att.Measure.Agent != testAgentDigest {
		t.Fatalf("attestation record %s", raw)
	}
	// The audit log gets one result: verified, with the document's PCRs.
	got := f.driver.attestRecorder.(*attestRecorder).results()
	if len(got) != 1 || got[0] != (sbruntime.GuestAttestation{
		SandboxID: "sb-conf", Owner: "team:acme", Verified: true, Check: "verified",
		PCR0: confidential.PCR0, PCR16: wantPCR(imageText(testDigest)), PCR17: wantPCR("aerolvm-profile/1 name=open"),
		PCR18: wantPCR("aerolvm-sandbox/1 id=sb-conf owner=team:acme"), PCR19: wantPCR("aerolvm-kms/1 none"), DocumentSHA256: att.DocumentSHA256, Nonce: att.Nonce,
	}) {
		t.Fatalf("recorded %+v", got)
	}
	if m, ok := f.driver.guestMeasureOf("sb-conf"); !ok || m.Owner != "team:acme" {
		t.Fatalf("measure kept %+v %v", m, ok)
	}
	// The node's log names the PCRs the document lists, on one line, with
	// no values: the published PCR0-2 and PCR6, PCR16-19, and no PCR20.
	if got := docLogLines(logs.String()); len(got) != 1 || !strings.HasSuffix(got[0], " sandbox_id=sb-conf pcrs=0-2,6,16-19") || regexp.MustCompile(`[0-9a-f]{96}`).MatchString(got[0]) {
		t.Fatalf("the document's log lines %q\n%s", got, logs.String())
	}
	if _, err := os.Stat(filepath.Join(f.vmm.runDir, hostVsockUDSName+"_5000")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the init's socket is left after the boot: %v", err)
	}
	if _, ok := stageMap(timing)["fc_guest_init"]; !ok {
		t.Errorf("no fc_guest_init stage: %v", stageMap(timing))
	}
}

// docLogLines are the log's lines about the guest's attestation document.
func docLogLines(logs string) []string {
	var out []string
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, `msg="firecracker create: the guest's attestation document"`) {
			out = append(out, l)
		}
	}
	return out
}

// pcrIndices names a document's PCRs by index, runs as ranges.
func TestPCRIndices(t *testing.T) {
	set := func(idx ...int) map[int][]byte {
		m := map[int][]byte{}
		for _, i := range idx {
			m[i] = make([]byte, 48)
		}
		return m
	}
	span := func(from, to int, more ...int) map[int][]byte {
		var idx []int
		for i := from; i <= to; i++ {
			idx = append(idx, i)
		}
		return set(append(idx, more...)...)
	}
	for _, c := range []struct {
		pcrs map[int][]byte
		want string
	}{
		{nil, "none"},
		{set(3), "3"},
		{span(0, 19), "0-19"},
		{span(0, 20), "0-20"},
		{span(0, 15, 17, 19), "0-15,17,19"},
		{set(0, 1, 2, 6, 16, 17, 18, 19), "0-2,6,16-19"},
		{set(20, 0, 31), "0,20,31"},
	} {
		if got := pcrIndices(c.pcrs); got != c.want {
			t.Errorf("pcrIndices(%v) = %q, want %q", slices.Sorted(maps.Keys(c.pcrs)), got, c.want)
		}
	}
}

// kmsRefusal is the init's answer to a DISK that KMS refused, with the
// longest role and session names IAM takes (64 characters each). The last
// words say which policy refused, so an error must keep all of it.
var kmsRefusal = "ERR the disk's key: KMS GenerateDataKey: HTTP 400 AccessDeniedException: User: arn:aws:sts::111122223333:assumed-role/" +
	strings.Repeat("r", 64) + "/" + strings.Repeat("s", 64) +
	" is not authorized to perform: kms:GenerateDataKey on resource: arn:aws:kms:us-east-1:111122223333:key/" +
	"1234abcd-12ab-34cd-56ef-1234567890ab with an explicit deny in a resource-based policy"

// Each way the init can let the boot down fails the create, which unwinds
// as every failed create does: the VM ends and the slot goes back.
func TestCreate_NitroConfidentialFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		init  *fakeInit
		want  string
		check string // the code the audit result carries
	}{
		{"an init of another protocol", &fakeInit{hello: "AEROLVM-GUEST-INIT 1 6.18.62"}, "speaks AEROLVM-GUEST-INIT 6", "guest_failed"},
		{"not an init", &fakeInit{hello: "SSH-2.0"}, `said "SSH-2.0"`, "guest_failed"},
		{"the init refuses the boot", &fakeInit{measured: "ERR network: no interface"}, "the guest refused its boot: ERR network: no interface", "guest_failed"},
		{"a PCR other than the measure's", &fakeInit{measured: "MEASURED " + strings.Repeat("ab", 48) + " x y z"}, "PCR16 is abab", "measure_mismatch"},
		{"not four values", &fakeInit{measured: "MEASURED 1 2"}, "not 4 PCR values", "guest_failed"},
		{"the disk fails", &fakeInit{ready: "ERR encrypt the disk: EINVAL"}, "the guest could not build its disk: ERR encrypt the disk", "guest_failed"},
		{"KMS refuses the disk key: the whole reason is kept", &fakeInit{ready: kmsRefusal}, "the guest could not build its disk: " + kmsRefusal, "guest_failed"},
		{"a wrapped key from a guest with no KMS", &fakeInit{ready: "READY d3JhcHBlZA=="}, "with a wrapped key it should not have made", "guest_failed"},
		{"no document", &fakeInit{doc: "ERR nsm: no /dev/nsm"}, "no attestation document: ERR nsm", "no_document"},
		{"a document that is not base64", &fakeInit{doc: "DOC !!!"}, "not base64", "no_document"},
		{"no BYE", &fakeInit{bye: "ERR unknown request"}, `DONE: the guest answered "ERR unknown request"`, "guest_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := confidentialFixture(t, tc.init)
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
			}, "sb-bad", "tok", nil)
			if err == nil || !strings.Contains(err.Error(), "measured guest: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Create = %v, want a measured-guest error saying %q", err, tc.want)
			}
			if !f.vmm.shutdown || f.pool.release != 1 {
				t.Fatalf("a failed boot must end the VM (%v) and give the slot back (%d)", f.vmm.shutdown, f.pool.release)
			}
			if _, ok := f.driver.guestMeasureOf("sb-bad"); ok {
				t.Fatal("a failed boot kept its measure")
			}
			if got := f.driver.attestRecorder.(*attestRecorder).results(); len(got) != 1 || got[0].Verified || got[0].Check != tc.check || got[0].SandboxID != "sb-bad" {
				t.Fatalf("recorded %+v, want one %q", got, tc.check)
			}
		})
	}
}

// A create's container_command goes to the guest in BOOT, and PCR16
// measures it (cmd=): the guest runs that program, not the image's. With
// none, BOOT carries none and PCR16 says cmd=image.
func TestCreate_NitroConfidentialCommand(t *testing.T) {
	init := &fakeInit{}
	f := confidentialFixture(t, init)
	command := []string{"/srv/app", "--port", "8080", ""}
	req := models.CreateSandboxRequest{Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		ContainerCommand: command}
	if _, err := f.driver.Create(context.Background(), req, "sb-cmd", "tok", nil); err != nil {
		t.Fatal(err)
	}
	command[0] = "/changed" // the driver keeps its own copy
	if len(init.boots) != 1 || !slices.Equal(init.boots[0].Command, []string{"/srv/app", "--port", "8080", ""}) {
		t.Fatalf("BOOT's command: %+v", init.boots)
	}
	want := "aerolvm-image/3 disk=guest-verified digest=" + testDigest + " agent=" + testAgentDigest +
		" cmd=" + testCmdText([]string{"/srv/app", "--port", "8080", ""}) + " env=none"
	m, ok := f.driver.guestMeasureOf("sb-cmd")
	if !ok || m.texts()[0] != want || m.pcrs()[0] != wantPCR(want) || m.Command[0] != "/srv/app" {
		t.Fatalf("measure %+v: PCR16's text %q, want %q", m, m.texts()[0], want)
	}
	raw, err := os.ReadFile(filepath.Join(f.vmm.runDir, guestAttestationName))
	if err != nil {
		t.Fatal(err)
	}
	var att guestAttestation
	if err := json.Unmarshal(raw, &att); err != nil || att.Texts["16"] != want || !slices.Equal(att.Measure.Command, m.Command) {
		t.Fatalf("attestation record %s (%v)", raw, err)
	}

	// No command: none in BOOT, not even an empty list.
	init2 := &fakeInit{}
	f2 := confidentialFixture(t, init2)
	req.ContainerCommand = nil
	if _, err := f2.driver.Create(context.Background(), req, "sb-img", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if len(init2.boots) != 1 || init2.boots[0].Command != nil {
		t.Fatalf("BOOT's command: %+v, want none", init2.boots)
	}
	if b, _ := json.Marshal(guestBootConfig{}); strings.Contains(string(b), `"command"`) {
		t.Fatalf("an empty BOOT names a command: %s", b)
	}
}

// A document that fails a check fails the create, which unwinds as every
// failed create does, and the audit result names the check, with the
// document's PCRs as it carried them.
func TestCreate_NitroConfidentialRefusesABadDocument(t *testing.T) {
	other := nat.NewCA(t, time.Now().AddDate(-1, 0, 0), time.Now().AddDate(1, 0, 0))
	otherPCR18 := wantPCR("aerolvm-sandbox/1 id=sb-other owner=")
	for _, tc := range []struct {
		name  string
		init  *fakeInit
		check nitroattest.Check
	}{
		{"another sandbox's PCR18", &fakeInit{docEdit: func(d *nat.Doc) { d.PCRs[18] = hexBytes(otherPCR18) }}, nitroattest.CheckPCR},
		{"another guest's PCR0", &fakeInit{docEdit: func(d *nat.Doc) { d.PCRs[0] = append([]byte{1}, make([]byte, 47)...) }}, nitroattest.CheckPCR},
		{"no PCR6", &fakeInit{docEdit: func(d *nat.Doc) { delete(d.PCRs, 6) }}, nitroattest.CheckPCR},
		{"debug mode", &fakeInit{docEdit: func(d *nat.Doc) {
			d.PCRs[0], d.PCRs[1], d.PCRs[2] = make([]byte, 48), make([]byte, 48), make([]byte, 48)
		}}, nitroattest.CheckDebugMode},
		{"another nonce", &fakeInit{docEdit: func(d *nat.Doc) { d.Nonce = []byte("old") }}, nitroattest.CheckNonce},
		{"an old document", &fakeInit{docEdit: func(d *nat.Doc) { d.Timestamp = d.Timestamp.Add(-10 * time.Minute) }}, nitroattest.CheckTimestamp},
		{"digest SHA256", &fakeInit{docEdit: func(d *nat.Doc) { d.Digest = "SHA256" }}, nitroattest.CheckDigest},
		{"another root", &fakeInit{nsm: func(nonce []byte) []byte {
			return nat.NSMAnswer(other.Sign(&testing.T{}, nat.Doc{Timestamp: time.Now(), Nonce: nonce, PCRs: map[int][]byte{0: hexBytes(confidential.PCR0)}}))
		}}, nitroattest.CheckRoot},
		{"the NSM's error", &fakeInit{nsm: func([]byte) []byte { return nat.NSMError("InvalidArgument") }}, nitroattest.CheckNSMError},
		{"not an NSM answer", &fakeInit{nsm: func([]byte) []byte { return []byte("cbor document") }}, nitroattest.CheckMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := confidentialFixture(t, tc.init)
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
			}, "sb-bad", "tok", nil)
			if err == nil || !strings.Contains(err.Error(), "measured guest: the guest's attestation: attestation document refused ("+string(tc.check)+")") {
				t.Fatalf("Create = %v, want a refusal for %q", err, tc.check)
			}
			if !f.vmm.shutdown || f.pool.release != 1 {
				t.Fatalf("a refused document must end the VM (%v) and give the slot back (%d)", f.vmm.shutdown, f.pool.release)
			}
			if _, ok := f.driver.guestMeasureOf("sb-bad"); ok {
				t.Fatal("a refused boot kept its measure")
			}
			tc.init.mu.Lock()
			saidDone := slices.Contains(tc.init.reqs, "DONE")
			tc.init.mu.Unlock()
			if saidDone {
				t.Fatal("the driver said DONE to a guest whose document it refused")
			}
			got := f.driver.attestRecorder.(*attestRecorder).results()
			if len(got) != 1 || got[0].Verified || got[0].Check != string(tc.check) || len(got[0].Nonce) != 64 {
				t.Fatalf("recorded %+v, want one %q", got, tc.check)
			}
			if tc.check != nitroattest.CheckNSMError && tc.check != nitroattest.CheckMalformed && got[0].DocumentSHA256 == "" {
				t.Fatalf("no document hash recorded: %+v", got[0])
			}
			if tc.name == "another sandbox's PCR18" && got[0].PCR18 != otherPCR18 {
				t.Fatalf("the refused document's PCR18 is not recorded as it carried it: %+v", got[0])
			}
		})
	}
}

// The whole check on a real document: what /dev/nsm answered in sandbox
// sb-35463c6a0e685da9 on a Nitro machine (pkg/nitroattest testdata), against
// AWS's real root, with that boot's nonce, clock, measure and PCR0-2 and
// PCR6.
func TestBootMeasuredGuestChecksALiveDocument(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "pkg", "nitroattest", "testdata", "confidential-sandbox.nsm.b64"))
	if err != nil {
		t.Fatal(err)
	}
	liveDoc := "DOC " + strings.TrimSpace(string(raw))
	at := time.UnixMilli(1796200195814)
	var logs bytes.Buffer
	d := New(Config{}, slog.New(slog.NewTextHandler(&logs, nil)))
	rec := &attestRecorder{}
	d.SetGuestAttestationRecorder(rec)
	d.guestAttest = guestAttestPolicy{
		// The guest that machine booted; the pins may have moved on since.
		pcrs: map[int]string{
			0: "a8b211b849ecacd47cd478ef174115e1bba8ec9571a11d8f9efaf9703221302e8b1b599a20d03008bb054af88e920cdf",
			1: "1ee1b214b5217f777215f16454044d37d772e232a1c79d6d0ec4fa19078b555b4c2fbca19e1e9f03110747963aa1a106",
			2: "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a",
			6: "7b73c50d3025c4c24ed75a9fe087d226e83324e2d9b1a858e449ca7d04fde8fcac6b8b8c71b7d3d9a8a860c07aaf4f0a",
		},
		now: func() time.Time { return at },
		nonce: func(b []byte) (int, error) {
			return copy(b, hexBytes("00d953672de4583abf9911a6c34652124d80d519ee0b22f1aee1385158b03281")), nil
		},
	}
	m := guestMeasure{SandboxID: "sb-35463c6a0e685da9", Image: "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc", Profile: "open", Agent: testAgentDigest}
	// That boot's init measured PCR16 by protocol 2's text, which this
	// driver no longer writes: the policy pins the value the document
	// carries, so the check runs on the real document all the same.
	d.guestAttest.pcrs[16] = wantPCR("aerolvm-image/1 disk=host-built digest=" + m.Image)
	// Nor did it measure PCR19, which its document does not carry.
	d.guestAttest.pcrs[19] = ""
	boot := guestBootConfig{SandboxID: m.SandboxID, Image: m.Image, Agent: m.Agent, Profile: "open"}
	dir := shortDir(t)
	attempt := func() error {
		ln, err := d.listenGuestInit(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go (&fakeInit{doc: liveDoc}).serve(t, filepath.Join(dir, hostVsockUDSName+"_5000"))
		return d.bootMeasuredGuest(context.Background(), ln, dir, boot, &m, 0, 0)
	}
	if err := attempt(); err != nil {
		t.Fatalf("bootMeasuredGuest = %v", err)
	}
	got := rec.results()
	if len(got) != 1 || !got[0].Verified || got[0].PCR0 != d.guestAttest.pcrs[0] || got[0].PCR18 != m.pcrs()[2] {
		t.Fatalf("recorded %+v", got)
	}
	// The real document lists PCR0-15, which the Nitro System locks, and
	// the PCR16-18 that guest locked: no PCR19, which it did not measure,
	// and nothing past it. A document lists only locked PCRs.
	if got := docLogLines(logs.String()); len(got) != 1 || !strings.HasSuffix(got[0], " sandbox_id=sb-35463c6a0e685da9 pcrs=0-18") {
		t.Fatalf("the live document's log lines %q", got)
	}
	// The same document an hour later is a replay: refused.
	d.guestAttest.now = func() time.Time { return at.Add(time.Hour) }
	if err := attempt(); nitroattest.CheckOf(err) != nitroattest.CheckTimestamp {
		t.Fatalf("bootMeasuredGuest an hour later = %v", err)
	}
	// And with the pins of another guest.
	d.guestAttest.now = func() time.Time { return at }
	d.guestAttest.pcrs = map[int]string{0: confidential.PCR1}
	if err := attempt(); nitroattest.CheckOf(err) != nitroattest.CheckPCR {
		t.Fatalf("bootMeasuredGuest against other pins = %v", err)
	}
}

// The production policy: AWS's root, the pins nitro.env holds, and the
// window around the request.
func TestGuestAttestPolicyDefaults(t *testing.T) {
	d := New(Config{}, nil)
	if d.guestAttest.root != "" || d.guestAttest.pcrs != nil || d.attestRecorder != nil {
		t.Fatalf("a new driver's policy %+v", d.guestAttest)
	}
	m := guestMeasure{SandboxID: "sb-1", Profile: "open", Agent: testAgentDigest}
	now := time.Now()
	w, err := d.guestAttestWant(m, []byte("n"), now, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if w.RootSHA256 != "" || len(w.PCRs) != 8 || hex.EncodeToString(w.PCRs[0]) != confidential.PCR0 || hex.EncodeToString(w.PCRs[6]) != confidential.PCR6 ||
		hex.EncodeToString(w.PCRs[18]) != m.pcrs()[2] || !w.NotBefore.Equal(now.Add(-2*time.Minute)) || !w.NotAfter.Equal(now.Add(time.Second+2*time.Minute)) {
		t.Fatalf("want %+v", w)
	}
	d.guestAttest.pcrs = map[int]string{0: "zz"}
	if _, err := d.guestAttestWant(m, []byte("n"), now, now); err == nil || !strings.Contains(err.Error(), "pinned PCR0 is not hex") {
		t.Fatalf("a bad pin = %v", err)
	}
}

// The record is a new file: a link left at its name is replaced, not
// followed, and the file it pointed to is untouched.
func TestWriteGuestAttestation(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, guestAttestationName)
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestAttestation(dir, guestAttestation{SandboxID: "sb-w", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Fatalf("the link's target was written: %q", b)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("record %v %v", fi, err)
	}
	var rec guestAttestation
	if b, _ := os.ReadFile(path); json.Unmarshal(b, &rec) != nil || rec.SandboxID != "sb-w" || !rec.Verified {
		t.Fatalf("record %+v", rec)
	}
	// A folder with files at its name cannot be removed: refused.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestAttestation(dir, guestAttestation{}); err == nil {
		t.Fatal("wrote over a folder")
	}
	if err := writeGuestAttestation(filepath.Join(dir, "missing"), guestAttestation{}); err == nil {
		t.Fatal("wrote into a missing folder")
	}
}

// No entropy for the nonce: no ATTEST, and the boot fails.
func TestBootMeasuredGuestNeedsANonce(t *testing.T) {
	d := New(Config{}, nil)
	rec := attestingDriver(d)
	d.guestAttest.nonce = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	dir := shortDir(t)
	ln, err := d.listenGuestInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go (&fakeInit{}).serve(t, filepath.Join(dir, hostVsockUDSName+"_5000"))
	m := guestMeasure{SandboxID: "sb-n", Profile: "open", Agent: testAgentDigest}
	if err := d.bootMeasuredGuest(context.Background(), ln, dir, guestBootConfig{SandboxID: "sb-n", Agent: testAgentDigest, Profile: "open"}, &m, 0, 0); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Fatalf("bootMeasuredGuest = %v", err)
	}
	if got := rec.results(); len(got) != 1 || got[0].Check != "guest_failed" {
		t.Fatalf("recorded %+v", got)
	}
}

// A confidential create needs the agent and the EIF; refused before any
// work otherwise.
func TestCheckConfidential(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	if err := f.driver.checkConfidential(); err != nil {
		t.Fatal(err)
	}
	f.driver.cfg.NitroEIF = filepath.Join(t.TempDir(), "missing.eif")
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20", MemoryMB: 512}, "sb-x", "tok", nil); err == nil ||
		!strings.Contains(err.Error(), "SB_FIRECRACKER_NITRO_EIF") || f.pool.alloc != 0 {
		t.Fatalf("Create with no EIF = %v (slots taken %d)", err, f.pool.alloc)
	}
	f.driver.cfg.ToolboxBinaryPath = ""
	if err := f.driver.checkConfidential(); !errors.Is(err, models.ErrRuntimeNotImplemented) || !strings.Contains(err.Error(), "SB_TOOLBOX_BINARY_PATH") {
		t.Fatalf("checkConfidential with no agent = %v", err)
	}
	// Direct mode and KVM never look.
	f.driver.cfg.NitroMode = "direct"
	if err := f.driver.checkConfidential(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeHealth_NitroConfidentialNeedsTheEIF(t *testing.T) {
	dir := t.TempDir()
	bin := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		mode, eif, want string
	}{
		{"confidential", bin("nitro-guest.eif", ""), "ok"},
		{"confidential", filepath.Join(dir, "missing.eif"), "SB_FIRECRACKER_NITRO_EIF"},
		{"direct", filepath.Join(dir, "missing.eif"), "ok"},
	} {
		d := New(Config{
			Backend: "nitro", NitroMode: tc.mode, NitroEIF: tc.eif,
			FirecrackerBinary: bin("firecracker", "#!/bin/sh\necho Firecracker v1.18.0\n"),
			JailerBinary:      bin("jailer", "#!/bin/sh\n"),
			KernelImage:       bin("bzImage", ""),
		}, nil)
		if got := d.RuntimeHealth(context.Background()); !strings.Contains(got, tc.want) {
			t.Fatalf("%s mode, EIF %s: RuntimeHealth = %q, want %q", tc.mode, tc.eif, got, tc.want)
		}
	}
}

// A confidential VM cannot stop or start: its disk's key lives only in
// the guest, so a stopped disk could never be opened again, and a start
// would make a new one. Both are refused and nothing changes: the VM runs
// on, and a sandbox stopped by a node before it was confidential stays
// stopped.
func TestNitroConfidentialRefusesStopAndStart(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	ctx := sbruntime.WithCreateOwner(context.Background(), "u1")
	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 2, MemoryMB: 768,
	}, "sb-cs", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.driver.Stop(context.Background(), "sb-cs"); !errors.Is(err, errConfidentialStop) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("Stop = %v, want the refusal", err)
	}
	if st, _ := f.driver.Inspect(context.Background(), "sb-cs"); st == nil {
		t.Fatal("a refused stop ended the VM")
	}
	if _, err := f.driver.readSandboxSnapshotManifest("sb-cs"); err == nil {
		t.Fatal("a refused stop kept a disk")
	}
	f.driver.cfg.NitroMode = "direct"
	nitroStopped(t, f, "sb-old")
	f.driver.cfg.NitroMode = "confidential"
	_, err := f.driver.StartWithIdentityEnv(context.Background(), "sb-old", "sb-old", "tok", func(context.Context) (map[string]string, error) {
		return nil, nil
	})
	if !errors.Is(err, errConfidentialStop) {
		t.Fatalf("Start = %v, want the refusal", err)
	}
}

// A sandboxd restart keeps the measure: the VM's record carries it, and an
// ended VM's too.
func TestGuestMeasureSurvivesARestart(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	m := guestMeasure{SandboxID: "sb-r", Owner: "o", Profile: "open", Command: []string{"/srv/app", "--port", "8080"}}
	f.driver.setGuestMeasure("sb-r", m)
	f.vmm.runDir, f.vmm.apiSocket = shortDir(t), "/x/api.sock"
	if err := f.driver.markVMMRecordEnded("sb-r", f.vmm, 3, firecracker.MachineConfig{VcpuCount: 1, MemSizeMib: 512}); err != nil {
		t.Fatal(err)
	}
	recs := f.driver.readVMMRecords()
	if len(recs) != 1 || recs[0].GuestMeasure == nil || !reflect.DeepEqual(*recs[0].GuestMeasure, m) {
		t.Fatalf("records %+v", recs)
	}
	d := restartedDriver(t, f)
	d.adoptEndedNitroVM(recs[0])
	if got, ok := d.guestMeasureOf("sb-r"); !ok || !reflect.DeepEqual(got, m) {
		t.Fatalf("adopted measure %+v %v", got, ok)
	}
	// A record with no measure (any other VM) adopts none.
	d.adoptGuestMeasure(vmmRecord{SandboxID: "sb-k"})
	if _, ok := d.guestMeasureOf("sb-k"); ok {
		t.Fatal("a record with no measure gave one")
	}
}

func TestBootMeasuredGuestWaits(t *testing.T) {
	d := New(Config{}, nil)
	boot := guestBootConfig{SandboxID: "sb-w", Agent: testAgentDigest, Profile: "open"}
	m := guestMeasure{SandboxID: "sb-w", Profile: "open", Agent: testAgentDigest}
	t.Run("no init dials: the context's deadline ends the wait", func(t *testing.T) {
		dir := shortDir(t)
		ln, err := d.listenGuestInit(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := d.bootMeasuredGuest(ctx, ln, dir, boot, &m, 0, 0); err == nil || !strings.Contains(err.Error(), "did not dial vsock port 5000") {
			t.Fatalf("bootMeasuredGuest = %v", err)
		}
	})
	t.Run("an init that says nothing: the context ends the talk", func(t *testing.T) {
		dir := shortDir(t)
		ln, err := d.listenGuestInit(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		g := &fakeInit{silent: true, hold: 2 * time.Second}
		go g.serve(t, filepath.Join(dir, hostVsockUDSName+"_5000"))
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		if err := d.bootMeasuredGuest(ctx, ln, dir, boot, &m, 0, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("bootMeasuredGuest = %v, want the context's end", err)
		}
	})
	t.Run("a line over the limit", func(t *testing.T) {
		dir := shortDir(t)
		ln, err := d.listenGuestInit(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := net.Dial("unix", filepath.Join(dir, hostVsockUDSName+"_5000"))
			if err == nil {
				_, _ = c.Write([]byte(strings.Repeat("A", guestInitMaxLine+2)))
				time.Sleep(200 * time.Millisecond)
				c.Close()
			}
		}()
		if err := d.bootMeasuredGuest(context.Background(), ln, dir, boot, &m, 0, 0); err == nil || !strings.Contains(err.Error(), "a line longer than") {
			t.Fatalf("bootMeasuredGuest = %v", err)
		}
	})
	t.Run("the record cannot be written", func(t *testing.T) {
		attestingDriver(d)
		dir := shortDir(t)
		ln, err := d.listenGuestInit(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go (&fakeInit{}).serve(t, filepath.Join(dir, hostVsockUDSName+"_5000"))
		if err := d.bootMeasuredGuest(context.Background(), ln, filepath.Join(dir, "no", "such"), boot, &m, 0, 0); err == nil || !strings.Contains(err.Error(), "keep the attestation document") {
			t.Fatalf("bootMeasuredGuest = %v", err)
		}
	})
}

func TestListenGuestInit(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "vsock.sock_5000")
	// A socket left by an earlier attempt is replaced.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var chowned []int
	old := lchownStaged
	lchownStaged = func(name string, uid, gid int) error {
		chowned = append(chowned, uid, gid)
		return nil
	}
	t.Cleanup(func() { lchownStaged = old })
	d := New(Config{UseJailer: true, JailerUID: 990, JailerGID: 991}, nil)
	ln, err := d.listenGuestInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("no socket at %s: %v", path, err)
	}
	ln.Close()
	if !slices.Equal(chowned, []int{990, 991}) {
		t.Fatalf("chowned to %v, want the jailer's 990:991", chowned)
	}
	lchownStaged = func(string, int, int) error { return os.ErrPermission }
	if _, err := d.listenGuestInit(dir); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("listenGuestInit = %v, want the chown's error", err)
	}
	// A folder in its place cannot be removed: refused.
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{}, nil).listenGuestInit(dir); err == nil {
		t.Fatal("listened over a folder")
	}
	if _, err := New(Config{}, nil).listenGuestInit(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("listened in a missing folder")
	}
}

// The parked pool and the measured guest do not mix: a parked VM has no
// sandbox to measure.
func TestNitroParkedPoolRefusedInConfidentialMode(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	_, err := f.driver.newNitroParkPool([]config.NitroParkedPoolEntry{{Image: "alpine:3.20", VCPUs: 1, MemoryMB: 384, Count: 1}}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "confidential") {
		t.Fatalf("newNitroParkPool = %v", err)
	}
}

func TestPrepareMeasuredBoot(t *testing.T) {
	f := confidentialFixture(t, &fakeInit{})
	m := guestMeasure{SandboxID: "sb-p", Profile: "open"}
	slot := &TapSlot{GuestIP: "172.16.0.2", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30", VsockCID: 3}
	if _, err := f.driver.prepareMeasuredBoot(m, &TapSlot{}, "tok", shortDir(t), 0, 0); err == nil || !strings.Contains(err.Error(), "no usable IPv4 address") {
		t.Fatalf("no address: %v", err)
	}
	if _, err := f.driver.prepareMeasuredBoot(m, slot, "tok", filepath.Join(shortDir(t), "missing"), 0, 0); err == nil || !strings.Contains(err.Error(), "listen for the measured guest's init") {
		t.Fatalf("no run folder: %v", err)
	}
	// The guest's memory is kept for finish: it bounds the wait for the dial.
	b, err := f.driver.prepareMeasuredBoot(m, slot, "tok", shortDir(t), 1<<20, 2048)
	if err != nil || b.memMiB != 2048 || b.driveSize != 1<<20 {
		t.Fatalf("prepared %+v, %v", b, err)
	}
	b.close()
	f.driver.cfg.NitroMode = "direct"
	if b, err := f.driver.prepareMeasuredBoot(m, slot, "tok", shortDir(t), 0, 0); b != nil || err != nil {
		t.Fatalf("direct mode prepared %v, %v", b, err)
	}
	// nil-safe, as Create calls them on every node.
	var none *measuredBoot
	none.close()
	if err := none.finish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := guestLine(strings.Repeat("x", 2000)); len(got) != guestLineMax+3 || !strings.HasSuffix(got, "...") {
		t.Fatalf("guestLine = %d bytes", len(got))
	}
	if got := guestLine(kmsRefusal); got != kmsRefusal {
		t.Fatalf("guestLine cut a KMS refusal to %q", got)
	}
}
