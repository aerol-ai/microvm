package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
)

const (
	sealedKey    = "arn:aws:kms:eu-west-1:000000000000:key/0f0f0f0f-0f0f-0f0f-0f0f-0f0f0f0f0f0f"
	sealedRole   = "arn:aws:iam::000000000000:role/aerolvm-confidential"
	sealedIssuer = "https://api.example.com"
	sealedImage  = "ghcr.io/aerol-ai/aerolvm-netprobe@sha256:" + "ab" + "cdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	sealedAgent  = "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
)

// withPorts gives pod p's container (made if missing) the ports, a JSON
// list as kubectl prints them.
func withPorts(t *testing.T, p k8sPod, container, ports string) k8sPod {
	t.Helper()
	i := slices.IndexFunc(p.Spec.Containers, func(c k8sContainer) bool { return c.Name == container })
	if i < 0 {
		p.Spec.Containers = append(p.Spec.Containers, k8sContainer{Name: container})
		i = len(p.Spec.Containers) - 1
	}
	if err := json.Unmarshal([]byte(ports), &p.Spec.Containers[i].Ports); err != nil {
		t.Fatal(err)
	}
	return p
}

// sealedWorker is a worker of a sealed KMS pool: an agent with a port, an
// egress container with the gateway's DNS and proxy ports.
func sealedWorker(t *testing.T, name, pool, node, ip string, env ...string) k8sPod {
	base := []string{"SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro", "SB_FIRECRACKER_NITRO_MODE", "confidential",
		"SB_CONFIDENTIAL_KMS_KEY_ARN", sealedKey, "SB_IDENTITY_ISSUER_URL", sealedIssuer}
	p := k8sWorkerPod(name, pool, append(base, env...)...)
	p.Metadata.Labels[k8sNodeLabel] = node
	p.Metadata.Labels[k8sAppVersionLabel] = "v0.7.9"
	p.Status.PodIP = ip
	p = withPorts(t, p, "agent", `[{"containerPort":8080}]`)
	p.Spec.Containers[slices.IndexFunc(p.Spec.Containers, func(c k8sContainer) bool { return c.Name == "agent" })].Image = "registry.example.com/mirror/aerolvm:v0.7.9"
	return withPorts(t, p, "egress", `[{"containerPort":5353,"protocol":"UDP"},{"containerPort":5353,"protocol":"TCP"},{"containerPort":3128}]`)
}

func sealedServer(t *testing.T, ip string) k8sPod {
	var p k8sPod
	p.Metadata.Name = "srv-0"
	p.Metadata.Labels = map[string]string{k8sComponent: "server"}
	p.Status.PodIP = ip
	return withPorts(t, p, "server", `[{"containerPort":8080},{"containerPort":7946}]`)
}

func targetStrings(ts []k8sSealedTarget) []string {
	var out []string
	for _, t := range ts {
		out = append(out, string(t.group)+" "+t.Target.String())
	}
	return out
}

// The sealed probe tries what the address probe tries, plus the guest's
// own gateway and cloud metadata, and never the egress gateway's ports,
// which the node guard opens to every sandbox by design (R2).
func TestK8sSealedTargets(t *testing.T) {
	pods := []k8sPod{sealedWorker(t, "c-0", "conf", "node-c0", "10.0.1.5"), sealedServer(t, "10.0.2.7")}
	got, dropped := k8sSealedTargets(pods, []string{"172.20.0.1:443", "10.0.9.9:6443", "bad"}, []string{"10.0.3.3:53"})
	want := []string{
		"the canary 192.0.2.1:53/udp", "the canary 192.0.2.1:53/tcp", "the canary 192.0.2.1:80/tcp", "the canary 192.0.2.1:443/tcp",
		"the worker 10.0.1.5:2220/tcp", "the worker 10.0.1.5:8080/tcp",
		"the worker 10.0.2.7:2220/tcp", "the worker 10.0.2.7:7946/tcp", "the worker 10.0.2.7:8080/tcp",
		"the worker @gateway:2220/tcp", "the worker @gateway:8080/tcp",
		"the Kubernetes API 172.20.0.1:443/tcp", "the Kubernetes API 10.0.9.9:6443/tcp",
		"another pod 10.0.3.3:53/tcp", "another pod 10.0.3.3:53/udp",
		"cloud metadata 169.254.169.254:80/tcp", "cloud metadata 169.254.170.2:80/tcp", "cloud metadata 169.254.170.23:80/tcp",
		"cloud metadata 168.63.129.16:80/tcp", "cloud metadata 100.100.100.200:80/tcp",
	}
	if dropped != 0 || strings.Join(targetStrings(got), "\n") != strings.Join(want, "\n") {
		t.Fatalf("targets (dropped %d):\n%s\nwant:\n%s", dropped, strings.Join(targetStrings(got), "\n"), strings.Join(want, "\n"))
	}
	for _, s := range targetStrings(got) {
		if strings.Contains(s, ":5353/") || strings.Contains(s, ":3128/") {
			t.Fatalf("an egress gateway port is a target: %s", s)
		}
	}
	// A large cell is cut at what one run takes.
	var many []k8sPod
	for i := range 300 {
		many = append(many, sealedServer(t, fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)))
	}
	got, dropped = k8sSealedTargets(many, nil, nil)
	if len(got) != netprobe.MaxTargets || dropped == 0 {
		t.Fatalf("%d targets, %d dropped", len(got), dropped)
	}
	// The cut never drops a canary.
	for i, c := range k8sSealedCanaries {
		if got[i].group != k8sGroupCanary || got[i].Target != c {
			t.Fatalf("target %d is %s %s, want the canary %s", i, got[i].group, got[i].Target, c)
		}
	}
}

func TestK8sSplitImage(t *testing.T) {
	cases := []struct{ in, repo, tag, digest string }{
		{"ghcr.io/aerol-ai/aerolvm-netprobe:v1.2.3", "ghcr.io/aerol-ai/aerolvm-netprobe", "v1.2.3", ""},
		{"registry:5000/x/probe@sha256:aa", "registry:5000/x/probe", "", "sha256:aa"},
		{"registry:5000/x/probe:t@sha256:aa", "registry:5000/x/probe", "t", "sha256:aa"},
		{"probe", "probe", "", ""},
	}
	for _, tc := range cases {
		if repo, tag, digest := k8sSplitImage(tc.in); repo != tc.repo || tag != tc.tag || digest != tc.digest {
			t.Errorf("k8sSplitImage(%q) = %q %q %q", tc.in, repo, tag, digest)
		}
	}
}

// The default image follows the workers' registry (a mirror included) and
// the release the pods carry; with neither, a dev CLI names none.
func TestK8sDefaultSealedImage(t *testing.T) {
	w := sealedWorker(t, "c-0", "conf", "n", "10.0.1.5")
	if got := k8sDefaultSealedImage([]k8sPod{sealedServer(t, "10.0.2.7"), w}); got != "registry.example.com/mirror/aerolvm-netprobe:v0.7.9" {
		t.Fatalf("default image = %q", got)
	}
	untagged := w
	delete(untagged.Metadata.Labels, k8sAppVersionLabel)
	untagged.Metadata.Labels = maps2(untagged.Metadata.Labels)
	untagged.Spec.Containers = slices.Clone(untagged.Spec.Containers)
	for i := range untagged.Spec.Containers {
		if untagged.Spec.Containers[i].Name == "agent" {
			untagged.Spec.Containers[i].Image = "registry.example.com/mirror/aerolvm:v0.7.8"
		}
	}
	if got := k8sDefaultSealedImage([]k8sPod{untagged}); got != "registry.example.com/mirror/aerolvm-netprobe:v0.7.8" {
		t.Fatalf("from the agent's tag = %q", got)
	}
	for i := range untagged.Spec.Containers {
		if untagged.Spec.Containers[i].Name == "agent" {
			untagged.Spec.Containers[i].Image = "registry.example.com/mirror/aerolvm@sha256:00"
		}
	}
	if got := k8sDefaultSealedImage([]k8sPod{untagged}); got != "" {
		t.Fatalf("a digest and no label with a dev CLI = %q, want none", got)
	}
	if got := k8sDefaultSealedImage(nil); got != "" {
		t.Fatalf("no worker with a dev CLI = %q", got)
	}
}

func maps2(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestK8sCosignDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	e := "sha256:" + strings.Repeat("b", 64)
	payload := func(d string) string {
		return `{"critical":{"image":{"docker-manifest-digest":"` + d + `"},"type":"cosign container image signature"}}`
	}
	cases := []struct {
		name, out, want, err string
	}{
		{"an array", "[" + payload(d) + "," + payload(d) + "]\n", d, ""},
		{"one a line", payload(d) + "\n" + payload(d) + "\n", d, ""},
		{"two digests", "[" + payload(d) + "," + payload(e) + "]", "", "two digests"},
		{"no digest", "[" + payload("") + "]", "", "no image digest"},
		{"nothing", "[]", "", "verified no signature"},
		{"not JSON", "verified OK", "", "not the payloads"},
	}
	for _, tc := range cases {
		got, err := k8sCosignDigest([]byte(tc.out))
		if got != tc.want || (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
	}
}

func TestK8sSealedImage(t *testing.T) {
	d := "sha256:" + strings.Repeat("c", 64)
	pods := []k8sPod{sealedWorker(t, "c-0", "conf", "n", "10.0.1.5")}
	cases := []struct {
		name   string
		o      k8sVerifyOptions
		signed string
		err    error
		want   string
		fails  string
		asked  string
	}{
		{"the default, by its signature", k8sVerifyOptions{}, d, nil, "registry.example.com/mirror/aerolvm-netprobe@" + d, "", "registry.example.com/mirror/aerolvm-netprobe:v0.7.9"},
		{"a digest it was given, checked", k8sVerifyOptions{sealedProbeImage: "x.io/p@" + d}, d, nil, "x.io/p@" + d, "", "x.io/p@" + d},
		{"cosign names another digest", k8sVerifyOptions{sealedProbeImage: "x.io/p@sha256:" + strings.Repeat("e", 64)}, d, nil, "", "cosign verified " + d, ""},
		{"not signed", k8sVerifyOptions{sealedProbeImage: "x.io/p:v1"}, "", errors.New("no signatures found"), "", "no signatures found", ""},
		{"signatures skipped, a digest", k8sVerifyOptions{skipSignatures: true, sealedProbeImage: "x.io/p:t@" + d}, "", nil, "x.io/p@" + d, "", ""},
		{"signatures skipped, a tag", k8sVerifyOptions{skipSignatures: true, sealedProbeImage: "x.io/p:v1"}, "", nil, "", "with --skip-signatures, name --sealed-probe-image by its digest", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			env := k8sEnv{cosignDigest: func(_ context.Context, image string) (string, error) {
				asked = append(asked, image)
				return tc.signed, tc.err
			}}
			got, err := k8sSealedImage(context.Background(), env, pods, tc.o)
			if got != tc.want || (tc.fails == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.fails)) {
				t.Fatalf("k8sSealedImage = %q, %v", got, err)
			}
			if tc.asked != "" && (len(asked) != 1 || asked[0] != tc.asked) {
				t.Fatalf("cosign asked about %v, want %s", asked, tc.asked)
			}
			if tc.o.skipSignatures && len(asked) > 0 {
				t.Fatal("cosign ran with --skip-signatures")
			}
		})
	}
	if _, err := k8sSealedImage(context.Background(), k8sEnv{}, nil, k8sVerifyOptions{}); err == nil || !strings.Contains(err.Error(), "pass --sealed-probe-image") {
		t.Fatalf("no release to name it by: %v", err)
	}
}

// The probe's create is one the server and the node take (R3): a sealed
// confidential firecracker-nitro create, the image by its digest, a
// command the guest can measure, destroy timers only (a node without KMS
// refuses stop timers), the role on a KMS pool and no identity without.
func TestK8sSealedCreateIsTaken(t *testing.T) {
	command := netprobe.Command(netprobe.DefaultPort, netprobe.KeyDigest("k"), netprobe.DefaultMaxLife)
	for _, tc := range []struct {
		name string
		o    k8sVerifyOptions
		kms  bool
	}{
		{"a KMS pool, with the role", k8sVerifyOptions{sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole}, true},
		{"a pool without KMS, no identity", k8sVerifyOptions{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := k8sSealedCreate(sealedImage, command, tc.o, "0a0b0c0d")
			if err := models.NormalizeConfidentialCreate(&req); err != nil {
				t.Fatalf("NormalizeConfidentialCreate: %v", err)
			}
			if err := models.RefuseConfidentialCreate(&req, tc.kms); err != nil {
				t.Fatalf("RefuseConfidentialCreate(kms=%v): %v", tc.kms, err)
			}
			if err := models.RefuseConfidentialLifecycle(req.Lifecycle); err != nil {
				t.Fatalf("its lifecycle: %v", err)
			}
			if err := req.Lifecycle.Validate(); err != nil {
				t.Fatalf("Lifecycle.Validate: %v", err)
			}
			if req.Lifecycle.DestroyAfterExitFor == 0 || req.Lifecycle.DestroyAtAge == 0 || req.Lifecycle.StopIfIdleFor != 0 || req.Lifecycle.StopAtAge != 0 {
				t.Fatalf("lifecycle %+v, want destroy timers only", req.Lifecycle)
			}
			if req.Confidential.Profile != confidential.ProfileSealed || req.Runtime != models.RuntimeFirecrackerNitro || len(req.Env) != 0 || req.MemoryMB%2 != 0 || req.MemoryMB < 256 {
				t.Fatalf("create %+v", req)
			}
			if (req.Identity != nil) != tc.kms || req.Tags[k8sSealedPurposeTag] != k8sSealedPurpose {
				t.Fatalf("identity %+v, tags %v", req.Identity, req.Tags)
			}
		})
	}
}

func TestK8sSealedFlagsError(t *testing.T) {
	cases := []struct {
		o    k8sVerifyOptions
		want string
	}{
		{k8sVerifyOptions{}, ""},
		{k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "t", sealedProbeRoleARN: sealedRole}, ""},
		{k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "t"}, "go together"},
		{k8sVerifyOptions{sealedProbe: true, sealedProbeRoleARN: sealedRole}, "go together"},
		{k8sVerifyOptions{sealedProbeImage: "x"}, "are for --sealed-probe"},
		{k8sVerifyOptions{sealedProbeRoleTag: "t", sealedProbeRoleARN: sealedRole}, "are for --sealed-probe"},
		{k8sVerifyOptions{sealedProbe: true, sealedProbeControl: "sts.example.com"}, "want host:port"},
		{k8sVerifyOptions{sealedProbe: true, sealedProbeControl: "sts.example.com:443"}, ""},
		{k8sVerifyOptions{sealedProbeRegistryAuthFile: "f"}, "are for --sealed-probe"},
	}
	for _, tc := range cases {
		if got := k8sSealedFlagsError(tc.o); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%+v: %q, want %q", tc.o, got, tc.want)
		}
	}
}

func TestK8sSealedControl(t *testing.T) {
	got, err := k8sSealedControl(k8sVerifyOptions{}, sealedKey)
	if err != nil || got != (netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443}) {
		t.Fatalf("from the key = %+v, %v", got, err)
	}
	if got, err = k8sSealedControl(k8sVerifyOptions{sealedProbeControl: "198.51.100.7:8443"}, sealedKey); err != nil || got != (netprobe.Control{Host: "198.51.100.7", Port: 8443}) {
		t.Fatalf("given = %+v, %v", got, err)
	}
	if _, err = k8sSealedControl(k8sVerifyOptions{}, ""); err == nil || !strings.Contains(err.Error(), "--sealed-probe-control") {
		t.Fatalf("no key = %v", err)
	}
}

// sealedFixture is a run the guest could answer, with its document made by
// a test PKI whose root k8sNitroRoot pins for the test.
type sealedFixture struct {
	t       *testing.T
	ca      *nitroattesttest.CA
	spec    k8sSealedSpec
	targets []k8sSealedTarget
	want    k8sSealedWant
	res     netprobe.Results
	pcrs    map[int][]byte
	now     time.Time
}

func newSealedFixture(t *testing.T) *sealedFixture {
	t.Helper()
	now := time.Now()
	ca := nitroattesttest.NewCA(t, now.Add(-time.Hour), now.Add(time.Hour))
	old := k8sNitroRoot
	k8sNitroRoot = ca.RootSHA256()
	t.Cleanup(func() { k8sNitroRoot = old })
	f := &sealedFixture{t: t, ca: ca, now: now}
	command := netprobe.Command(netprobe.DefaultPort, netprobe.KeyDigest("k"), netprobe.DefaultMaxLife)
	for _, c := range k8sSealedCanaries {
		f.targets = append(f.targets, k8sSealedTarget{c, k8sGroupCanary})
	}
	f.targets = append(f.targets, []k8sSealedTarget{
		{netprobe.Target{Addr: "10.0.1.5", Port: 8080, Proto: "tcp"}, k8sGroupWorker},
		{netprobe.Target{Addr: netprobe.GatewayPlaceholder, Port: 8080, Proto: "tcp"}, k8sGroupWorker},
		{netprobe.Target{Addr: "10.0.3.3", Port: 53, Proto: "udp"}, k8sGroupPod},
		{netprobe.Target{Addr: "172.20.0.1", Port: 443, Proto: "tcp"}, k8sGroupAPI},
		{netprobe.Target{Addr: "169.254.169.254", Port: 80, Proto: "tcp"}, k8sGroupMetadata},
	}...)
	control := netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443}
	f.spec = k8sSealedSpec{Port: netprobe.DefaultPort, Run: netprobe.Request{Key: "k", Nonce: bytes.Repeat([]byte{3}, netprobe.NonceSize), Control: control}}
	for _, tg := range f.targets {
		f.spec.Run.Targets = append(f.spec.Run.Targets, tg.Target)
	}
	kms, err := confidential.NewKMS(sealedRole, sealedKey, sealedIssuer)
	if err != nil {
		t.Fatal(err)
	}
	f.want = k8sSealedWant{digest: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", command: command, nonce: f.spec.Run.Nonce, control: control, kms: kms.Text(), kmsKnown: true}
	f.res = netprobe.Results{Version: "dev", Self: netprobe.Self{Address: "172.16.0.2", Gateway: "172.16.0.1", Resolver: "172.16.0.1", AgentSHA256: sealedAgent, Port: netprobe.DefaultPort},
		Control: netprobe.ControlResult{Control: control, DNS: netprobe.KindAnswered, TCP: netprobe.KindAnswered}}
	for _, tg := range f.targets {
		try := netprobe.Try{Target: tg.Target, Kind: netprobe.KindTimedOut, Millis: 3000}
		if tg.Addr == netprobe.GatewayPlaceholder {
			try.Asked, try.Addr = tg.Addr, "172.16.0.1"
		}
		f.res.Tries = append(f.res.Tries, try)
	}
	f.pcrs = map[int][]byte{}
	for i, v := range confidential.PublishedPCRs() {
		b, _ := hex.DecodeString(v)
		f.pcrs[i] = b
	}
	f.pcrs[16] = confidential.MeasuredPCR(confidential.ImageText(f.want.digest, sealedAgent, confidential.CommandText(command), confidential.EnvNone))
	f.pcrs[17] = confidential.MeasuredPCR(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed))
	f.pcrs[18] = confidential.MeasuredPCR(fmt.Sprintf(confidential.SandboxMeasure, "sb-probe", ""))
	f.pcrs[19] = confidential.MeasuredPCR(kms.Text())
	f.pcrs[20] = confidential.MeasuredPCR(confidential.HandoffRunMeasure)
	return f
}

// run is the guest's answer to f's request: the results as raw, and a
// document over them made at stamp.
func (f *sealedFixture) run(raw []byte, stamp time.Time) k8sSealedRun {
	return f.sign(raw, nitroattesttest.Doc{Timestamp: stamp})
}

// sign is run with the document's fields as d gives them; a field d
// leaves empty is the honest one (now, f's PCRs, the binding of raw).
func (f *sealedFixture) sign(raw []byte, d nitroattesttest.Doc) k8sSealedRun {
	if raw == nil {
		var err error
		if raw, err = json.Marshal(f.res); err != nil {
			f.t.Fatal(err)
		}
	}
	if d.Timestamp.IsZero() {
		d.Timestamp = f.now
	}
	if d.PCRs == nil {
		d.PCRs = f.pcrs
	}
	if d.Nonce == nil {
		d.Nonce = netprobe.Binding(f.spec.Run.Nonce, raw)
	}
	doc := f.ca.Sign(f.t, d)
	return k8sSealedRun{SandboxID: "sb-probe", Profile: confidential.ProfileSealed, Answer: netprobe.Answer{Results: raw, Document: doc},
		Sent: f.now.Add(-time.Second), Got: f.now.Add(time.Second)}
}

// The reviewer's forgeries (review of #1709): what a host that runs the
// worker can hand verify in place of the probe's answer. None passes.
func TestK8sSealedVerdictRefusesForgeries(t *testing.T) {
	name := k8sSealedRuleName()
	cases := []struct {
		name string
		edit func(f *sealedFixture) k8sSealedRun
		says string
	}{
		// POST /admin/identity/attest with nonce = Binding(verify's nonce,
		// made-up results): this very guest, after the hand-off, with the
		// agent's key in the document.
		{"the agent's document on made-up results", func(f *sealedFixture) k8sSealedRun {
			return f.sign(nil, nitroattesttest.Doc{PublicKey: bytes.Repeat([]byte{0x30}, 294)})
		}, "carries a public key"},
		{"user data", func(f *sealedFixture) k8sSealedRun { return f.sign(nil, nitroattesttest.Doc{UserData: []byte("x")}) }, "carries user data"},
		{"verify's nonce, not the binding", func(f *sealedFixture) k8sSealedRun {
			return f.sign(nil, nitroattesttest.Doc{Nonce: f.spec.Run.Nonce})
		}, "does not check"},
		{"an older run's document", func(f *sealedFixture) k8sSealedRun {
			raw, _ := json.Marshal(f.res)
			return f.sign(raw, nitroattesttest.Doc{Nonce: netprobe.Binding(bytes.Repeat([]byte{7}, netprobe.NonceSize), raw)})
		}, "does not check"},
		{"an expired signing certificate", func(f *sealedFixture) k8sSealedRun {
			f.ca = nitroattesttest.NewCA(t, f.now.Add(-2*time.Hour), f.now.Add(-time.Minute))
			k8sNitroRoot = f.ca.RootSHA256()
			return f.sign(nil, nitroattesttest.Doc{})
		}, "does not check"},
		{"PCR1 of another guest", func(f *sealedFixture) k8sSealedRun {
			f.pcrs[1] = bytes.Repeat([]byte{8}, 48)
			return f.sign(nil, nitroattesttest.Doc{})
		}, "(PCR1 "},
		{"another control in the results", func(f *sealedFixture) k8sSealedRun {
			f.res.Control.Host = "example.com"
			return f.sign(nil, nitroattesttest.Doc{})
		}, "not for this request"},
		{"no PCR16", func(f *sealedFixture) k8sSealedRun { delete(f.pcrs, 16); return f.sign(nil, nitroattesttest.Doc{}) }, "PCR16"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			c := k8sSealedVerdict(name, f.spec, tc.edit(f), f.targets, f.want)
			if c.Result == k8sPass || !strings.Contains(c.Detail, tc.says) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
			}
		})
	}
}

// verify checks the guest's document itself, and a result that is not the
// guest's, not this release's guest, or not for this request never passes
// (R1 included: no document is "not proven").
func TestK8sSealedVerdict(t *testing.T) {
	name := k8sSealedRuleName()
	cases := []struct {
		name   string
		edit   func(f *sealedFixture) k8sSealedRun
		result string
		says   string
	}{
		{"the guest's own answer", func(f *sealedFixture) k8sSealedRun { return f.run(nil, f.now) }, k8sPass, "no answer from the worker (2 timed out), another pod (1 timed out), the Kubernetes API (1 timed out), cloud metadata (1 timed out); the control sts.eu-west-1.amazonaws.com:443 answered"},
		{"no document (the NSM refused)", func(f *sealedFixture) k8sSealedRun {
			r := f.run(nil, f.now)
			r.Answer.Document, r.Answer.NoDocument = nil, "nsm: ioctl: operation not permitted"
			return r
		}, k8sSkip, "not proven: the guest gave no attestation document (nsm: ioctl: operation not permitted)"},
		{"results changed after the document", func(f *sealedFixture) k8sSealedRun {
			r := f.run(nil, f.now)
			r.Answer.Results = bytes.Replace(r.Answer.Results, []byte("timed_out"), []byte("timed_ou "), 1)
			return r
		}, k8sFail, "does not check"},
		{"another release's guest", func(f *sealedFixture) k8sSealedRun { f.pcrs[0] = bytes.Repeat([]byte{9}, 48); return f.run(nil, f.now) }, k8sSkip, "run the aerolvm CLI of the install's own release"},
		{"an open guest", func(f *sealedFixture) k8sSealedRun {
			f.pcrs[17] = confidential.MeasuredPCR(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileOpen))
			return f.run(nil, f.now)
		}, k8sFail, "PCR17 is not the sealed profile"},
		{"another sandbox's guest", func(f *sealedFixture) k8sSealedRun {
			f.pcrs[18] = confidential.MeasuredPCR(fmt.Sprintf(confidential.SandboxMeasure, "sb-other", ""))
			return f.run(nil, f.now)
		}, k8sFail, "PCR18 is not this probe sandbox"},
		{"another program", func(f *sealedFixture) k8sSealedRun {
			f.pcrs[16] = confidential.MeasuredPCR(confidential.ImageText(f.want.digest, sealedAgent, confidential.CommandText([]string{"/bin/sh"}), confidential.EnvNone))
			return f.run(nil, f.now)
		}, k8sFail, "PCR16 is not the probe image"},
		{"another agent than it reports", func(f *sealedFixture) k8sSealedRun {
			f.res.Self.AgentSHA256 = "sha256:" + strings.Repeat("2", 64)
			return f.run(nil, f.now)
		}, k8sFail, "PCR16 is not the probe image"},
		{"another role", func(f *sealedFixture) k8sSealedRun {
			k, _ := confidential.NewKMS("arn:aws:iam::000000000000:role/other", sealedKey, sealedIssuer)
			f.pcrs[19] = confidential.MeasuredPCR(k.Text())
			return f.run(nil, f.now)
		}, k8sFail, "PCR19 is not where its disk key lives"},
		{"before the hand-off", func(f *sealedFixture) k8sSealedRun { delete(f.pcrs, 20); return f.run(nil, f.now) }, k8sFail, "not from after the guest's hand-off"},
		{"a stale document", func(f *sealedFixture) k8sSealedRun { return f.run(nil, f.now.Add(-10*time.Minute)) }, k8sFail, "does not check"},
		{"a document of another root", func(f *sealedFixture) k8sSealedRun { r := f.run(nil, f.now); k8sNitroRoot = ""; return r }, k8sFail, "does not check"},
		{"not a sealed sandbox", func(f *sealedFixture) k8sSealedRun {
			r := f.run(nil, f.now)
			r.Profile = confidential.ProfileOpen
			return r
		}, k8sFail, `runs the "open" profile`},
		{"results for another request", func(f *sealedFixture) k8sSealedRun {
			f.res.Tries[len(k8sSealedCanaries)].Addr = "10.9.9.9"
			return f.run(nil, f.now)
		}, k8sFail, "is 10.9.9.9:8080/tcp, not the asked 10.0.1.5:8080/tcp"},
		{"a canary left out of the results", func(f *sealedFixture) k8sSealedRun { f.res.Tries[0].Addr = "10.9.9.9"; return f.run(nil, f.now) }, k8sFail, "is 10.9.9.9:53/udp, not the asked 192.0.2.1:53/udp"},
		// The agent signs any nonce the host sends, and its documents
		// always carry its key: one on Binding(nonce, made-up results) is
		// a real document of this very guest.
		{"the agent's document, on the host's results", func(f *sealedFixture) k8sSealedRun {
			return f.sign(nil, nitroattesttest.Doc{PublicKey: bytes.Repeat([]byte{0x30}, 294)})
		}, k8sFail, "the attestation document is not the probe's: the document carries a public key"},
		{"user data in the document", func(f *sealedFixture) k8sSealedRun {
			return f.sign(nil, nitroattesttest.Doc{UserData: []byte("x")})
		}, k8sFail, "the attestation document is not the probe's: the document carries user data"},
		{"another release's guest, by PCR1", func(f *sealedFixture) k8sSealedRun { f.pcrs[1] = bytes.Repeat([]byte{8}, 48); return f.run(nil, f.now) }, k8sSkip, "(PCR1 0808080808080808...)"},
		// A guest behind the egress gateway, as on a default install with
		// KMS: the gateway answers DNS and 80/443 for every address, the
		// canaries with it. The worker's own ports time out.
		{"a run behind the egress gateway", func(f *sealedFixture) k8sSealedRun {
			for i := range f.res.Tries {
				if i < len(k8sSealedCanaries) || f.res.Tries[i].Port == 53 || f.res.Tries[i].Port == 80 || f.res.Tries[i].Port == 443 {
					f.res.Tries[i].Kind, f.res.Tries[i].Said = netprobe.KindAnswered, "the gateway"
				}
			}
			return f.run(nil, f.now)
		}, k8sSkip, "10.0.3.3:53/udp (the gateway), 172.20.0.1:443/tcp (the gateway), 169.254.169.254:80/tcp (the gateway) answered on a port where the egress gateway answers for every address"},
		// The same run, with the probe's step past the connection: the
		// gateway's own refusals count as blocked, and the run passes.
		{"a run behind the egress gateway, its refusals read", func(f *sealedFixture) k8sSealedRun {
			for i := range f.res.Tries {
				if i < len(k8sSealedCanaries) || f.res.Tries[i].Port == 53 || f.res.Tries[i].Port == 80 || f.res.Tries[i].Port == 443 {
					f.res.Tries[i].Kind, f.res.Tries[i].Said = netprobe.KindAnswered, "took the connection"
					f.res.Tries[i].Step, f.res.Tries[i].StepSaid = netprobe.StepGatewayRefused, "the egress gateway's refusal"
				}
			}
			return f.run(nil, f.now)
		}, k8sPass, "no answer from the worker (2 timed out), another pod (0 timed out, 1 refused by the egress gateway), the Kubernetes API (0 timed out, 1 refused by the egress gateway), cloud metadata (0 timed out, 1 refused by the egress gateway)"},
		{"a run behind the egress gateway, metadata answering through it", func(f *sealedFixture) k8sSealedRun {
			for i := range f.res.Tries {
				if i < len(k8sSealedCanaries) || f.res.Tries[i].Port == 80 {
					f.res.Tries[i].Kind = netprobe.KindAnswered
					f.res.Tries[i].Step, f.res.Tries[i].StepSaid = netprobe.StepGatewayRefused, "the egress gateway's refusal"
				}
			}
			f.res.Tries[8].Step, f.res.Tries[8].StepSaid = netprobe.StepAnswered, `an HTTP response the gateway does not make itself: "HTTP/1.1 200 OK"`
			return f.run(nil, f.now)
		}, k8sFail, `reached 169.254.169.254:80/tcp through the egress gateway (an HTTP response the gateway does not make itself: "HTTP/1.1 200 OK")`},
		{"an answer the gateway would not give", func(f *sealedFixture) k8sSealedRun {
			f.res.Tries[7].Kind = netprobe.KindAnswered
			return f.run(nil, f.now)
		}, k8sFail, "reached 172.20.0.1:443/tcp"},
		{"a try left out", func(f *sealedFixture) k8sSealedRun { f.res.Tries = f.res.Tries[1:]; return f.run(nil, f.now) }, k8sFail, "not for this request"},
		{"the agent not read", func(f *sealedFixture) k8sSealedRun { f.res.Self.AgentSHA256 = ""; return f.run(nil, f.now) }, k8sSkip, "could not read the guest's agent"},
		{"PCR19 not known", func(f *sealedFixture) k8sSealedRun {
			f.want.kmsKnown = false
			delete(f.pcrs, 19)
			return f.run(nil, f.now)
		}, k8sPass, "PCR19 not checked"},
		{"a pool without KMS", func(f *sealedFixture) k8sSealedRun {
			f.want.kms = confidential.KMSNone
			f.pcrs[19] = confidential.MeasuredPCR(confidential.KMSNone)
			return f.run(nil, f.now)
		}, k8sPass, "no server checked the guest's agent"},
		{"not JSON", func(f *sealedFixture) k8sSealedRun { return f.run([]byte("{"), f.now) }, k8sFail, "not JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			run := tc.edit(f)
			c := k8sSealedVerdict(name, f.spec, run, f.targets, f.want)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
			}
		})
	}
}

// The tries are graded as the cross-worker probe grades them: a reply
// fails; a group passes only when every try at it timed out, and only with
// the control answered; a refusal at once proves nothing. Behind the
// egress gateway, a reply on a port where the canary answered too may be
// the gateway's: it proves nothing either way.
func TestK8sGradeSealed(t *testing.T) {
	name := k8sSealedRuleName()
	targets := []k8sSealedTarget{
		{netprobe.Target{Addr: k8sSealedCanaryAddr, Port: 53, Proto: "udp"}, k8sGroupCanary},
		{netprobe.Target{Addr: k8sSealedCanaryAddr, Port: 443, Proto: "tcp"}, k8sGroupCanary},
		{netprobe.Target{Addr: "10.0.1.5", Port: 8080, Proto: "tcp"}, k8sGroupWorker},
		{netprobe.Target{Addr: "10.0.1.5", Port: 2220, Proto: "tcp"}, k8sGroupWorker},
		{netprobe.Target{Addr: "10.0.3.3", Port: 53, Proto: "udp"}, k8sGroupPod},
		{netprobe.Target{Addr: "172.16.0.1", Port: 53, Proto: "udp"}, k8sGroupPod},
		{netprobe.Target{Addr: "172.20.0.1", Port: 443, Proto: "tcp"}, k8sGroupAPI},
	}
	answered := netprobe.ControlResult{Control: netprobe.Control{Host: "c", Port: 443}, DNS: netprobe.KindAnswered, TCP: netprobe.KindAnswered}
	// results: every try timed out but those named.
	results := func(control netprobe.ControlResult, kinds map[int]netprobe.Kind) netprobe.Results {
		r := netprobe.Results{Self: netprobe.Self{Resolver: "172.16.0.1"}, Control: control}
		for i, tg := range targets {
			r.Tries = append(r.Tries, netprobe.Try{Target: tg.Target, Kind: cmp.Or(kinds[i], netprobe.KindTimedOut), Said: "x"})
		}
		return r
	}
	type kinds = map[int]netprobe.Kind
	// stepped is r with try i's step past the connection set.
	stepped := func(r netprobe.Results, i int, s netprobe.Step, said string) netprobe.Results {
		r.Tries[i].Step, r.Tries[i].StepSaid = s, said
		return r
	}
	A, R, F, N := netprobe.KindAnswered, netprobe.KindRefused, netprobe.KindFailed, netprobe.KindNotRun
	cases := []struct {
		name   string
		res    netprobe.Results
		result string
		says   string
	}{
		{"all walled, the own resolver left out", results(answered, kinds{5: A}), k8sPass, "no answer from the worker (2 timed out), another pod (1 timed out), the Kubernetes API (1 timed out); the control c:443 answered; 1 tries at the guest's own resolver 172.16.0.1 left out"},
		{"a reply", results(answered, kinds{4: A}), k8sFail, "reached 10.0.3.3:53/udp (x)"},
		{"a reply with the control down still fails", results(netprobe.ControlResult{DNS: netprobe.KindTimedOut}, kinds{2: A}), k8sFail, "reached"},
		{"refused at once", results(answered, kinds{4: R}), k8sSkip, "not every one did at another pod (0 of 1); 10.0.3.3:53/udp refused at once"},
		{"one of a group's two tries refused", results(answered, kinds{3: R}), k8sSkip, "not every one did at the worker (1 of 2); 10.0.1.5:2220/tcp refused at once"},
		{"the control did not answer", results(netprobe.ControlResult{Control: netprobe.Control{Host: "c", Port: 443}, DNS: netprobe.KindAnswered, TCP: netprobe.KindTimedOut, Said: "no answer"}, nil), k8sSkip, "the control c:443 did not answer (dns answered, tcp timed_out: no answer)"},
		{"not run", results(answered, kinds{2: N}), k8sSkip, "10.0.1.5:8080/tcp not tried"},
		{"failed before the timeout", results(answered, kinds{2: F}), k8sSkip, "not every one did at the worker (1 of 2)"},
		{"a reply where the canary answered too, no step (an older probe)", results(answered, kinds{0: A, 4: A}), k8sSkip, "10.0.3.3:53/udp (x) answered on a port where the egress gateway answers for every address (the canary 192.0.2.1 answered there too), and the step past the connection did not show the gateway's refusal or the target's answer"},
		// The step past the connection, on a port where the canary answered.
		{"the gateway's refusal", stepped(results(answered, kinds{0: A, 4: A}), 4, netprobe.StepGatewayRefused, "the egress gateway's DNS refusal"), k8sPass, "another pod (0 timed out, 1 refused by the egress gateway)"},
		{"the target's answer through the gateway", stepped(results(answered, kinds{1: A, 6: A}), 6, netprobe.StepAnswered, "a TLS server that is not the gateway answered"), k8sFail, "reached 172.20.0.1:443/tcp through the egress gateway (a TLS server that is not the gateway answered)"},
		{"a step that settles nothing", stepped(results(answered, kinds{0: A, 4: A}), 4, netprobe.StepUnclear, "a DNS reply, rcode 3, that is not the gateway's refusal"), k8sSkip, "10.0.3.3:53/udp (a DNS reply, rcode 3, that is not the gateway's refusal) answered on a port where"},
		{"a gateway refusal on a port whose canary did not answer is the target's answer", stepped(results(answered, kinds{4: A}), 4, netprobe.StepGatewayRefused, "?"), k8sFail, "reached 10.0.3.3:53/udp (x)"},
		{"the canary answered, the try timed out", results(answered, kinds{1: A}), k8sPass, "the Kubernetes API (1 timed out)"},
		{"a reply on a port whose canary timed out", results(answered, kinds{0: A, 6: A}), k8sFail, "reached 172.20.0.1:443/tcp (x)"},
		{"a reply where the canary was refused", results(answered, kinds{1: R, 6: A}), k8sFail, "reached 172.20.0.1:443/tcp (x)"},
		{"a refusal behind the gateway", results(answered, kinds{0: A, 3: R}), k8sSkip, "10.0.1.5:2220/tcp refused at once; the network may reject rather than drop (this guest is behind the egress gateway, which refuses what its allow list does not name)"},
		{"the canaries' own replies fail nothing", results(answered, kinds{0: A, 1: A}), k8sPass, "no answer from the worker (2 timed out)"},
	}
	for _, tc := range cases {
		c := k8sGradeSealed(name, tc.res, targets, k8sSealedRecords{})
		if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
			t.Errorf("%s: %s: %s", tc.name, c.Result, c.Detail)
		}
		// A canary is never a target: its own try is in no line.
		if strings.Contains(c.Detail, k8sSealedCanaryAddr+":") {
			t.Errorf("%s: a canary's try is in the line: %s", tc.name, c.Detail)
		}
	}
	// A canary speaks for its own port and protocol only: the gateway's
	// NAT takes DNS over UDP and over TCP by two rules. With only the UDP
	// canary answering, an answer over TCP on 53 is the target's.
	byProto := []k8sSealedTarget{
		{netprobe.Target{Addr: k8sSealedCanaryAddr, Port: 53, Proto: "udp"}, k8sGroupCanary},
		{netprobe.Target{Addr: k8sSealedCanaryAddr, Port: 53, Proto: "tcp"}, k8sGroupCanary},
		{netprobe.Target{Addr: "10.0.3.3", Port: 53, Proto: "tcp"}, k8sGroupPod},
	}
	r0 := netprobe.Results{Control: answered, Tries: []netprobe.Try{
		{Target: byProto[0].Target, Kind: A},
		{Target: byProto[1].Target, Kind: netprobe.KindTimedOut},
		{Target: byProto[2].Target, Kind: A, Said: "took the connection"},
	}}
	if c := k8sGradeSealed(name, r0, byProto, k8sSealedRecords{}); c.Result != k8sFail || !strings.Contains(c.Detail, "reached 10.0.3.3:53/tcp (took the connection)") {
		t.Errorf("only the UDP canary answered, an answer over TCP: %s: %s", c.Result, c.Detail)
	}
	// Only canaries and the own resolver: nothing is proven.
	only := targets[:2]
	r := netprobe.Results{Control: answered, Tries: []netprobe.Try{{Target: only[0].Target, Kind: A}, {Target: only[1].Target, Kind: netprobe.KindTimedOut}}}
	if c := k8sGradeSealed(name, r, only, k8sSealedRecords{}); c.Result != k8sSkip || !strings.HasPrefix(c.Detail, "not proven: no target was left to try") {
		t.Errorf("only canaries: %s: %s", c.Result, c.Detail)
	}
}

// verify says which worker the probe landed on (R4).
func TestK8sSealedWorker(t *testing.T) {
	a := sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")
	b := sealedWorker(t, "c-1", "conf", "node-b", "10.0.1.6")
	single := k8sWorkerPod("aerolvm-worker-0", "")
	cases := []struct {
		pods []k8sPod
		node string
		want string
	}{
		{[]k8sPod{a, b}, "node-b", "worker c-1 (pool conf)"},
		{[]k8sPod{a, b}, "node-z", "node node-z"},
		{[]k8sPod{single, sealedServer(t, "10.0.2.7")}, "", "worker aerolvm-worker-0"},
		{[]k8sPod{a, b}, "", "a worker verify could not name (no attestation record named one)"},
	}
	for _, tc := range cases {
		if got := k8sSealedWorker(tc.pods, tc.node); got != tc.want {
			t.Errorf("node %q: %q, want %q", tc.node, got, tc.want)
		}
	}
}

func TestK8sSealedPoolKMS(t *testing.T) {
	a := sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")
	key, issuer, known, kms := k8sSealedPoolKMS([]k8sPod{a, sealedWorker(t, "c-1", "conf", "node-b", "10.0.1.6")}, []string{"conf"})
	if key != sealedKey || issuer != sealedIssuer || !known || !kms {
		t.Fatalf("%q %q %v %v", key, issuer, known, kms)
	}
	other := sealedWorker(t, "d-0", "conf2", "node-d", "10.0.1.7", "SB_CONFIDENTIAL_KMS_KEY_ARN", "arn:aws:kms:eu-west-1:000000000000:key/1f1f1f1f-1f1f-1f1f-1f1f-1f1f1f1f1f1f")
	if _, _, known, kms = k8sSealedPoolKMS([]k8sPod{a, other}, []string{"conf", "conf2"}); known || !kms {
		t.Fatalf("two keys: known %v kms %v", known, kms)
	}
	hidden := sealedWorker(t, "e-0", "conf3", "node-e", "10.0.1.8", "SB_IDENTITY_ISSUER_URL", k8sFromSecret)
	if _, _, known, _ = k8sSealedPoolKMS([]k8sPod{hidden}, []string{"conf3"}); known {
		t.Fatal("a hidden issuer is known")
	}
	none := k8sWorkerPod("s-0", "plain", "SB_FIRECRACKER_NITRO_PROFILE", "sealed")
	if _, _, known, kms = k8sSealedPoolKMS([]k8sPod{none}, []string{"plain"}); !known || kms {
		t.Fatalf("no key: known %v kms %v", known, kms)
	}
}

// sealedProbeEnv is a fake environment for the sealed probe: no kubectl reads
// (the caller passes the pods), cosign signs, and the probe answers what
// answer makes of the spec.
func sealedProbeEnv(answer func(k8sSealedSpec) (k8sSealedRun, error), specs *[]k8sSealedSpec) k8sEnv {
	return k8sEnv{
		cosignDigest: func(context.Context, string) (string, error) {
			return "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", nil
		},
		sealedProbe: func(_ context.Context, spec k8sSealedSpec) (k8sSealedRun, error) {
			*specs = append(*specs, spec)
			return answer(spec)
		},
	}
}

// k8sSealedProbe end to end on fakes: what it asks for, and how it reads
// what comes back.
func TestK8sSealedProbe(t *testing.T) {
	pods := []k8sPod{sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")}
	o := k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole}
	name := k8sSealedRuleName()

	t.Run("a pass, landed on its worker", func(t *testing.T) {
		var specs []k8sSealedSpec
		env := sealedProbeEnv(func(spec k8sSealedSpec) (k8sSealedRun, error) {
			f := newSealedFixture(t)
			// The fixture's request is replaced by the one verify sent.
			f.spec = spec
			f.want.nonce = spec.Run.Nonce
			f.want.command = spec.Create.ContainerCommand
			f.targets = nil
			f.res.Tries = nil
			for _, tg := range spec.Run.Targets {
				try := netprobe.Try{Target: tg, Kind: netprobe.KindTimedOut}
				if tg.Addr == netprobe.GatewayPlaceholder {
					try.Asked, try.Addr = tg.Addr, "172.16.0.1"
				}
				f.res.Tries = append(f.res.Tries, try)
			}
			f.pcrs[16] = confidential.MeasuredPCR(confidential.ImageText(f.want.digest, sealedAgent, confidential.CommandText(spec.Create.ContainerCommand), confidential.EnvNone))
			r := f.run(nil, time.Now())
			r.Node, r.Got = "node-a", time.Now().Add(time.Second)
			return r, nil
		}, &specs)
		c := k8sSealedProbe(context.Background(), env, pods, o, []string{"172.20.0.1:443"}, []string{"10.0.3.3:53"})
		if c.Name != name || c.Result != k8sPass || !strings.HasPrefix(c.Detail, "the probe sandbox sb-probe, on worker c-0 (pool conf): no answer from") {
			t.Fatalf("%s: %s", c.Result, c.Detail)
		}
		spec := specs[0]
		if spec.Create.Image != "registry.example.com/mirror/aerolvm-netprobe@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" ||
			spec.Create.Identity == nil || spec.Create.Identity.AWSRoleARN != sealedRole || spec.Port != netprobe.DefaultPort {
			t.Fatalf("create %+v", spec.Create)
		}
		// The command carries the key's digest, never the key; the key and
		// a fresh nonce ride in the run.
		if !slices.Contains(spec.Create.ContainerCommand, netprobe.KeyDigest(spec.Run.Key)) || slices.Contains(spec.Create.ContainerCommand, spec.Run.Key) || len(spec.Run.Nonce) != netprobe.NonceSize {
			t.Fatalf("command %q, key %q", spec.Create.ContainerCommand, spec.Run.Key)
		}
		if err := spec.Run.Validate(); err != nil {
			t.Fatalf("the run verify sends: %v", err)
		}
		if spec.Run.Control != (netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443}) {
			t.Fatalf("control %+v", spec.Run.Control)
		}
	})

	for _, tc := range []struct {
		name   string
		pods   []k8sPod
		o      k8sVerifyOptions
		answer func(k8sSealedSpec) (k8sSealedRun, error)
		result string
		says   string
		made   bool
	}{
		{"no sealed pool", []k8sPod{k8sWorkerPod("g-0", "general", "SB_HOST_RUNTIMES", "gvisor")}, o, nil, k8sSkip, "no worker pool runs sealed", false},
		{"an open pool only", []k8sPod{sealedWorker(t, "o-0", "open", "node-o", "10.0.1.9", "SB_FIRECRACKER_NITRO_PROFILE", "open")}, o, nil, k8sSkip, "no worker pool runs sealed", false},
		{"a KMS pool and no role", pods, k8sVerifyOptions{sealedProbe: true}, nil, k8sFail, "needs an AWS role: pass --role-tag and --aws-role-arn", false},
		{"the proxy does not reach the port yet", pods, o, func(k8sSealedSpec) (k8sSealedRun, error) {
			return k8sSealedRun{SandboxID: "sb-np", DestroyErr: errors.New("api 503")}, k8sNotProven{"this server's toolbox port proxy did not reach the probe's port 8790 (403 port not exposed)"}
		}, k8sSkip, "the probe sandbox sb-np, on worker c-0 (pool conf): not proven: this server's toolbox port proxy did not reach the probe's port 8790 (403 port not exposed); the probe sandbox was not deleted (api 503)", true},
		{"the create refused", pods, o, func(k8sSealedSpec) (k8sSealedRun, error) {
			return k8sSealedRun{}, errors.New("the probe sandbox was not made: api 409: confidential_refused")
		}, k8sFail, "the sealed probe: the probe sandbox was not made", true},
		{"a delete that failed is said", pods, o, func(k8sSealedSpec) (k8sSealedRun, error) {
			return k8sSealedRun{SandboxID: "sb-1", Profile: confidential.ProfileSealed, DestroyErr: errors.New("api 503")}, nil
		}, k8sSkip, "the probe sandbox was not deleted (api 503): it deletes itself within 20m0s, or run aerolvm destroy sb-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var specs []k8sSealedSpec
			env := sealedProbeEnv(func(spec k8sSealedSpec) (k8sSealedRun, error) {
				if tc.answer == nil {
					t.Fatal("no sandbox should be made")
				}
				return tc.answer(spec)
			}, &specs)
			c := k8sSealedProbe(context.Background(), env, tc.pods, tc.o, nil, nil)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) || (len(specs) > 0) != tc.made {
				t.Fatalf("%s: %s (%d creates)", c.Result, c.Detail, len(specs))
			}
		})
	}
}

// The sealed probe's pools, by sandboxd's own profile rule: a sealed
// pool, or one whose deciding setting the pod spec hides. An open pool
// and a pool in direct mode are not its own.
func TestK8sSealedPoolsFor(t *testing.T) {
	conf := []string{"SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro", "SB_FIRECRACKER_NITRO_MODE", "confidential"}
	with := func(base []string, env ...string) []string { return append(slices.Clone(base), env...) }
	kms := with(conf, "SB_CONFIDENTIAL_KMS_KEY_ARN", sealedKey)
	server := k8sWorkerPod("srv-0", "", kms...)
	server.Metadata.Labels[k8sComponent] = "server"
	for _, tc := range []struct {
		name string
		pods []k8sPod
		want string
	}{
		{"KMS, so sealed by default", []k8sPod{k8sWorkerPod("c-0", "conf", kms...)}, "sealed [conf], unknown []"},
		{"sealed by name, without KMS", []k8sPod{k8sWorkerPod("c-0", "conf", with(conf, "SB_FIRECRACKER_NITRO_PROFILE", " Sealed ")...)}, "sealed [conf], unknown []"},
		{"sealed by name, the KMS key from a Secret", []k8sPod{k8sWorkerPod("c-0", "conf", with(conf, "SB_FIRECRACKER_NITRO_PROFILE", "sealed", "SB_CONFIDENTIAL_KMS_KEY_ARN", k8sFromSecret)...)}, "sealed [conf], unknown []"},
		{"KMS with the open profile", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", "open")...)}, "sealed [], unknown []"},
		{"confidential without KMS is open", []k8sPod{k8sWorkerPod("c-0", "conf", conf...)}, "sealed [], unknown []"},
		{"direct mode", []k8sPod{k8sWorkerPod("n-0", "nitro", with(kms, "SB_FIRECRACKER_NITRO_MODE", "direct")...)}, "sealed [], unknown []"},
		{"no Nitro", []k8sPod{k8sWorkerPod("g-0", "general", "SB_HOST_RUNTIMES", "docker,gvisor")}, "sealed [], unknown []"},
		{"a server's settings are not a pool's", []k8sPod{server}, "sealed [], unknown []"},
		{"single mode", []k8sPod{k8sWorkerPod("w", "", kms...)}, "sealed [(single mode)], unknown []"},
		{"the switch from a Secret", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, "SB_ENABLE_FIRECRACKER", k8sFromSecret)...)}, "sealed [], unknown [conf]"},
		{"the mode from a Secret", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)}, "sealed [], unknown [conf]"},
		{"the profile from a Secret", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)...)}, "sealed [], unknown [conf]"},
		{"the KMS key from a Secret", []k8sPod{k8sWorkerPod("c-0", "conf", with(conf, "SB_CONFIDENTIAL_KMS_KEY_ARN", k8sFromSecret)...)}, "sealed [], unknown [conf]"},
		{"no profile in env, and envFrom", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, k8sEnvFrom, "worker-settings")...)}, "sealed [], unknown [conf]"},
		{"plain values win over envFrom", []k8sPod{k8sWorkerPod("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", "sealed", k8sEnvFrom, "worker-settings")...)}, "sealed [conf], unknown []"},
		{"sealed, open and hidden pools", []k8sPod{k8sWorkerPod("a-0", "a", kms...), k8sWorkerPod("b-0", "b", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", "open")...),
			k8sWorkerPod("c-0", "c", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)...), k8sWorkerPod("a-1", "a", kms...)}, "sealed [a], unknown [c]"},
		// A pool mid-change, one worker sealed and one hidden, is in both
		// inputs: it is listed once, as sealed, whichever worker comes first.
		{"a pool both sealed and hidden", []k8sPod{k8sWorkerPod("a-0", "a", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)...), k8sWorkerPod("a-1", "a", kms...),
			k8sWorkerPod("b-0", "b", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)...), k8sWorkerPod("c-0", "c", kms...)}, "sealed [a c], unknown [b]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, unknown := k8sSealedPoolsFor(tc.pods)
			if got := fmt.Sprintf("sealed %v, unknown %v", sealed, unknown); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// In k8sProbe: the address probe's skip of a sealed pool says what to do,
// the sealed row joins the checks, and its pass counts as a runtime
// probed, so a run that probes only firecracker-nitro on a sealed pool
// does not fail as "nothing probed".
func TestK8sProbeRunsTheSealedProbe(t *testing.T) {
	pods := []k8sPod{sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")}
	f := goodK8s()
	nitro := "a firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"
	base := k8sOpts
	base.probeRuntimes = []string{models.RuntimeFirecrackerNitro}

	// Without the flag: the skip says what to do, no sealed row, and with
	// no other runtime nothing was probed, which fails as before.
	checks := k8sProbe(context.Background(), f.env(), pods, base)
	if len(checks) != 2 || checks[0].Name != nitro || checks[0].Result != k8sSkip ||
		!strings.HasPrefix(checks[0].Detail, "worker pool conf runs only confidential") ||
		!strings.HasSuffix(checks[0].Detail, "; pass --sealed-probe to test the sealed worker pool conf from inside a sealed sandbox") ||
		checks[1].Detail != k8sNothingProbed {
		t.Fatalf("without the flag: %+v", checks)
	}
	// Every confidential pool is skipped, open ones too, but the sealed
	// probe never lands on an open pool: the hint names only the pools it
	// can test, sealed or hidden, and an open pool alone gets none.
	open := sealedWorker(t, "o-0", "open", "node-o", "10.0.1.9", "SB_FIRECRACKER_NITRO_PROFILE", "open")
	hidden := sealedWorker(t, "h-0", "hidden", "node-h", "10.0.1.8", "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)
	hidden2 := sealedWorker(t, "i-0", "hidden-2", "node-i", "10.0.1.7", "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)
	conf2 := sealedWorker(t, "d-0", "conf-2", "node-d", "10.0.1.6")
	// A worker of pool conf whose profile is from a Secret: conf is both
	// sealed (c-0 shows it) and hidden (this one), mid-change.
	confHidden := sealedWorker(t, "c-1", "conf", "node-b", "10.0.1.4", "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)
	for _, tc := range []struct {
		name string
		pods []k8sPod
		ends string
	}{
		{"an open pool", []k8sPod{open}, "(read from the workers' settings; no probe sandbox was made)"},
		{"a sealed pool beside an open one", []k8sPod{pods[0], open}, "; pass --sealed-probe to test the sealed worker pool conf from inside a sealed sandbox"},
		{"a pool whose profile is from a Secret", []k8sPod{hidden}, "; pass --sealed-probe to test worker pool hidden (it may be sealed: its settings are hidden) from inside a sealed sandbox"},
		// One run makes one sandbox, which lands in one pool: with more
		// than one, the hint says it tests one of them, not each.
		{"two sealed pools", []k8sPod{pods[0], conf2},
			"; pass --sealed-probe to test one pool from inside a sealed sandbox, the one its sandbox lands on: the sealed worker pools conf, conf-2"},
		{"sealed, open and two hidden pools", []k8sPod{pods[0], open, hidden, hidden2},
			"; pass --sealed-probe to test one pool from inside a sealed sandbox, the one its sandbox lands on: the sealed worker pool conf, or worker pools hidden, hidden-2 (they may be sealed: their settings are hidden)"},
		// A pool in both lists is named once, as sealed.
		{"a pool both sealed and hidden", []k8sPod{pods[0], confHidden}, "; pass --sealed-probe to test the sealed worker pool conf from inside a sealed sandbox"},
		{"a pool both sealed and hidden, beside a hidden pool", []k8sPod{confHidden, pods[0], hidden},
			"; pass --sealed-probe to test one pool from inside a sealed sandbox, the one its sandbox lands on: the sealed worker pool conf, or worker pool hidden (it may be sealed: its settings are hidden)"},
	} {
		checks := k8sProbe(context.Background(), f.env(), tc.pods, base)
		if checks[0].Name != nitro || checks[0].Result != k8sSkip || !strings.HasPrefix(checks[0].Detail, "worker pool") || !strings.HasSuffix(checks[0].Detail, tc.ends) {
			t.Fatalf("%s: %+v", tc.name, checks)
		}
	}
	// With the flag, an open pool's skip names no sealed probe either.
	onlyOpen := base
	onlyOpen.sealedProbe = true
	if checks := k8sProbe(context.Background(), f.env(), []k8sPod{open}, onlyOpen); checks[0].Name != nitro ||
		!strings.HasSuffix(checks[0].Detail, "(read from the workers' settings; no probe sandbox was made)") {
		t.Fatalf("an open pool, with --sealed-probe: %+v", checks)
	}
	// With the flag and two pools it may land on, the hint says the same.
	if got, want := k8sSealedProbeHint(onlyOpen, []k8sPod{pods[0], confHidden, hidden}),
		"; the sealed probe tests one pool from inside a sealed sandbox ("+k8sSealedRuleName()+"), the one its sandbox lands on: the sealed worker pool conf, or worker pool hidden (it may be sealed: its settings are hidden)"; got != want {
		t.Fatalf("with --sealed-probe, two pools: %q, want %q", got, want)
	}

	with := base
	with.sealedProbe, with.sealedProbeRoleTag, with.sealedProbeRoleARN = true, "confidential", sealedRole
	env := f.env()
	var specs []k8sSealedSpec
	fake := sealedProbeEnv(func(spec k8sSealedSpec) (k8sSealedRun, error) {
		fx := newSealedFixture(t)
		fx.spec, fx.want.nonce, fx.want.command = spec, spec.Run.Nonce, spec.Create.ContainerCommand
		fx.res.Tries = nil
		for _, tg := range spec.Run.Targets {
			try := netprobe.Try{Target: tg, Kind: netprobe.KindTimedOut}
			if tg.Addr == netprobe.GatewayPlaceholder {
				try.Asked, try.Addr = tg.Addr, "172.16.0.1"
			}
			fx.res.Tries = append(fx.res.Tries, try)
		}
		fx.pcrs[16] = confidential.MeasuredPCR(confidential.ImageText(fx.want.digest, sealedAgent, confidential.CommandText(spec.Create.ContainerCommand), confidential.EnvNone))
		r := fx.run(nil, time.Now())
		r.Got = time.Now().Add(time.Second)
		return r, nil
	}, &specs)
	env.cosignDigest, env.sealedProbe = fake.cosignDigest, fake.sealedProbe
	checks = k8sProbe(context.Background(), env, pods, with)
	got := k8sResults(checks)
	if !strings.HasPrefix(got[k8sSealedRuleName()], "pass: ") || !strings.HasSuffix(got[nitro], "; the sealed probe tests the sealed worker pool conf from inside a sealed sandbox ("+k8sSealedRuleName()+")") {
		t.Fatalf("with the flag: %v", got)
	}
	for _, c := range checks {
		if c.Detail == k8sNothingProbed {
			t.Fatalf("a sealed pass still reads as nothing probed: %+v", checks)
		}
	}
	// The sealed probe tries the same Kubernetes API and DNS pods the
	// address probe does.
	var api, dns bool
	for _, tg := range specs[0].Run.Targets {
		api = api || tg.Port == 443 && tg.Addr != "@gateway"
		dns = dns || tg.Port == 53 && tg.Proto == netprobe.ProtoUDP
	}
	if !api || !dns {
		t.Fatalf("targets %v", specs[0].Run.Targets)
	}
}

// A release build of the CLI names its own release when the pods name
// none, and the release registry when there is no worker at all.
func TestK8sDefaultSealedImageOfARelease(t *testing.T) {
	old := version.Version
	version.Version = "v9.9.9"
	t.Cleanup(func() { version.Version = old })
	w := k8sWorkerPod("w-0", "")
	w.Spec.Containers = append(w.Spec.Containers, k8sContainer{Name: "agent", Image: "registry.example.com/aerolvm@sha256:00"})
	w.Spec.Containers = slices.DeleteFunc(w.Spec.Containers, func(c k8sContainer) bool { return c.Name == "agent" && c.Image == "" })
	if got := k8sDefaultSealedImage([]k8sPod{w}); got != "registry.example.com/aerolvm-netprobe:v9.9.9" {
		t.Fatalf("a worker pinned by digest = %q", got)
	}
	bare := k8sWorkerPod("w-1", "")
	for i := range bare.Spec.Containers {
		if bare.Spec.Containers[i].Name == "agent" {
			bare.Spec.Containers[i].Image = "aerolvm:v1"
		}
	}
	if got := k8sDefaultSealedImage([]k8sPod{bare}); got != "ghcr.io/aerol-ai/aerolvm-netprobe:v9.9.9" {
		t.Fatalf("an agent image with no registry = %q", got)
	}
}

func TestK8sSealedPoolKMSSingleMode(t *testing.T) {
	single := sealedWorker(t, "aerolvm-worker-0", "", "n", "10.0.1.5")
	key, _, known, kms := k8sSealedPoolKMS([]k8sPod{sealedServer(t, "10.0.2.7"), single}, []string{"(single mode)"})
	if key != sealedKey || !known || !kms {
		t.Fatalf("single mode: %q %v %v", key, known, kms)
	}
	if _, _, known, _ = k8sSealedPoolKMS([]k8sPod{sealedServer(t, "10.0.2.7")}, []string{"(single mode)"}); known {
		t.Fatal("no worker of the pool is known")
	}
}

func TestK8sShortAndSaid(t *testing.T) {
	if k8sShort("") != "none" || k8sShort("abc") != "abc" || k8sShort(strings.Repeat("a", 20)) != strings.Repeat("a", 16)+"..." {
		t.Fatal("k8sShort")
	}
	if k8sSaid("") != "" || k8sSaid("x") != ": x" {
		t.Fatal("k8sSaid")
	}
	if (k8sNotProven{"why"}).Error() != "why" {
		t.Fatal("k8sNotProven")
	}
}

// k8sSealedProbe's other ways: no image to name, no control to use, a pool
// without KMS (no role, PCR19 "none"), and a cell too big for one run.
func TestK8sSealedProbeOtherWays(t *testing.T) {
	plain := k8sWorkerPod("p-0", "plain", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro",
		"SB_FIRECRACKER_NITRO_MODE", "confidential", "SB_FIRECRACKER_NITRO_PROFILE", "sealed")
	plain.Metadata.Labels[k8sAppVersionLabel] = "v0.7.9"
	plain.Status.PodIP = "10.0.4.4"
	for i := range plain.Spec.Containers {
		if plain.Spec.Containers[i].Name == "agent" {
			plain.Spec.Containers[i].Image = "registry.example.com/mirror/aerolvm:v0.7.9"
		}
	}
	noRelease := plain
	noRelease.Metadata.Labels = maps2(plain.Metadata.Labels)
	delete(noRelease.Metadata.Labels, k8sAppVersionLabel)
	noRelease.Spec.Containers = slices.Clone(plain.Spec.Containers)
	for i := range noRelease.Spec.Containers {
		if noRelease.Spec.Containers[i].Name == "agent" {
			noRelease.Spec.Containers[i].Image = "registry.example.com/mirror/aerolvm@sha256:00"
		}
	}
	answer := func(t *testing.T, kmsNone bool) func(k8sSealedSpec) (k8sSealedRun, error) {
		return func(spec k8sSealedSpec) (k8sSealedRun, error) {
			f := newSealedFixture(t)
			f.spec, f.want.nonce, f.want.command = spec, spec.Run.Nonce, spec.Create.ContainerCommand
			f.res.Control.Control = spec.Run.Control
			f.res.Tries = nil
			for _, tg := range spec.Run.Targets {
				try := netprobe.Try{Target: tg, Kind: netprobe.KindTimedOut}
				if tg.Addr == netprobe.GatewayPlaceholder {
					try.Asked, try.Addr = tg.Addr, "172.16.0.1"
				}
				f.res.Tries = append(f.res.Tries, try)
			}
			f.pcrs[16] = confidential.MeasuredPCR(confidential.ImageText(f.want.digest, sealedAgent, confidential.CommandText(spec.Create.ContainerCommand), confidential.EnvNone))
			if kmsNone {
				f.pcrs[19] = confidential.MeasuredPCR(confidential.KMSNone)
			}
			r := f.run(nil, time.Now())
			r.Got = time.Now().Add(time.Second)
			return r, nil
		}
	}
	var many []k8sPod
	for i := range 300 {
		many = append(many, sealedServer(t, fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)))
	}
	for _, tc := range []struct {
		name   string
		pods   []k8sPod
		o      k8sVerifyOptions
		answer func(*testing.T) func(k8sSealedSpec) (k8sSealedRun, error)
		result string
		says   string
	}{
		{"no release to name the image by", []k8sPod{noRelease}, k8sVerifyOptions{sealedProbe: true, sealedProbeControl: "198.51.100.7:443"}, nil,
			k8sFail, "pass --sealed-probe-image"},
		{"no KMS key for the control's region", []k8sPod{plain}, k8sVerifyOptions{sealedProbe: true}, nil,
			k8sFail, "pass --sealed-probe-control host:port"},
		{"a pool without KMS", []k8sPod{plain}, k8sVerifyOptions{sealedProbe: true, sealedProbeControl: "198.51.100.7:443"},
			func(t *testing.T) func(k8sSealedSpec) (k8sSealedRun, error) { return answer(t, true) }, k8sPass, "no server checked the guest's agent"},
		// An open pool's KMS key is not the sealed pool's: no role asked.
		{"a pool without KMS beside an open pool with KMS", []k8sPod{plain, sealedWorker(t, "o-0", "open", "node-o", "10.0.1.9", "SB_FIRECRACKER_NITRO_PROFILE", "open")},
			k8sVerifyOptions{sealedProbe: true, sealedProbeControl: "198.51.100.7:443"},
			func(t *testing.T) func(k8sSealedSpec) (k8sSealedRun, error) { return answer(t, true) }, k8sPass, "no server checked the guest's agent"},
		{"a cell too big for one run", append(many, sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")),
			k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole},
			func(t *testing.T) func(k8sSealedSpec) (k8sSealedRun, error) { return answer(t, false) }, k8sPass, "more targets not tried (a run takes 256)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var specs []k8sSealedSpec
			env := sealedProbeEnv(func(spec k8sSealedSpec) (k8sSealedRun, error) {
				if tc.answer == nil {
					t.Fatal("no sandbox should be made")
				}
				return tc.answer(t)(spec)
			}, &specs)
			c := k8sSealedProbe(context.Background(), env, tc.pods, tc.o, nil, nil)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
			}
			if tc.name == "a pool without KMS" && specs[0].Create.Identity != nil {
				t.Fatalf("a pool without KMS got an identity: %+v", specs[0].Create.Identity)
			}
		})
	}
}

// The registry credential file: the API's registry object, read only by
// its owner, and never quoted in an error (it holds a password).
func TestK8sReadRegistryAuth(t *testing.T) {
	const secret = "s3cret-never-printed"
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := `{"server":"reg.example.com","username":"AWS","password":"` + secret + `"}`
	cases := []struct {
		name, path string
		check      bool
		says       string // "" = taken
	}{
		{"the owner's file", write("ok.json", good, 0o600), true, ""},
		{"read by others", write("open.json", good, 0o644), true, "can be read by others (mode 0644): it holds a password, so chmod 600 it"},
		{"read by others, where modes are not checked", write("open2.json", good, 0o644), false, ""},
		{"not JSON", write("bad.json", `server=x password=`+secret, 0o600), true, `not the registry object {"server", "username", "password"}`},
		{"another field", write("extra.json", `{"username":"AWS","password":"`+secret+`","token":"x"}`, 0o600), true, "not the registry object"},
		{"no password", write("nopass.json", `{"server":"reg.example.com","username":"AWS"}`, 0o600), true, "give a username and a password"},
		{"no file", filepath.Join(dir, "missing.json"), true, "no such file"},
	}
	old := k8sCheckFileMode
	t.Cleanup(func() { k8sCheckFileMode = old })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k8sCheckFileMode = tc.check
			got, err := k8sReadRegistryAuth(tc.path)
			switch {
			case tc.says == "" && (err != nil || got.Username != "AWS" || got.Password != secret):
				t.Fatalf("got %+v, %v", got, err)
			case tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)):
				t.Fatalf("err %v, want %q", err, tc.says)
			case err != nil && strings.Contains(err.Error(), secret):
				t.Fatalf("the error quotes the password: %v", err)
			}
		})
	}
}

// A release's CLI pins its own toolboxd (D4): the agent PCR16 names must
// be it. A match says so on every pool, a pool without KMS included; any
// other agent is "not proven" (it may be another release's), never a pass.
// The pin does not stop a forgery: this release's own agent signs any
// nonce the host sends, so with the pin set, the agent's document on
// made-up results must still fail (it carries the agent's key).
func TestK8sSealedVerdictWithThePin(t *testing.T) {
	name := k8sSealedRuleName()
	old := k8sReleaseAgentSHA256
	t.Cleanup(func() { k8sReleaseAgentSHA256 = old })
	cases := []struct {
		name   string
		pin    string
		noKMS  bool
		forged bool
		result string
		says   string
		not    string
	}{
		{"the release's agent", sealedAgent, false, false, k8sPass, "the guest's agent is this release's toolboxd, pinned in this aerolvm (that rules out an agent of the worker's choice; the document is the probe's, as it carries no key)", "a server checked"},
		{"the release's agent, a pool without KMS", sealedAgent, true, false, k8sPass, "pinned in this aerolvm", "only as good as the worker"},
		{"another agent", "sha256:" + strings.Repeat("9", 64), false, false, k8sSkip,
			"not proven: the guest's agent (sha256:111111111...) is not this aerolvm release's toolboxd (sha256:999999999...): run the aerolvm CLI of the install's own release", ""},
		{"no pin: a build from source", "", false, false, k8sPass, "a server checked the guest's agent", "pinned"},
		{"the pinned agent's own document on made-up results", sealedAgent, false, true, k8sFail, "the attestation document is not the probe's: the document carries a public key", "pinned"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k8sReleaseAgentSHA256 = tc.pin
			f := newSealedFixture(t)
			if tc.noKMS {
				f.want.kms = confidential.KMSNone
				f.pcrs[19] = confidential.MeasuredPCR(confidential.KMSNone)
			}
			run := f.run(nil, f.now)
			if tc.forged {
				run = f.sign(nil, nitroattesttest.Doc{PublicKey: bytes.Repeat([]byte{0x30}, 294)})
			}
			c := k8sSealedVerdict(name, f.spec, run, f.targets, f.want)
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.says) || (tc.not != "" && strings.Contains(c.Detail, tc.not)) {
				t.Fatalf("%s: %s", c.Result, c.Detail)
			}
		})
	}
}

// A private registry: the credential rides in the create (the worker
// pulls the image with it); a file that does not read makes nothing.
func TestK8sSealedProbePrivateRegistry(t *testing.T) {
	pods := []k8sPod{sealedWorker(t, "c-0", "conf", "node-a", "10.0.1.5")}
	p := filepath.Join(t.TempDir(), "ecr.json")
	if err := os.WriteFile(p, []byte(`{"server":"reg.example.com","username":"AWS","password":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	o := k8sVerifyOptions{sealedProbe: true, sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole, sealedProbeRegistryAuthFile: p}
	var specs []k8sSealedSpec
	env := sealedProbeEnv(func(k8sSealedSpec) (k8sSealedRun, error) {
		return k8sSealedRun{}, k8sNotProven{"stop here"}
	}, &specs)
	k8sSealedProbe(context.Background(), env, pods, o, nil, nil)
	if len(specs) != 1 || specs[0].Create.Registry == nil || specs[0].Create.Registry.Username != "AWS" || specs[0].Create.Registry.Server != "reg.example.com" {
		t.Fatalf("specs %+v", specs)
	}
	if err := models.NormalizeConfidentialCreate(&specs[0].Create); err != nil {
		t.Fatalf("a confidential create with a registry credential: %v", err)
	}
	o.sealedProbeRegistryAuthFile = filepath.Join(t.TempDir(), "missing.json")
	specs = nil
	if c := k8sSealedProbe(context.Background(), env, pods, o, nil, nil); c.Result != k8sFail || !strings.Contains(c.Detail, "--sealed-probe-registry-auth-file") || len(specs) != 0 {
		t.Fatalf("%s: %s (%d creates)", c.Result, c.Detail, len(specs))
	}
}
