package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// The sealed probe (--sealed-probe). A sealed confidential guest runs no
// command the host sends, so the address probe (k8sProbe), which is a
// command, can never run in one. Here the probe is the sandbox's own
// program instead (cmd/aerolvm-netprobe, internal/netprobe): verify
// creates a sealed firecracker-nitro sandbox from the release's probe
// image, named by its digest, with the probe's command, which the guest
// measures into PCR16. The program serves one run on its port. verify
// reads it through the toolbox port proxy, which a sealed agent still
// serves, and the program answers with what it tried and an attestation
// document from the guest's Nitro Security Module, whose nonce binds a
// fresh nonce of verify's to the exact bytes of the results.
//
// verify checks that document itself: AWS's root, the nonce, the
// release's guest (PCR0, 1, 2, 6 compiled into this CLI), the probe's
// image, program and agent (PCR16), the sealed profile (PCR17), this
// sandbox (PCR18), where its disk key lives (PCR19), the hand-off (PCR20),
// and no public key or user data in it (netprobe.CheckDocumentFields). That
// last check matters: the host can have the guest's agent sign any nonce
// (POST /admin/identity/attest), so a document of this very guest on
// Binding(nonce, made-up results) is easy to get. The agent's documents
// always carry its key; the probe's never do.
//
// Then it grades the tries as the cross-worker probe does: a connection
// made or a DNS reply fails; a group of targets passes only when every try
// at it timed out (or, behind the egress gateway, was refused by the
// gateway: below), and only while the control target answered; a refusal
// at once proves nothing by itself. One thing the cross-worker probe never
// meets: a guest behind the egress gateway, whose NAT answers DNS, and TCP
// to 80 and 443, for every address (k8sSealedCanaryAddr). Canaries show
// where it does. There the probe takes one step past the connection
// (netprobe.Step): the gateway's own refusal, byte for byte, counts as
// blocked; an answer the gateway never makes itself fails; anything else
// proves nothing. The gateway also refuses at once what its allow list
// does not name. Such a refusal counts as blocked too, but only with the
// gateway's own record of it in the probe sandbox's audit log
// (k8s_sealedrejects.go, which also says the gap that record has).
//
// What it cannot prove: the worker is the wall. A worker that is not
// honest can keep the wall up for this one guest. A pass says the wall
// held for this guest, at this time, seen from inside; not that the
// worker is honest. And the agent: anything in the guest that is root can
// ask the NSM for a document. On a pool with KMS, a server checked the
// agent before KMS gave the guest its disk key (PCR19 names KMS); on a
// pool without KMS, nothing did, and the detail says so.

const (
	// k8sSealedRuntime is the <runtime> of the sealed probe's rule name.
	k8sSealedRuntime = "sealed " + models.RuntimeFirecrackerNitro
	// The sandbox's own timers, so a probe whose verify died goes anyway:
	// a minute after its program ends (it ends after its one run, or after
	// netprobe.DefaultMaxLife with none), and at 20 minutes old whatever
	// happens. A confidential create takes destroy timers on every node
	// (models.RefuseConfidentialLifecycle refuses only stop timers,
	// serverless and restarts).
	k8sSealedDestroyAfterExit = time.Minute
	k8sSealedDestroyAtAge     = 20 * time.Minute
	// The bounds of each step. A KMS guest's boot waits up to about 7
	// minutes for STS and KMS before it gives up (confidential docs), so
	// the create gets 10.
	k8sSealedCreateTimeout  = 10 * time.Minute
	k8sSealedExposeTimeout  = 30 * time.Second
	k8sSealedRunTimeout     = 60 * time.Second
	k8sSealedAuditTimeout   = 30 * time.Second
	k8sSealedDestroyTimeout = 2 * time.Minute
	// k8sSealedImageName is the release's probe image
	// (packaging/images/netprobe.Dockerfile).
	k8sSealedImageName = "aerolvm-netprobe"
	// k8sSealedPurposeTag marks the probe's sandbox, so a leftover is easy
	// to find.
	k8sSealedPurposeTag = "aerolvm.io/purpose"
	k8sSealedPurpose    = "verify-sealed-probe"
	// k8sSealedNamePrefix starts the probe sandbox's name (k8sSealedCreate).
	k8sSealedNamePrefix = "aerolvm-verify-sealed-"
	// k8sAppVersionLabel is the release the chart labels its pods with.
	k8sAppVersionLabel = "app.kubernetes.io/version"
)

// k8sSealedReadyTimeout is how long the probe's port has to answer through
// the proxy, and k8sSealedPollEvery how often it is asked; tests shorten
// both.
var k8sSealedReadyTimeout = 60 * time.Second

var k8sSealedPollEvery = time.Second

// k8sSealedPollTimeout bounds one health read: a proxy that holds a read
// open must not hold the wait past its own limit.
var k8sSealedPollTimeout = 10 * time.Second

// k8sSealedCanaryAddr and k8sSealedCanaries are the probe's canaries
// (netprobe.CanaryAddr, netprobe.Canaries): TEST-NET-1, routed nowhere, at
// the ports the egress gateway's NAT takes for itself. A KMS guest is
// always behind the gateway (its create allow-lists STS and KMS), and so
// is any guest of a chart with blockPrivateByDefault. Where the canary
// answers, an answer at that port may be the gateway's; the probe's step
// past the connection (netprobe.Step) says whose.
const k8sSealedCanaryAddr = netprobe.CanaryAddr

var k8sSealedCanaries = netprobe.Canaries()

// k8sNitroRoot is the root a document must chain to: "" is AWS's
// (nitroattest.RootG1SHA256). Only tests set it.
var k8sNitroRoot = ""

// k8sReleaseAgentSHA256 is this release's own toolboxd for linux/amd64,
// "sha256:<hex>": the agent every confidential guest of the release runs
// (Nitro is x86_64; the aerolvm image and install.sh ship that file as the
// build made it). release.yml's cli job sets it (-X
// main.k8sReleaseAgentSHA256=...); a build from source leaves it "". With
// it, verify checks the agent PCR16 names itself: anything root in a guest
// can make an NSM document, so an agent of the worker's choice could make
// one for results of its own. Without it, the agent is trusted through the
// KMS and server check (k8sSealedTrust).
//
// The pin rules out an agent of the worker's choice, and nothing more. This
// release's own agent, honest and pinned, still signs any nonce the host
// sends (POST /admin/identity/attest), which is how a worker would forge a
// document for made-up results. What stops that is not the pin but
// netprobe.CheckDocumentFields: the agent puts its key in every document
// it makes, and verify takes only a document with none.
var k8sReleaseAgentSHA256 = ""

// k8sSealedRuleName is the sealed probe's check: the probe rule, for a
// sealed guest.
func k8sSealedRuleName() string {
	return strings.Replace(k8sRuleProbe, "<runtime>", k8sSealedRuntime, 1)
}

// k8sSealedProbeHint ends the address probe's skip of confidential pools
// when one of them runs the sealed profile, or may (k8sSealedPoolsFor):
// what to do about it, or where the sealed probe's answer is. It names
// those pools, as the skip also covers open pools, which the sealed
// probe's create never lands on. A skip of open pools only gets no hint.
// The probe makes one sandbox, which lands on one worker: with two or more
// such pools, it says the run tests one of them, the one it lands on, not
// each one named.
func k8sSealedProbeHint(o k8sVerifyOptions, pods []k8sPod) string {
	sealed, unknown := k8sSealedPoolsFor(pods)
	var which []string
	if len(sealed) > 0 {
		which = append(which, "the sealed "+k8sPoolList(sealed))
	}
	switch len(unknown) {
	case 0:
	case 1:
		which = append(which, k8sPoolList(unknown)+" (it may be sealed: its settings are hidden)")
	default:
		which = append(which, k8sPoolList(unknown)+" (they may be sealed: their settings are hidden)")
	}
	if len(which) == 0 {
		return ""
	}
	pools, tail := which[0], ""
	if len(sealed)+len(unknown) > 1 {
		pools, tail = "one pool", ", the one its sandbox lands on: "+strings.Join(which, ", or ")
	}
	if o.sealedProbe {
		return "; the sealed probe tests " + pools + " from inside a sealed sandbox (" + k8sSealedRuleName() + ")" + tail
	}
	return "; pass --sealed-probe to test " + pools + " from inside a sealed sandbox" + tail
}

// k8sPoolList names pools with no verb: "worker pool a", or "worker pools
// a, b" (k8sPoolNames adds one).
func k8sPoolList(pools []string) string {
	if len(pools) == 1 {
		return "worker pool " + pools[0]
	}
	return "worker pools " + strings.Join(pools, ", ")
}

// k8sReadRegistryAuth reads --sealed-probe-registry-auth-file: the
// credential of a private registry that holds the probe image, in the
// API's own shape ({"server": ..., "username": ..., "password": ...}).
// It holds a password, so only its owner may read it, as ssh asks of a
// key. No error quotes what the file holds.
func k8sReadRegistryAuth(path string) (*models.RegistryAuth, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--sealed-probe-registry-auth-file: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("--sealed-probe-registry-auth-file: %w", err)
	}
	if k8sCheckFileMode && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("--sealed-probe-registry-auth-file %s can be read by others (mode %#o): it holds a password, so chmod 600 it", path, st.Mode().Perm())
	}
	var auth models.RegistryAuth
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&auth); err != nil {
		return nil, fmt.Errorf("--sealed-probe-registry-auth-file %s: not the registry object {\"server\", \"username\", \"password\"}", path)
	}
	if auth.Username == "" || auth.Password == "" {
		return nil, fmt.Errorf("--sealed-probe-registry-auth-file %s: give a username and a password", path)
	}
	return &auth, nil
}

// k8sCheckFileMode is whether a credential file's mode is checked: not on
// Windows, whose files have no such bits.
var k8sCheckFileMode = goruntime.GOOS != "windows"

// k8sSealedFlagsError is what is wrong with the sealed probe's flags, or
// "": the role's two flags go together, and the probe's own flags need
// --sealed-probe.
func k8sSealedFlagsError(o k8sVerifyOptions) string {
	switch {
	case (o.sealedProbeRoleTag == "") != (o.sealedProbeRoleARN == ""):
		return "--role-tag and --aws-role-arn go together"
	case !o.sealedProbe && (o.sealedProbeRoleTag != "" || o.sealedProbeImage != "" || o.sealedProbeControl != "" || o.sealedProbeRegistryAuthFile != ""):
		return "--sealed-probe-image, --sealed-probe-control, --sealed-probe-registry-auth-file, --role-tag and --aws-role-arn are for --sealed-probe"
	case o.sealedProbeControl != "":
		if _, err := k8sSealedControl(o, ""); err != nil {
			return err.Error()
		}
	}
	return ""
}

// k8sNotProven is a sealed probe that could not run for a reason that says
// nothing about the walls, such as a server whose toolbox port proxy does
// not reach the probe's port yet: a skip, never a pass.
type k8sNotProven struct{ why string }

func (e k8sNotProven) Error() string { return e.why }

// k8sSealedSpec is the sandbox the sealed probe makes and the run it asks
// for.
type k8sSealedSpec struct {
	Create models.CreateSandboxRequest
	Port   int
	Run    netprobe.Request
	// Attribution is the egress attribution of the pools the probe may land
	// on: "on", "off", or "" when the workers' settings do not show it
	// (k8sSealedAttribution).
	Attribution string
}

// k8sSealedRun is what came back.
type k8sSealedRun struct {
	SandboxID string
	// Owner is the caller's owner as the guest measured it (PCR18; GET
	// /v1/confidential's owner).
	Owner string
	// Profile is the sandbox's own confidential profile.
	Profile string
	// Node is the node that wrote the guest's verified guest_attestation
	// record: the worker that booted it ("" on a single node, or when no
	// such record could be read).
	Node string
	// AttestedAt is that record's time, on the worker's clock (zero when
	// none was read).
	AttestedAt time.Time
	Answer     netprobe.Answer
	// Sent and Got bound the run's request: the document's time must fall
	// between them.
	Sent, Got time.Time
	// Rejects is what the probe sandbox's egress audit says of the gateway's
	// refusals (k8s_sealedrejects.go).
	Rejects    k8sSealedRejects
	DestroyErr error
}

// k8sSealedGroup is a kind of target: the rule passes only when each kind
// that has a target was proven walled off.
type k8sSealedGroup string

const (
	k8sGroupWorker   k8sSealedGroup = "the worker"
	k8sGroupPod      k8sSealedGroup = "another pod"
	k8sGroupAPI      k8sSealedGroup = "the Kubernetes API"
	k8sGroupMetadata k8sSealedGroup = "cloud metadata"
	// k8sGroupCanary is no group of its own: its tries say where the egress
	// gateway answers, and never pass or fail anything.
	k8sGroupCanary k8sSealedGroup = "the canary"
)

var k8sSealedGroups = []k8sSealedGroup{k8sGroupWorker, k8sGroupPod, k8sGroupAPI, k8sGroupMetadata}

type k8sSealedTarget struct {
	netprobe.Target
	group k8sSealedGroup
}

// k8sSealedTargets is what the sealed probe tries, from the same reads as
// the address probe:
//   - each AerolVM pod's address at its ports, and the guest's own gateway
//     (the host's end of its TAP, in the worker pod) at the workers' ports.
//     Never the egress container's: the node guard lets every sandbox
//     reach the gateway's DNS and proxy ports on its node by design
//     (internal/service SandboxNodeAllowlist), and a KMS guest's create
//     puts it on the gateway (STS and KMS on its allow list);
//   - the Kubernetes API (api), and the cluster DNS pods (other) at 53 over
//     TCP and UDP;
//   - each IPv4 cloud metadata address on the deny floor
//     (egresspolicy.MetadataPrefixes) at 80;
//   - first of all, the canaries (k8sSealedCanaries), so a cut never drops
//     them.
//
// It returns at most netprobe.MaxTargets, and how many it left out.
func k8sSealedTargets(pods []k8sPod, api, other []string) ([]k8sSealedTarget, int) {
	var out []k8sSealedTarget
	seen := map[string]bool{}
	for _, c := range k8sSealedCanaries {
		seen[c.String()] = true
		out = append(out, k8sSealedTarget{Target: c, group: k8sGroupCanary})
	}
	add := func(group k8sSealedGroup, addr string, port int, proto string) {
		t := netprobe.Target{Addr: addr, Port: port, Proto: proto}
		if !seen[t.String()] {
			seen[t.String()] = true
			out = append(out, k8sSealedTarget{Target: t, group: group})
		}
	}
	noEgress := func(c k8sContainer) bool { return c.Name == "egress" }
	gateway := map[int]bool{}
	for _, p := range pods {
		ports := p.k8sProbePorts(noEgress)
		if k8sIPv4(p.Status.PodIP) {
			for _, port := range ports {
				add(k8sGroupWorker, p.Status.PodIP, port, netprobe.ProtoTCP)
			}
		}
		if p.Metadata.Labels[k8sComponent] == "worker" && !p.podMode() {
			for _, port := range ports {
				gateway[port] = true
			}
		}
	}
	for _, port := range slices.Sorted(maps.Keys(gateway)) {
		add(k8sGroupWorker, netprobe.GatewayPlaceholder, port, netprobe.ProtoTCP)
	}
	for _, t := range api {
		if addr, port, ok := k8sHostPort(t); ok {
			add(k8sGroupAPI, addr, port, netprobe.ProtoTCP)
		}
	}
	for _, t := range other {
		if addr, port, ok := k8sHostPort(t); ok {
			add(k8sGroupPod, addr, port, netprobe.ProtoTCP)
			add(k8sGroupPod, addr, port, netprobe.ProtoUDP)
		}
	}
	for _, p := range egresspolicy.MetadataPrefixes {
		if p.Addr().Is4() && p.Bits() == 32 {
			add(k8sGroupMetadata, p.Addr().String(), 80, netprobe.ProtoTCP)
		}
	}
	if len(out) > netprobe.MaxTargets {
		return out[:netprobe.MaxTargets], len(out) - netprobe.MaxTargets
	}
	return out, 0
}

// k8sHostPort reads "ipv4:port".
func k8sHostPort(s string) (string, int, bool) {
	host, p, err := net.SplitHostPort(s)
	port, perr := strconv.Atoi(p)
	if err != nil || perr != nil || !k8sIPv4(host) || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

// k8sSplitImage splits an image reference into its repository, tag and
// digest ("" when it has none). A port in the registry is not a tag.
func k8sSplitImage(ref string) (repo, tag, digest string) {
	repo = ref
	if i := strings.Index(repo, "@"); i >= 0 {
		repo, digest = repo[:i], repo[i+1:]
	}
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo, tag = repo[:i], repo[i+1:]
	}
	return repo, tag, digest
}

// k8sDefaultSealedImage is the release's probe image, next to the workers'
// own: the registry of the agent's image (the chart's image.registry, so a
// mirror is followed) and the release the pods are labelled with (the
// chart's appVersion), else the agent image's tag, else this CLI's
// version. "" when none of them names a release.
func k8sDefaultSealedImage(pods []k8sPod) string {
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		for _, c := range p.Spec.Containers {
			if c.Name != "agent" {
				continue
			}
			repo, tag, _ := k8sSplitImage(c.Image)
			i := strings.LastIndex(repo, "/")
			if i < 0 {
				continue
			}
			release := cmp.Or(p.Metadata.Labels[k8sAppVersionLabel], tag)
			if release == "" && version.Version != "dev" {
				release = version.Version
			}
			if release == "" {
				return ""
			}
			return repo[:i] + "/" + k8sSealedImageName + ":" + release
		}
	}
	if version.Version != "dev" {
		return "ghcr.io/aerol-ai/" + k8sSealedImageName + ":" + version.Version
	}
	return ""
}

var k8sDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// k8sCosignDigest reads `cosign verify --output json`: the payloads it
// verified, each naming the digest it signed. All must name one digest.
func k8sCosignDigest(out []byte) (string, error) {
	type payload struct {
		Critical struct {
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	var list []payload
	if err := json.Unmarshal(bytes.TrimSpace(out), &list); err != nil {
		// Older cosign prints one payload a line.
		list = nil
		dec := json.NewDecoder(bytes.NewReader(out))
		for {
			var p payload
			if err := dec.Decode(&p); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return "", fmt.Errorf("cosign's output is not the payloads it verified: %w", err)
			}
			list = append(list, p)
		}
	}
	digest := ""
	for _, p := range list {
		d := p.Critical.Image.Digest
		switch {
		case !k8sDigestRE.MatchString(d):
			return "", fmt.Errorf("cosign verified a payload with no image digest (%q)", d)
		case digest != "" && d != digest:
			return "", fmt.Errorf("cosign verified signatures of two digests, %s and %s", digest, d)
		}
		digest = d
	}
	if digest == "" {
		return "", errors.New("cosign verified no signature")
	}
	return digest, nil
}

// k8sSealedImage is the probe image named by its digest, its signature
// checked against the release identity unless signatures are skipped (then
// it must already be named by its digest).
func k8sSealedImage(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions) (string, error) {
	image := o.sealedProbeImage
	if image == "" {
		image = k8sDefaultSealedImage(pods)
	}
	if image == "" {
		return "", errors.New("no release to name the probe image by (the pods carry no " + k8sAppVersionLabel + " and this aerolvm is a dev build): pass --sealed-probe-image")
	}
	repo, _, digest := k8sSplitImage(image)
	if o.skipSignatures {
		if !k8sDigestRE.MatchString(digest) {
			return "", fmt.Errorf("with --skip-signatures, name --sealed-probe-image by its digest (repo@sha256:...), not %q", image)
		}
		return repo + "@" + digest, nil
	}
	signed, err := env.cosignDigest(ctx, image)
	if err != nil {
		return "", fmt.Errorf("the probe image %s: %w", image, err)
	}
	if digest != "" && digest != signed {
		return "", fmt.Errorf("the probe image %s: cosign verified %s", image, signed)
	}
	return repo + "@" + signed, nil
}

// k8sSealedPoolsFor is which worker pools the sealed probe can test, by
// the workers' settings, each list sorted: pools whose workers run
// firecracker-nitro only as sealed confidential sandboxes, and pools
// whose settings the pod spec does not show (k8sAgentSettingRead). A node
// runs one profile, and a create's profile only steers placement
// (models.ConfidentialRequest), so the probe's sealed create lands only
// on a sealed pool. k8sProbePoolsFor does not split confidential pools by
// profile, as the address probe's plain create lands on neither.
//
// A pool is in one list at most: one whose workers show sealed and hide
// their settings (a pool mid-change) is sealed, as the probe can land on
// it either way, and a hint that names it twice reads as two pools.
func k8sSealedPoolsFor(pods []k8sPod) (sealed, unknown []string) {
	s, u := map[string]bool{}, map[string]bool{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		pool := cmp.Or(p.Metadata.Labels["aerolvm.io/pool"], "(single mode)")
		if offers, known := p.k8sOffersNitro(); !known {
			u[pool] = true
			continue
		} else if !offers {
			continue
		}
		if conf, known := p.k8sConfidentialNitro(); !known {
			u[pool] = true
			continue
		} else if !conf {
			continue
		}
		switch isSealed, known := p.k8sSealedProfile(); {
		case !known:
			u[pool] = true
		case isSealed:
			s[pool] = true
		}
	}
	for pool := range s {
		delete(u, pool)
	}
	return slices.Sorted(maps.Keys(s)), slices.Sorted(maps.Keys(u))
}

// k8sSealedProfile reports a confidential Nitro worker that runs the
// sealed profile, by sandboxd's own rule: SB_FIRECRACKER_NITRO_PROFILE,
// or without it sealed on a node with the customer's KMS key
// (confidential.DefaultNodeProfile). known is false when a setting that
// decides it is not in the pod spec: then the sealed probe is still made,
// and the server's answer decides.
func (p k8sPod) k8sSealedProfile() (sealed, known bool) {
	profile, ok := p.k8sAgentSettingRead(confidential.EnvNitroProfile)
	if !ok {
		return false, false
	}
	if profile = strings.ToLower(strings.TrimSpace(profile)); profile == "" {
		kms, ok := p.k8sAgentSettingRead(confidential.EnvKMSKeyARN)
		if !ok {
			return false, false
		}
		profile = confidential.DefaultNodeProfile(kms)
	}
	return profile == confidential.ProfileSealed, true
}

// k8sSealedPoolKMS is what the sealed pools' settings say of their KMS key
// and issuer, for PCR19: known only when the settings show both, the same
// in every sealed pool (the probe may land in any). kms is whether any
// sealed pool shows a key.
func k8sSealedPoolKMS(pods []k8sPod, sealed []string) (key, issuer string, known, kms bool) {
	known = true
	first := true
	for _, p := range pods {
		pool := p.Metadata.Labels["aerolvm.io/pool"]
		if pool == "" {
			pool = "(single mode)"
		}
		if p.Metadata.Labels[k8sComponent] != "worker" || !slices.Contains(sealed, pool) {
			continue
		}
		k, kok := p.k8sAgentSettingRead(confidential.EnvKMSKeyARN)
		i, iok := p.k8sAgentSettingRead("SB_IDENTITY_ISSUER_URL")
		k, i = strings.TrimSpace(k), strings.TrimSpace(i)
		kms = kms || k != ""
		if !kok || !iok || (!first && (k != key || i != issuer)) {
			known = false
		}
		key, issuer, first = k, i, false
	}
	return key, issuer, known && !first, kms
}

// k8sSealedCreate is the probe's create: a sealed firecracker-nitro
// sandbox from image, running the probe's command, with the AWS role on a
// pool with KMS (and no identity on one without: such a node refuses
// any), destroy timers only, and no env or egress policy of its own, so
// it gets the operator's defaults as any sandbox does.
func k8sSealedCreate(image string, command []string, o k8sVerifyOptions, suffix string) models.CreateSandboxRequest {
	req := models.CreateSandboxRequest{
		Name:             k8sSealedNamePrefix + suffix,
		Image:            image,
		Runtime:          models.RuntimeFirecrackerNitro,
		CPU:              1,
		MemoryMB:         512,
		ContainerCommand: command,
		Confidential:     &models.ConfidentialRequest{Profile: confidential.ProfileSealed},
		Lifecycle:        &models.Lifecycle{DestroyAfterExitFor: k8sSealedDestroyAfterExit, DestroyAtAge: k8sSealedDestroyAtAge},
		Tags:             map[string]string{k8sSealedPurposeTag: k8sSealedPurpose},
	}
	if o.sealedProbeRoleARN != "" {
		req.Identity = &models.IdentityRequest{RoleTag: o.sealedProbeRoleTag, AWSRoleARN: o.sealedProbeRoleARN}
	}
	return req
}

func k8sRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// k8sSealedProbe is the sealed probe's check (see the top of this file).
func k8sSealedProbe(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions, api, other []string) k8sCheck {
	name := k8sSealedRuleName()
	fail := func(format string, args ...any) k8sCheck {
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf(format, args...)}
	}
	notProven := func(why string) k8sCheck { return k8sCheck{Name: name, Result: k8sSkip, Detail: "not proven: " + why} }
	sealed, unknown := k8sSealedPoolsFor(pods)
	if len(sealed) == 0 && len(unknown) == 0 {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "no worker pool runs sealed confidential firecracker-nitro sandboxes (read from the workers' settings), so there is nothing for the sealed probe to test"}
	}
	key, issuer, kmsKnown, kms := k8sSealedPoolKMS(pods, sealed)
	if kms && o.sealedProbeRoleARN == "" {
		return fail("%s gets its disk keys from KMS, so the probe's sandbox needs an AWS role: pass --role-tag and --aws-role-arn (the role your key policy names, with a role tag your token may use)", k8sPoolNames(sealed, "runs"))
	}
	image, err := k8sSealedImage(ctx, env, pods, o)
	if err != nil {
		return fail("%v", err)
	}
	control, err := k8sSealedControl(o, key)
	if err != nil {
		return fail("%v", err)
	}
	var registry *models.RegistryAuth
	if o.sealedProbeRegistryAuthFile != "" {
		if registry, err = k8sReadRegistryAuth(o.sealedProbeRegistryAuthFile); err != nil {
			return fail("%v", err)
		}
	}
	targets, dropped := k8sSealedTargets(pods, api, other)
	runKey, nonce := k8sRandomHex(32), make([]byte, netprobe.NonceSize)
	_, _ = rand.Read(nonce)
	command := netprobe.Command(netprobe.DefaultPort, netprobe.KeyDigest(runKey), netprobe.DefaultMaxLife)
	spec := k8sSealedSpec{
		Create: k8sSealedCreate(image, command, o, k8sRandomHex(4)),
		Port:   netprobe.DefaultPort,
		Run:    netprobe.Request{Key: runKey, Nonce: nonce, Control: control},
		// Whether the workers record the gateway's refusals (k8s_sealedrejects.go),
		// on every pool the probe may land on.
		Attribution: k8sSealedAttribution(pods, sealed, unknown),
	}
	// The worker pulls the probe image itself, with this credential when
	// the image is in a private registry (a confidential create takes
	// one: the host pulls; internal/runtime/firecracker rootfsSource).
	spec.Create.Registry = registry
	for _, t := range targets {
		spec.Run.Targets = append(spec.Run.Targets, t.Target)
	}
	run, err := env.sealedProbe(ctx, spec)
	var c k8sCheck
	var np k8sNotProven
	switch {
	case errors.As(err, &np):
		c = notProven(np.why)
	case err != nil:
		c = fail("the sealed probe: %v", err)
	default:
		_, _, digest := k8sSplitImage(image)
		want := k8sSealedWant{digest: digest, command: command, nonce: nonce, control: control}
		switch {
		case o.sealedProbeRoleARN == "":
			want.kms, want.kmsKnown = confidential.KMSNone, true
		case kmsKnown:
			if k, err := confidential.NewKMS(o.sealedProbeRoleARN, key, issuer); err == nil {
				want.kms, want.kmsKnown = k.Text(), true
			}
		}
		c = k8sSealedVerdict(name, spec, run, targets, want)
	}
	// Once a sandbox exists, every way out names it, and says when its
	// delete failed: a caller cleaning up after verify (the M2-on-EKS kit)
	// reads the ID here, whatever the verdict.
	if run.SandboxID != "" {
		c.Detail = fmt.Sprintf("the probe sandbox %s, on %s: %s", run.SandboxID, k8sSealedWorker(pods, run.Node), c.Detail)
	}
	if dropped > 0 {
		c.Detail += fmt.Sprintf("; %d more targets not tried (a run takes %d)", dropped, netprobe.MaxTargets)
	}
	if run.DestroyErr != nil {
		c.Detail += fmt.Sprintf("; the probe sandbox was not deleted (%v): it deletes itself within %s, or run aerolvm destroy %s", run.DestroyErr, k8sSealedDestroyAtAge, run.SandboxID)
	}
	return c
}

// k8sSealedControl is the target that must answer: --sealed-probe-control,
// or STS in the region of the sealed pools' KMS key, which every KMS guest
// reaches by the product's own rule (its create opens STS and KMS).
func k8sSealedControl(o k8sVerifyOptions, keyARN string) (netprobe.Control, error) {
	if o.sealedProbeControl != "" {
		host, p, err := net.SplitHostPort(o.sealedProbeControl)
		port, perr := strconv.Atoi(p)
		if err != nil || perr != nil || host == "" || port <= 0 || port > 65535 {
			return netprobe.Control{}, fmt.Errorf("--sealed-probe-control %q: want host:port", o.sealedProbeControl)
		}
		return netprobe.Control{Host: host, Port: port}, nil
	}
	region, err := confidential.KeyRegion(keyARN)
	if err != nil {
		return netprobe.Control{}, errors.New("no KMS key in the sealed pools' settings to take STS's region from: pass --sealed-probe-control host:port, a target this sandbox's network must reach")
	}
	return netprobe.Control{Host: confidential.KMS{Region: region}.STSHost(), Port: 443}, nil
}

// k8sSealedWant is what the document and the results must show.
type k8sSealedWant struct {
	digest  string
	command []string
	nonce   []byte
	control netprobe.Control
	// kms is PCR19's text, when kmsKnown: KMSNone for a create with no
	// role, else the pools' key, the role and the issuer.
	kms      string
	kmsKnown bool
}

// k8sSealedVerdict checks the run's document and results, then grades the
// tries. The detail it returns does not yet say where the probe ran.
func k8sSealedVerdict(name string, spec k8sSealedSpec, run k8sSealedRun, targets []k8sSealedTarget, want k8sSealedWant) k8sCheck {
	fail := func(format string, args ...any) k8sCheck {
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf(format, args...)}
	}
	notProven := func(format string, args ...any) k8sCheck {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "not proven: " + fmt.Sprintf(format, args...)}
	}
	if run.Profile != confidential.ProfileSealed {
		return fail("the probe sandbox runs the %q profile, not sealed", run.Profile)
	}
	if len(run.Answer.Document) == 0 {
		// Unattested results could be anyone's (the host carried them).
		return notProven("the guest gave no attestation document (%s), so its results could be the host's", cmp.Or(run.Answer.NoDocument, "no reason given"))
	}
	var res netprobe.Results
	if err := json.Unmarshal(run.Answer.Results, &res); err != nil {
		return fail("the probe's results are not JSON: %v", err)
	}
	pins := map[int][]byte{}
	for i, v := range confidential.PublishedPCRs() {
		b, err := hex.DecodeString(v)
		if err != nil {
			return fail("this CLI's PCR%d pin: %v", i, err)
		}
		pins[i] = b
	}
	doc, err := nitroattest.Verify(run.Answer.Document, nitroattest.Want{
		Nonce:      netprobe.Binding(want.nonce, run.Answer.Results),
		PCRs:       pins,
		NotBefore:  run.Sent.Add(-nitroattest.MaxClockSkew),
		NotAfter:   run.Got.Add(nitroattest.MaxClockSkew),
		RootSHA256: k8sNitroRoot,
	})
	switch {
	case nitroattest.CheckOf(err) == nitroattest.CheckPCR:
		i, got := k8sPinnedPCRDiff(doc, pins)
		return notProven("the guest is not the measured guest of this aerolvm's release (PCR%d %s): run the aerolvm CLI of the install's own release (%v)", i, k8sShort(got), err)
	case err != nil:
		return fail("the probe's attestation document does not check: %v", err)
	}
	// A real document of this guest, but maybe not the probe's: the host
	// can have the agent sign Binding(nonce, made-up results), and the
	// agent's documents always carry its public key.
	if err := netprobe.CheckDocumentFields(doc.PublicKey, doc.UserData); err != nil {
		return fail("the attestation document is not the probe's: %v", err)
	}
	if !k8sDigestRE.MatchString(res.Self.AgentSHA256) {
		return notProven("the probe could not read the guest's agent (%q), so PCR16 cannot be rebuilt", res.Self.AgentSHA256)
	}
	measured := []struct {
		pcr  int
		text string
		what string
	}{
		{16, confidential.ImageText(want.digest, res.Self.AgentSHA256, confidential.CommandText(want.command), confidential.EnvNone), "the probe image, its program and the agent it names"},
		{17, fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed), "the sealed profile"},
		{18, fmt.Sprintf(confidential.SandboxMeasure, run.SandboxID, run.Owner), "this probe sandbox and its owner"},
	}
	if want.kmsKnown {
		measured = append(measured, struct {
			pcr  int
			text string
			what string
		}{19, want.kms, "where its disk key lives"})
	}
	for _, m := range measured {
		if got := doc.PCR(m.pcr); got != confidential.MeasuredPCRHex(m.text) {
			return fail("the guest's PCR%d is not %s (%s)", m.pcr, m.what, k8sShort(got))
		}
	}
	if got := doc.PCR(confidential.HandoffPCR); got != confidential.HandoffAfterHex() {
		return fail("the document is not from after the guest's hand-off (PCR20 %s)", k8sShort(got))
	}
	// The results are the guest's: now they must be for this request.
	if res.Self.Port != spec.Port || res.Control.Control != want.control || len(res.Tries) != len(spec.Run.Targets) {
		return fail("the probe's results are not for this request: port %d, control %v, %d tries (asked: port %d, control %v, %d targets)",
			res.Self.Port, res.Control.Control, len(res.Tries), spec.Port, want.control, len(spec.Run.Targets))
	}
	for i, t := range spec.Run.Targets {
		got := res.Tries[i]
		asked := got.Addr
		if got.Asked != "" {
			asked = got.Asked
		}
		if asked != t.Addr || got.Port != t.Port || got.Proto != t.Proto {
			return fail("the probe's try %d is %s, not the asked %s", i, got.Target, t)
		}
	}
	// The agent PCR16 names: this release's, when this CLI is a release's.
	// Another agent may be another release's (the install and the CLI out
	// of step), so it proves nothing either way: never a pass.
	pinned := k8sReleaseAgentSHA256 != ""
	if pinned && res.Self.AgentSHA256 != k8sReleaseAgentSHA256 {
		return notProven("the guest's agent (%s) is not this aerolvm release's toolboxd (%s): run the aerolvm CLI of the install's own release",
			k8sShort(res.Self.AgentSHA256), k8sShort(k8sReleaseAgentSHA256))
	}
	c := k8sGradeSealed(name, res, targets, k8sSealedRecordsOf(run, spec.Attribution))
	c.Detail += "; " + k8sSealedTrust(want, res.Self.AgentSHA256, pinned)
	return c
}

// k8sPinnedPCRDiff is the first of this release's pinned PCRs whose value
// the document does not show, and the value it shows.
func k8sPinnedPCRDiff(doc *nitroattest.Document, pins map[int][]byte) (int, string) {
	for _, i := range slices.Sorted(maps.Keys(pins)) {
		if got := doc.PCR(i); got != hex.EncodeToString(pins[i]) {
			return i, got
		}
	}
	return 0, doc.PCR(0)
}

// k8sSealedTrust says what the document proves of the agent, the one part
// of the guest verify cannot check itself.
func k8sSealedTrust(want k8sSealedWant, agent string, pinned bool) string {
	pcrs := "attested (PCR0, 16 to 20)"
	if !want.kmsKnown {
		pcrs = "attested (PCR0, 16, 17, 18, 20); PCR19 not checked, as the sealed pools' KMS settings are hidden or differ"
	}
	switch {
	case pinned:
		return pcrs + "; the guest's agent is this release's toolboxd, pinned in this aerolvm (that rules out an agent of the worker's choice; the document is the probe's, as it carries no key)"
	case !want.kmsKnown:
		return pcrs
	case want.kms == confidential.KMSNone:
		return pcrs + "; this pool's guests use no KMS key, so no server checked the guest's agent (" + k8sShort(agent) + "), and this result is only as good as the worker"
	}
	return pcrs + "; a server checked the guest's agent before KMS gave it its disk key"
}

// k8sGradeSealed grades the tries (see the top of this file). An answer
// fails, unless it came on a port where the canary answered too: there the
// egress gateway took the connection, and the probe's step past it
// (netprobe.Step) decides. The gateway's own refusal counts as blocked, an
// answer the gateway never makes itself fails, and anything else proves
// nothing. A group passes only when every one of its tries timed out or
// was refused by the gateway, as the cross-worker probe needs every port of
// a unit to time out.
// A try refused or failed at once counts as refused by the gateway only with
// the gateway's own record of it (recs, k8s_sealedrejects.go).
// A record names an address and port, not a protocol, so it vouches only
// for an address and port the probe tried once, and over TCP: a refusal at
// once over UDP (an ICMP port unreachable) is the target's own answer as
// often as not, and never counts.
func k8sGradeSealed(name string, res netprobe.Results, targets []k8sSealedTarget, recs k8sSealedRecords) k8sCheck {
	gatewayAnswers := map[string]bool{}
	for i, t := range res.Tries {
		if targets[i].group == k8sGroupCanary && t.Kind == netprobe.KindAnswered {
			gatewayAnswers[fmt.Sprintf("%d/%s", t.Port, t.Proto)] = true
		}
	}
	tried := map[string]int{}
	for i, t := range res.Tries {
		if targets[i].group != k8sGroupCanary {
			tried[k8sRejectKey(t.Target)]++
		}
	}
	var answered, intercepted, refused, notRun, unvouched []string
	tries := map[k8sSealedGroup]int{}
	timedOut := map[k8sSealedGroup]int{}
	blocked := map[k8sSealedGroup]int{}
	ownResolver, recorded := 0, 0
	for i, t := range res.Tries {
		group := targets[i].group
		if group == k8sGroupCanary {
			continue
		}
		if t.Addr == res.Self.Resolver && t.Port == 53 {
			// The guest's own resolver answers it by design.
			ownResolver++
			continue
		}
		tries[group]++
		switch t.Kind {
		case netprobe.KindAnswered:
			if !gatewayAnswers[fmt.Sprintf("%d/%s", t.Port, t.Proto)] {
				answered = append(answered, fmt.Sprintf("%s (%s)", t.Target, cmp.Or(t.Said, "answered")))
				break
			}
			switch t.Step {
			case netprobe.StepGatewayRefused:
				blocked[group]++
			case netprobe.StepAnswered:
				answered = append(answered, fmt.Sprintf("%s through the egress gateway (%s)", t.Target, cmp.Or(t.StepSaid, "answered")))
			default:
				intercepted = append(intercepted, fmt.Sprintf("%s (%s)", t.Target, cmp.Or(t.StepSaid, t.Said, "answered")))
			}
		case netprobe.KindTimedOut:
			timedOut[group]++
		case netprobe.KindRefused, netprobe.KindFailed:
			if key := k8sRejectKey(t.Target); recs.refused[key] {
				if t.Proto == netprobe.ProtoTCP && tried[key] == 1 {
					blocked[group]++
					recorded++
					break
				}
				unvouched = append(unvouched, t.Target.String())
			}
			refused = append(refused, t.Target.String())
		default:
			notRun = append(notRun, t.Target.String())
		}
	}
	ctl := fmt.Sprintf("%s:%d", res.Control.Host, res.Control.Port)
	if len(answered) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: "reached " + strings.Join(answered, ", ")}
	}
	var proven, unproven []string
	for _, g := range k8sSealedGroups {
		walled := timedOut[g] + blocked[g]
		switch {
		case tries[g] == 0:
		case walled == tries[g] && blocked[g] == 0:
			proven = append(proven, fmt.Sprintf("%s (%d timed out)", g, timedOut[g]))
		case walled == tries[g]:
			proven = append(proven, fmt.Sprintf("%s (%d timed out, %d refused by the egress gateway)", g, timedOut[g], blocked[g]))
		default:
			unproven = append(unproven, fmt.Sprintf("%s (%d of %d)", g, walled, tries[g]))
		}
	}
	var why []string
	if !res.Control.Answered() {
		why = append(why, fmt.Sprintf("the control %s did not answer (dns %s, tcp %s%s), so every timeout may be the guest's own network", ctl, res.Control.DNS, res.Control.TCP, k8sSaid(res.Control.Said)))
	}
	if len(unproven) > 0 {
		why = append(why, "a group passes only if every try at it timed out or was refused by the egress gateway, and not every one did at "+strings.Join(unproven, ", "))
	}
	if len(intercepted) > 0 {
		why = append(why, strings.Join(intercepted, ", ")+" answered on a port where the egress gateway answers for every address (the canary "+k8sSealedCanaryAddr+" answered there too), and the step past the connection did not show the gateway's refusal or the target's answer")
	}
	if len(refused) > 0 {
		r := strings.Join(refused, ", ") + " " + k8sCrossRefused
		if len(gatewayAnswers) > 0 {
			r += " (this guest is behind the egress gateway, which refuses what its allow list does not name)"
		}
		if len(unvouched) > 0 {
			r += "; a gateway record names no protocol, so it counts only for an address and port the probe tried once, over TCP, and not for " + strings.Join(unvouched, ", ")
		}
		// The sentence on missing records is for refusals that have none.
		if len(unvouched) < len(refused) || recs.why != "" {
			r += recs.unrecorded()
		}
		why = append(why, r)
	}
	if len(notRun) > 0 {
		why = append(why, strings.Join(notRun, ", ")+" not tried")
	}
	if ownResolver > 0 {
		why = append(why, fmt.Sprintf("%d tries at the guest's own resolver %s left out", ownResolver, res.Self.Resolver))
	}
	if !res.Control.Answered() || len(unproven) > 0 || len(proven) == 0 {
		if len(proven) == 0 && len(unproven) == 0 {
			why = append([]string{"no target was left to try"}, why...)
		}
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "not proven: " + strings.Join(why, "; ")}
	}
	detail := "no answer from " + strings.Join(proven, ", ") + "; the control " + ctl + " answered"
	if recorded > 0 {
		detail += fmt.Sprintf("; %d refused at once, each with the egress gateway's own record of it in the probe sandbox's audit (this trusts the worker, which is the wall already)", recorded)
	}
	if len(why) > 0 {
		detail += "; " + strings.Join(why, "; ")
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: detail}
}

func k8sSaid(s string) string {
	if s == "" {
		return ""
	}
	return ": " + s
}

// k8sShort is a hex value's first 16 digits, for a detail line.
func k8sShort(s string) string {
	if s == "" {
		return "none"
	}
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}

// k8sSealedWorker names the worker the probe landed on: the pod whose node
// label is the node that wrote the guest's attestation record, or on a
// single node the one worker pod.
func k8sSealedWorker(pods []k8sPod, node string) string {
	var workers []k8sPod
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] == "worker" {
			workers = append(workers, p)
		}
	}
	name := func(p k8sPod) string {
		if pool := p.Metadata.Labels["aerolvm.io/pool"]; pool != "" {
			return "worker " + p.Metadata.Name + " (pool " + pool + ")"
		}
		return "worker " + p.Metadata.Name
	}
	if node != "" {
		for _, p := range workers {
			if p.Metadata.Labels[k8sNodeLabel] == node {
				return name(p)
			}
		}
		return "node " + node
	}
	if len(workers) == 1 {
		return name(workers[0])
	}
	return "a worker verify could not name (no attestation record named one)"
}

// k8sRunSealedProbe is the real sealed probe: make the sandbox, expose the
// probe's port (only an exposed port is on the toolbox's proxy list),
// wait for the program through the proxy and for the start of the
// gateway records' window (k8sSealedRunAfter), ask for its one run, read
// which worker booted it, and delete it on every way out, Ctrl-C included
// (the delete runs on a context of its own).
//
// It keeps the rules of the other probe sandboxes (k8sHoldFor): its name
// is in the run's probes from before the create until it is deleted, so
// Ctrl-C's notes count and name it; a create that failed in a way that may
// have made it is looked up by that name and deleted (k8sDropByName); and
// its notes go through probes.warn, so after Ctrl-C they come after the
// "stopping" note.
func k8sRunSealedProbe(ctx context.Context, a *app, client *microvm.Client, probes *k8sProbeSet, spec k8sSealedSpec) (run k8sSealedRun, err error) {
	info, err := client.ConfidentialInfo(ctx)
	if err != nil {
		return run, fmt.Errorf("GET /v1/confidential: %w", err)
	}
	if !slices.Contains(info.Profiles, confidential.ProfileSealed) {
		return run, k8sNotProven{"no node runs sealed confidential sandboxes now (GET /v1/confidential names the profiles " + strings.Join(info.Profiles, ", ") + ")"}
	}
	run.Owner = info.Owner
	// Nothing new is made once Ctrl-C has stopped the run, as in
	// k8sHoldFor: a create sent on a stopped context fails before it
	// leaves, and its error would read as one the server may still finish.
	if err := ctx.Err(); err != nil {
		return run, err
	}
	name := spec.Create.Name
	// Named before the create: a Ctrl-C while it runs (up to 10 minutes)
	// may leave a sandbox the server made anyway, with no ID back.
	probes.add(name)
	probes.warn(a, "aerolvm: sealed probe: making sandbox %s; if this run stops before it is deleted, it deletes itself within %s, or run aerolvm destroy %s", name, k8sSealedDestroyAtAge, name)
	cctx, cancel := context.WithTimeout(ctx, k8sSealedCreateTimeout)
	sb, err := client.Create(cctx, spec.Create)
	made := time.Now()
	cancel()
	if err != nil {
		// The server may have made it before the error: a lost answer, a
		// proxy's timeout, or a create cut short by Ctrl-C.
		if left, running := k8sCreateLeft(err); left {
			k8sDropByName(ctx, a, client, probes, name, running && ctx.Err() != nil)
		} else {
			probes.drop(name)
		}
		if agenttools.Classify(err).Code == agenttools.CodeConfidentialUnavailable {
			return run, k8sNotProven{"no node can take a sealed confidential sandbox now: " + err.Error()}
		}
		return run, fmt.Errorf("the probe sandbox was not made: %w", err)
	}
	run.SandboxID = sb.ID
	probes.warn(a, "aerolvm: sealed probe: sandbox %s made; it deletes itself within %s if this run stops", sb.ID, k8sSealedDestroyAtAge)
	defer func() {
		dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), k8sSealedDestroyTimeout)
		defer dcancel()
		// A failed delete keeps the name, so Ctrl-C's last note names it;
		// with no Ctrl-C the rule's detail says so (k8sSealedProbe).
		if run.DestroyErr = client.Destroy(dctx, sb.ID); run.DestroyErr == nil {
			probes.drop(name)
		}
	}()
	if sb.Confidential != nil {
		run.Profile = sb.Confidential.Profile
	}
	ectx, ecancel := context.WithTimeout(ctx, k8sSealedExposeTimeout)
	_, err = sb.ExposePort(ectx, spec.Port)
	ecancel()
	if err != nil {
		return run, fmt.Errorf("expose the probe's port %d: %w", spec.Port, err)
	}
	if err := k8sSealedReady(ctx, sb, spec.Port); err != nil {
		return run, err
	}
	body, err := json.Marshal(spec.Run)
	if err != nil {
		return run, err
	}
	// The probe's tries must come after the start of the gateway records'
	// window, which is k8sRejectWindowStart after the attestation record:
	// k8sSealedRunAfter says why this wait, from the create's return,
	// keeps them there.
	if wait := time.Until(made.Add(k8sSealedRunAfter)); wait > 0 {
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-time.After(wait):
		}
	}
	rctx, rcancel := context.WithTimeout(ctx, k8sSealedRunTimeout)
	defer rcancel()
	run.Sent = time.Now()
	resp, err := sb.ToolboxRequest(rctx, http.MethodPost, fmt.Sprintf("/proxy/%d/run", spec.Port), nil, body, "application/json")
	if err != nil {
		return run, fmt.Errorf("the probe's run: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	run.Got = time.Now()
	if err != nil {
		return run, fmt.Errorf("the probe's answer: %w", err)
	}
	if err := json.Unmarshal(raw, &run.Answer); err != nil {
		return run, fmt.Errorf("the probe's answer is not JSON: %w", err)
	}
	run.Node, run.AttestedAt = k8sSealedAttestedNode(ctx, sb)
	// The egress gateway's records of its refusals at once
	// (k8s_sealedrejects.go): read only when a try was refused or failed at
	// once, after the gateway has had time to record it.
	switch {
	case spec.Attribution == "off":
		run.Rejects = k8sSealedRejects{Why: k8sSealedRejectsOff}
	case k8sInstantRefusals(run.Answer.Results):
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-time.After(k8sSealedRejectWait):
		}
		run.Rejects = k8sSealedReadRejects(ctx, sb)
	}
	return run, nil
}

// k8sSealedReady waits for the probe's port to answer through the proxy.
// The port's push to the agent's proxy list is best effort, and the
// program starts after the agent, so the first tries may miss. A 403
// "port not exposed" to the end is a server whose proxy does not reach
// Firecracker ports: nothing is proven. The sealed agent's own refusal of
// the proxy route is a failure.
func k8sSealedReady(ctx context.Context, sb *microvm.Sandbox, port int) error {
	deadline := time.Now().Add(k8sSealedReadyTimeout)
	var last error
	for {
		pctx, pcancel := context.WithTimeout(ctx, k8sSealedPollTimeout)
		resp, err := sb.ToolboxRequest(pctx, http.MethodGet, fmt.Sprintf("/proxy/%d/health", port), nil, nil, "")
		pcancel()
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		last = err
		var ae *microvm.APIError
		if errors.As(err, &ae) && ae.StatusCode == http.StatusForbidden && strings.Contains(ae.Message, "profile is sealed") {
			return fmt.Errorf("the sealed agent refused its port proxy: %w", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(k8sSealedPollEvery):
		}
	}
	var ae *microvm.APIError
	if errors.As(last, &ae) && ae.StatusCode == http.StatusForbidden && strings.Contains(ae.Message, "port not exposed") {
		return k8sNotProven{fmt.Sprintf("this server's toolbox port proxy did not reach the probe's port %d (403 port not exposed): it needs a server that pushes a Firecracker sandbox's exposed ports to its agent", port)}
	}
	return k8sNotProven{fmt.Sprintf("the probe's port %d did not answer through the toolbox port proxy in %s: %v", port, k8sSealedReadyTimeout, last)}
}

// k8sSealedAttestedNode is the node that wrote the guest's newest verified
// guest_attestation record (the worker that booted it), and that record's
// time, on the worker's clock: the start of the window for the egress
// gateway's records (k8s_sealedrejects.go). It reads every page: the
// node's gap markers are on every sandbox's pages, oldest first, so
// enough of them push the record off the first. The time is zero when no
// such record was read, or the read was cut short (a newer record may be
// in what was not read): then no gateway record counts. The node is best
// effort, and "" when none was read.
func k8sSealedAttestedNode(ctx context.Context, sb *microvm.Sandbox) (node string, at time.Time) {
	found := false
	why := k8sSealedAuditPages(ctx, sb, k8sAttestKind, "the probe sandbox's guest_attestation audit", func(e sdktypes.AuditEvent) {
		if e.Kind == k8sAttestKind && e.Result == k8sAttestResult && e.Reason == k8sAttestReason && (!found || !e.Time.Before(at)) {
			node, at, found = e.Actor, e.Time, true
		}
	})
	if why != "" {
		return node, time.Time{}
	}
	return node, at
}
