package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
)

// aerolvm k8s verify (plans/kubernetes-v2-architecture.md P8, CEO review
// CE2): checks a live Kubernetes install against the rules the security
// evidence pack (P7) states, and exits 1 on any miss, so a bank can run it
// instead of reading YAML. Phase 1 covers single mode: the images are
// signed, the worker pod mounts nothing from the machine and holds no
// Kubernetes API credential or DNS provider token (C25), a NetworkPolicy
// limits the worker pod's egress, and a probe sandbox cannot reach the
// worker's own ports, another pod or the Kubernetes API (C24). Phase 2
// adds the cluster layout: privileged containers only in the worker
// namespace, each namespace's Pod Security label, the worker machines' IMDS
// hop limit, and, behind the bank's own Gateway, that the Gateway accepted
// the routes and passes sandbox links through still encrypted.
//
// It reads the cluster with the kubectl, cosign and aws already on this
// machine (so the CLI carries no Kubernetes or AWS client, and holds no
// credential of its own), and probes through the AerolVM API the CLI is
// logged in to.

const (
	k8sPass = "pass"
	k8sFail = "fail"
	k8sSkip = "skip"
	// k8sWarn passes the run, as a skip does, but says what to look at.
	k8sWarn = "warn"

	// The release workflow's keyless signing identity (RELEASE-VERIFICATION.md),
	// the rule anything that checks a release shares (pkg/release).
	k8sSignerIdentity = release.SignerIdentityRegexp
	k8sSignerIssuer   = release.SignerIssuer

	// sandboxd's SSH gateway port: open on the worker, never to sandboxes.
	k8sSSHGatewayPort = 2220
	// The containerd sandbox range when SB_CONTAINERD_BRIDGE_SUBNET is unset.
	k8sDefaultBridge = "10.88.0.0/16"

	k8sComponent = "app.kubernetes.io/component"
	// The Pod Security admission label that decides what a namespace admits.
	k8sPodSecurityEnforce = "pod-security.kubernetes.io/enforce"
)

// The rules verify checks, each by the name its check reports. The bank
// evidence pack (P7, charts/aerolvm/EVIDENCE.md) lists exactly these, and
// TestEvidencePackListsVerifyRules fails when the two differ, so what the
// pack promises is what verify checks. k8sRuleProbe runs once per runtime,
// with <runtime> filled in.
const (
	k8sRuleFound         = "AerolVM pods found"
	k8sRuleSigned        = "images signed by the AerolVM release workflow"
	k8sRuleNoHostMounts  = "no folders mounted from the machine, except a split agent's read-only cgroup tree"
	k8sRuleNoAPI         = "no Kubernetes API credential in the pods"
	k8sRuleNoDNSToken    = "no DNS provider token in the pods"
	k8sRulePrivileged    = "privileged containers only in the worker pods' runtime and agent"
	k8sRulePrivilegeMode = "each worker pool's privilege mode"
	k8sRuleRuntimes      = "each worker pool's runtimes and Firecracker backend"
	k8sRuleWorkerNS      = "the worker namespace's Pod Security label is privileged"
	k8sRuleReleaseNS     = "the release namespace enforces restricted Pod Security"
	k8sRuleEgress        = "a NetworkPolicy limits the worker pods' egress"
	k8sRuleIngress       = "a NetworkPolicy limits who reaches the worker pods"
	k8sRuleServerIngress = "a NetworkPolicy limits who reaches the servers"
	k8sRuleIMDS          = "worker machines allow IMDSv2 only, with a hop limit of 1"
	k8sRoutesAccepted    = "the Gateway accepted every AerolVM route"
	k8sLinksPassthrough  = "the sandbox-link listener passes TLS through"
	k8sRuleProbe         = "a <runtime> sandbox cannot reach the worker, another pod or the Kubernetes API"
)

// k8sVerifyRules is every rule, in the order verify reports them. The
// pod-mode rules (k8s_podmode.go) take the place of the worker namespace's
// privileged label and the worker egress policy in a pod-mode install.
var k8sVerifyRules = []string{
	k8sRuleFound, k8sRuleSigned, k8sRuleNoHostMounts, k8sRuleNoAPI, k8sRuleOperatorRights, k8sRuleSignerRights, k8sRuleCellLink, k8sRuleNoDNSToken, k8sRulePrivileged, k8sRulePrivilegeMode, k8sRuleRuntimes,
	k8sRuleWorkerNS, k8sRulePodWorkerNS, k8sRuleReleaseNS, k8sRuleEgress, k8sRuleSandboxNS, k8sRulePodRights, k8sRuleSandboxPolicy,
	k8sRuleGatewayPolicy, k8sRuleCrossGateway, k8sRuleRuntimeClasses, k8sRuleIngress, k8sRuleServerIngress, k8sRuleIMDS, k8sRoutesAccepted,
	k8sLinksPassthrough, k8sRuleEdgeDNS, k8sRuleEdgeCert, k8sRuleEdgeChain, k8sRuleEdgeChallenge, k8sRuleProbe,
}

// k8sPrivilegedContainers are the worker pod's containers that run
// privileged (§8.7): runtime builds sandboxes and agent makes their network
// namespaces. edge and egress never need it.
var k8sPrivilegedContainers = map[string]bool{"runtime": true, "agent": true}

// k8sTLSKeys are the only Secret keys a worker pod may mount (C25): the
// edge certificate and key cert-manager writes, and its CA.
var k8sTLSKeys = map[string]bool{"tls.crt": true, "tls.key": true, "ca.crt": true}

// k8sJoinKeys are the keys of a node's join-token Secret (cluster mode),
// mounted by name into that one pod.
var k8sJoinKeys = map[string]bool{"join_url": true, "token": true, "ca_cert_hash": true}

// k8sDNSTokenEnv matches the environment names DNS provider credentials go
// by: Caddy's DNS token on a VM install (SB_DNS_API_TOKEN) and the
// providers' own (Cloudflare, Route 53, DigitalOcean).
var k8sDNSTokenEnv = regexp.MustCompile(`(?i)(^|_)DNS_.*(TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL)|^(CLOUDFLARE|CF_API|CF_DNS|CF_ZONE|ROUTE53|DIGITALOCEAN)|^DO_AUTH_TOKEN$`)

type k8sCheck struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
}

// k8sEnv is everything verify does outside this process, so it can be
// tested without a cluster.
type k8sEnv struct {
	// kubectl runs kubectl with args (the context flag already added).
	kubectl func(ctx context.Context, args ...string) ([]byte, error)
	// kubectlIn is kubectl with stdin, for the objects preflight's probes
	// make (kubectl create -f -) and for verify's RuntimeClass dry run.
	kubectlIn func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	// cosign checks image's keyless signature against the release identity.
	cosign func(ctx context.Context, image string) error
	// probe creates a sandbox of runtime from image, runs command in it,
	// destroys it, and returns the command's stdout.
	probe func(ctx context.Context, image, runtime, command string) (string, error)
	// hold creates a sandbox of runtime from image, in zone when zone is
	// not empty, and keeps it until its release runs: for a probe whose
	// worker must be known before its command runs, and for the second
	// probe sandbox that stands on another worker meanwhile.
	hold func(ctx context.Context, image, runtime, zone string) (*k8sHeld, error)
	// probes is what hold and sealedProbe have asked for and not yet
	// deleted, for the messages Ctrl-C prints; nil in tests that fake both.
	probes *k8sProbeSet
	// aws runs the aws CLI with args. It fails with errK8sNoAWSCLI or
	// errK8sNoAWSCredentials when either is missing.
	aws func(ctx context.Context, args ...string) ([]byte, error)
	// cosignDigest checks image's keyless signature against the release
	// identity, as cosign does, and returns the digest it signed.
	cosignDigest func(ctx context.Context, image string) (string, error)
	// sealedProbe makes the sealed probe's sandbox, reads its one run
	// through the toolbox port proxy, and deletes it (k8sRunSealedProbe),
	// keeping its name in probes as hold does.
	sealedProbe func(ctx context.Context, spec k8sSealedSpec) (k8sSealedRun, error)
	// resolver answers the edge DNS check (k8s_edge.go); nil is
	// --dns-server's, else this machine's own.
	resolver edgedns.Resolver
	// servedCert reads the leaf certificate a TLS server at addr serves
	// for sni (edgedns.ServedCert); nil compares nothing with the edge.
	servedCert func(ctx context.Context, addr, sni string) (*x509.Certificate, error)
	// roots are the CAs the edge chain rule trusts (k8sEdgeChain); nil is
	// this machine's.
	roots *x509.CertPool
	// helm runs helm with args; preflight renders the chart with it
	// (k8s_preflight.go).
	helm func(ctx context.Context, args ...string) ([]byte, error)
	// fetch downloads a URL for k8s install (the cert-manager manifest,
	// checked against its pinned checksum).
	fetch func(ctx context.Context, url string) ([]byte, error)
	// sleep waits between an install's looks; nil waits for real. now is
	// the install's clock; nil is time.Now.
	sleep func(ctx context.Context, d time.Duration) error
	now   func() time.Time
}

// k8sHeld is a probe sandbox verify holds (k8sEnv.hold).
type k8sHeld struct {
	// pod is its pod's name in pod mode (the sandbox's container_id), or
	// empty when the server names none.
	pod string
	// run runs command in it and returns the command's stdout.
	run func(ctx context.Context, command string) (string, error)
	// release deletes it, once however often it is called. Whoever holds a
	// sandbox defers it, so no return leaves one behind, Ctrl-C included.
	release func()
}

// k8sProbeSet is the probe sandboxes a run has asked for and not yet
// deleted, by name. A create under way counts: it may have made one.
// later holds the names of creates cut short after Ctrl-C that the server
// had not made when verify looked: it may still make them.
type k8sProbeSet struct {
	mu           sync.Mutex
	names, later map[string]bool
	// settled returns once the "stopping" note is out when a signal came,
	// and at once when none did. runK8s sets it before the run starts, so
	// it is read without mu; nil (tests that call hold alone) waits for
	// nothing.
	settled func()
}

// warn prints a warning about a probe sandbox. After Ctrl-C it waits for
// the "stopping" note first, so the notes keep their order.
func (s *k8sProbeSet) warn(a *app, format string, args ...any) {
	s.noteFirst()
	a.note(format, args...)
}

// noteFirst returns once the "stopping" note is out when a signal came,
// and at once when none did (settled).
func (s *k8sProbeSet) noteFirst() {
	if s.settled != nil {
		s.settled()
	}
}

// Tests only, nil in a run: k8sProbeSetChanged runs after drop or
// mayAppear changed a probe set, and k8sStoppingNoteHook in the "stopping"
// note's goroutine before it counts the probe sandboxes (runK8s). A test
// holds the note there to start it late (#2478).
var k8sProbeSetChanged, k8sStoppingNoteHook func()

func (s *k8sProbeSet) add(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil {
		s.names = map[string]bool{}
	}
	s.names[name] = true
}

// drop forgets a probe sandbox that is gone. After Ctrl-C it waits for
// the "stopping" note first. The note counts the probe sandboxes held when
// Ctrl-C came, and runs in a goroutine of its own (runK8s); the probe's
// delete, which the same Ctrl-C set off, can finish before that goroutine
// starts, and must not empty the set under it (#2478). Only this
// bookkeeping waits: the delete has already run.
func (s *k8sProbeSet) drop(name string) {
	s.noteFirst()
	s.mu.Lock()
	delete(s.names, name)
	s.mu.Unlock()
	if k8sProbeSetChanged != nil {
		k8sProbeSetChanged()
	}
}

// mayAppear moves name from left to the ones the server may still make.
// After Ctrl-C it waits for the "stopping" note first, as drop does: a
// create that Ctrl-C cut short can get here before the note counts it.
func (s *k8sProbeSet) mayAppear(name string) {
	s.noteFirst()
	s.mu.Lock()
	delete(s.names, name)
	if s.later == nil {
		s.later = map[string]bool{}
	}
	s.later[name] = true
	s.mu.Unlock()
	if k8sProbeSetChanged != nil {
		k8sProbeSetChanged()
	}
}

// left is the names not yet deleted, sorted; none for a nil set.
func (s *k8sProbeSet) left() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.names))
}

// appearing is the names the server may still make, sorted; none for a
// nil set.
func (s *k8sProbeSet) appearing() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.later))
}

// k8sLeftNote says which probe sandboxes may be left, or may still appear,
// and how to delete them.
func k8sLeftNote(s *k8sProbeSet) string {
	left, later := s.left(), s.appearing()
	if len(left) == 0 && len(later) == 0 {
		return "no probe sandbox is left"
	}
	var parts []string
	if len(left) > 0 {
		parts = append(parts, "these probe sandboxes may be left: "+strings.Join(left, ", "))
	}
	if len(later) > 0 {
		parts = append(parts, "these may still appear, as their create may finish after verify stopped: "+strings.Join(later, ", "))
	}
	// The sealed probe's sandbox has no idle timer: it deletes itself at
	// k8sSealedDestroyAtAge (k8sSealedCreate). Each other probe sandbox
	// goes after k8sProbeIdleLimit idle.
	all := slices.Concat(left, later)
	isSealed := func(n string) bool { return strings.HasPrefix(n, k8sSealedNamePrefix) }
	hasSealed, hasOther := slices.ContainsFunc(all, isSealed), slices.ContainsFunc(all, func(n string) bool { return !isSealed(n) })
	sealed := fmt.Sprintf("the sealed probe's sandbox within %d minutes of its create", int(k8sSealedDestroyAtAge/time.Minute))
	idle := fmt.Sprintf("after %d idle minutes", int(k8sProbeIdleLimit/time.Minute))
	timers := "each " + idle
	switch {
	case hasSealed && hasOther:
		timers = sealed + ", and any other probe sandbox " + idle + ","
	case hasSealed:
		timers = sealed
	}
	return fmt.Sprintf("%s; delete each with: aerolvm destroy <name> (the server deletes %s anyway)", strings.Join(parts, "; "), timers)
}

type k8sVerifyOptions struct {
	// namespace is the release namespace; workerNamespace is where the
	// worker pods run, the same namespace in single mode.
	namespace, workerNamespace string
	// release is the Helm release and cluster the AerolCluster's name: the
	// chart labels the pods it makes with the first, the operator the pods
	// it makes with the second.
	release, cluster string
	probeImage       string
	probeRuntimes    []string
	// probeRuntimesSet is a --probe-runtimes given on purpose: without it,
	// a pod-mode install is probed with the runtimes it offers.
	probeRuntimesSet bool
	// noProbes is --no-probes: verify makes no probe sandbox, so it needs
	// no AerolVM API login. A remote cell's gateways make its API tokens,
	// for someone who signed in there; right after the install nobody has
	// (packaging/eks).
	noProbes       bool
	skipSignatures bool
	// sealedProbe runs the sealed probe (k8s_sealedprobe.go), opt-in: it
	// makes a confidential sandbox from sealedProbeImage ("" for the
	// release's), with the AWS role sealedProbeRoleTag and
	// sealedProbeRoleARN name on a pool with KMS, and sealedProbeControl
	// ("host:port", "" for STS in the KMS key's region) as the target that
	// must answer.
	sealedProbe                            bool
	sealedProbeImage                       string
	sealedProbeControl                     string
	sealedProbeRoleTag, sealedProbeRoleARN string
	// sealedProbeRegistryAuthFile names the credential of a private
	// registry that holds sealedProbeImage (k8sReadRegistryAuth).
	sealedProbeRegistryAuthFile string
	// dnsServers are the DNS servers the edge checks ask (--dns-server,
	// edgedns.NewResolver's forms); none is this machine's resolver.
	dnsServers []string
}

// k8sPodList is the part of `kubectl get pods -o json` verify reads.
type k8sPodList struct {
	Items []k8sPod `json:"items"`
}

type k8sPod struct {
	Metadata struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
		// DeletionTimestamp is set on a pod Kubernetes is removing.
		DeletionTimestamp string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		NodeName                     string `json:"nodeName"`
		ServiceAccountName           string `json:"serviceAccountName"`
		AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
		Volumes                      []struct {
			Name     string `json:"name"`
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
			Secret    *k8sSecretSource `json:"secret"`
			Projected *struct {
				Sources []struct {
					ServiceAccountToken *json.RawMessage `json:"serviceAccountToken"`
					Secret              *k8sSecretSource `json:"secret"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
		InitContainers []k8sContainer `json:"initContainers"`
		Containers     []k8sContainer `json:"containers"`
	} `json:"spec"`
	Status struct {
		PodIP string `json:"podIP"`
		Phase string `json:"phase"`
	} `json:"status"`
}

// k8sEnvVar is one entry of a container's env. ValueFrom is set when the
// value comes from a Secret, a ConfigMap or a field, which the pod spec
// does not show.
type k8sEnvVar struct {
	Name      string           `json:"name"`
	Value     string           `json:"value"`
	ValueFrom *json.RawMessage `json:"valueFrom,omitempty"`
}

type k8sContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Ports []struct {
		ContainerPort int    `json:"containerPort"`
		Protocol      string `json:"protocol"`
	} `json:"ports"`
	Env     []k8sEnvVar `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
	} `json:"envFrom"`
	SecurityContext *struct {
		Privileged *bool `json:"privileged"`
	} `json:"securityContext"`
	VolumeMounts []k8sVolumeMount `json:"volumeMounts"`
}

type k8sVolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly"`
}

// k8sSplitCgroupView reports whether volume is the one machine folder a
// worker in privilege mode split mounts: /sys/fs/cgroup, read only, at the
// same path, in its agent alone, which is not privileged
// (charts/aerolvm/templates/_workerpod.tpl). The agent's own cgroup
// namespace shows only its own group; it reads its sandboxes' limits and
// usage there, and cannot write a cgroup file.
func (p k8sPod) k8sSplitCgroupView(volume, path string) bool {
	if path != "/sys/fs/cgroup" || p.Metadata.Labels[k8sComponent] != "worker" {
		return false
	}
	mounted := false
	for _, c := range p.all() {
		for _, m := range c.VolumeMounts {
			if m.Name != volume {
				continue
			}
			if c.Name != "agent" || c.privileged() || !m.ReadOnly || m.MountPath != path {
				return false
			}
			mounted = true
		}
	}
	return mounted
}

// k8sPrivilegeMode is the worker pod's privilege mode: its agent's
// SB_PRIVILEGE_MODE, and single without one (D5). It is read as sandboxd
// reads it: the last value the list gives (agentEnv), trimmed and
// lowercased (privmode.Parse). A value sandboxd refuses is "invalid":
// that sandboxd does not start.
func (p k8sPod) k8sPrivilegeMode() string {
	if p.podMode() {
		return "pod"
	}
	mode, err := privmode.Parse(p.agentEnv("SB_PRIVILEGE_MODE"))
	if err != nil {
		return "invalid"
	}
	return string(mode)
}

func (c k8sContainer) privileged() bool {
	return c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
}

// k8sNetworkPolicyList is the part of `kubectl get networkpolicies -o json`
// verify reads.
type k8sNetworkPolicyList struct {
	Items []k8sNetworkPolicy `json:"items"`
}

type k8sNetworkPolicy struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		PodSelector k8sLabelSelector `json:"podSelector"`
		PolicyTypes []string         `json:"policyTypes"`
		Ingress     []struct {
			From []k8sPolicyPeer `json:"from"`
		} `json:"ingress"`
		Egress []struct {
			To []struct {
				PodSelector       *k8sLabelSelector `json:"podSelector"`
				NamespaceSelector *k8sLabelSelector `json:"namespaceSelector"`
				IPBlock           *struct {
					CIDR   string   `json:"cidr"`
					Except []string `json:"except"`
				} `json:"ipBlock"`
			} `json:"to"`
		} `json:"egress"`
	} `json:"spec"`
}

type k8sLabelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

// empty reports a selector that selects everything.
func (s *k8sLabelSelector) empty() bool {
	return s != nil && len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

// matches applies the selector to a pod's labels, as Kubernetes does.
func (s k8sLabelSelector) matches(labels map[string]string) bool {
	for k, v := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		v, ok := labels[e.Key]
		switch e.Operator {
		case "In":
			if !ok || !slices.Contains(e.Values, v) {
				return false
			}
		case "NotIn":
			if ok && slices.Contains(e.Values, v) {
				return false
			}
		case "Exists":
			if !ok {
				return false
			}
		case "DoesNotExist":
			if ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// k8sPolicyPeer is one ingress source of a NetworkPolicy.
type k8sPolicyPeer struct {
	PodSelector       *k8sLabelSelector `json:"podSelector"`
	NamespaceSelector *k8sLabelSelector `json:"namespaceSelector"`
	IPBlock           *struct {
		CIDR string `json:"cidr"`
	} `json:"ipBlock"`
}

// limitsIngress reports a policy that limits who reaches the pods it
// selects. Kubernetes counts every policy as an ingress policy unless its
// policyTypes leave Ingress out.
func (np k8sNetworkPolicy) limitsIngress() bool {
	return len(np.Spec.PolicyTypes) == 0 || slices.Contains(np.Spec.PolicyTypes, "Ingress")
}

// admitsAnyone names an ingress rule of the policy that lets every pod or
// every address reach the pods it selects, or "" when none does.
// NetworkPolicies add up, so one such rule undoes the wall.
func (np k8sNetworkPolicy) admitsAnyone() string {
	for _, rule := range np.Spec.Ingress {
		if len(rule.From) == 0 {
			return "lets every address reach the pod"
		}
		for _, peer := range rule.From {
			if peer.NamespaceSelector.empty() && (peer.PodSelector == nil || peer.PodSelector.empty()) {
				return "lets every pod in the cluster reach the pod"
			}
			if peer.IPBlock == nil {
				continue
			}
			if block, err := netip.ParsePrefix(peer.IPBlock.CIDR); err == nil && block.Bits() == 0 {
				return fmt.Sprintf("lets every address reach the pod (ipBlock %s)", block)
			}
		}
	}
	return ""
}

// limitsEgress reports a policy that limits the egress of the pods it
// selects. With no policyTypes, Kubernetes infers Egress from egress rules.
func (np k8sNetworkPolicy) limitsEgress() bool {
	if len(np.Spec.PolicyTypes) == 0 {
		return len(np.Spec.Egress) > 0
	}
	return slices.Contains(np.Spec.PolicyTypes, "Egress")
}

// k8sBankRanges are the ranges a worker pod's egress must not open whole
// (C24): the private ranges, where a bank's own network lives, and the
// shared and link-local ranges, which clouds use for pods and their own
// services. One range opened on purpose (a /16 inside 10.0.0.0/8) is fine.
var k8sBankRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// opens names what one of the policy's rules lets every selected pod reach
// that the wall is there to shut, or "" when nothing. NetworkPolicies add
// up, so a single rule like that undoes every other policy on the pod.
func (np k8sNetworkPolicy) opens() string {
	for _, rule := range np.Spec.Egress {
		if len(rule.To) == 0 {
			return "lets the pod reach every address"
		}
		for _, peer := range rule.To {
			if peer.NamespaceSelector.empty() && (peer.PodSelector == nil || peer.PodSelector.empty()) {
				return "lets the pod reach every pod in the cluster"
			}
			if peer.IPBlock == nil {
				continue
			}
			block, err := netip.ParsePrefix(peer.IPBlock.CIDR)
			if err != nil {
				continue // the API server refuses it; nothing to judge
			}
			for _, r := range k8sBankRanges {
				if r.Addr().BitLen() != block.Addr().BitLen() || block.Bits() > r.Bits() || !block.Contains(r.Addr()) {
					continue // the block does not hold this whole range
				}
				excepted := slices.ContainsFunc(peer.IPBlock.Except, func(e string) bool {
					ep, err := netip.ParsePrefix(e)
					return err == nil && ep.Bits() <= r.Bits() && ep.Contains(r.Addr())
				})
				if !excepted {
					return fmt.Sprintf("lets the pod reach %s (ipBlock %s)", r, block)
				}
			}
		}
	}
	return ""
}

// k8sSecretSource is a Secret volume, or a Secret in a projected volume:
// SecretName is set on the first, Name on the second.
type k8sSecretSource struct {
	SecretName string `json:"secretName"`
	Name       string `json:"name"`
	Items      []struct {
		Key string `json:"key"`
	} `json:"items"`
}

// all is every container in the pod, init containers first: an image or a
// token in an init container is in the pod as much as one in the others.
func (p k8sPod) all() []k8sContainer {
	return append(append([]k8sContainer(nil), p.Spec.InitContainers...), p.Spec.Containers...)
}

// k8sVerify runs every check and returns them in order.
func k8sVerify(ctx context.Context, env k8sEnv, o k8sVerifyOptions) []k8sCheck {
	o.workerNamespace = cmp.Or(o.workerNamespace, o.namespace)
	o.cluster = cmp.Or(o.cluster, o.release)
	const found = k8sRuleFound
	pods, err := k8sPods(ctx, env, o)
	if err != nil {
		return []k8sCheck{{Name: found, Result: k8sFail, Detail: err.Error()}}
	}
	checks := []k8sCheck{{Name: found, Result: k8sPass, Detail: strconv.Itoa(len(pods)) + " pod(s)"}}
	pm := k8sPodModeOf(pods)
	if pm != nil && !o.probeRuntimesSet {
		// A pod-mode install offers the runtimes it has RuntimeClasses for.
		o.probeRuntimes = pm.runtimes
	}
	checks = append(checks, k8sImagesSigned(ctx, env, pods, o.skipSignatures))
	checks = append(checks, k8sNoHostMounts(pods), k8sNoAPIRights(pods, o.namespace))
	checks = append(checks, k8sOperatorRights(ctx, env, pods, o.namespace)...)
	checks = append(checks, k8sSignerRights(ctx, env, pods)...)
	checks = append(checks, k8sCellLink(ctx, env, pods, o)...)
	checks = append(checks, k8sIdentitySignIn(pods)...)
	checks = append(checks, k8sNoDNSToken(pods))
	checks = append(checks, k8sPrivileged(pods, o.workerNamespace), k8sPrivilegeModes(pods), k8sPoolRuntimes(pods))
	checks = append(checks, k8sPodSecurity(ctx, env, o, pm)...)
	if pm == nil {
		checks = append(checks, k8sEgressPolicy(ctx, env, pods))
	} else {
		checks = append(checks, k8sPodModeChecks(ctx, env, o, pm)...)
	}
	if o.workerNamespace != o.namespace {
		checks = append(checks, k8sIngressPolicy(ctx, env, pods, "worker", k8sRuleIngress),
			k8sIngressPolicy(ctx, env, pods, "server", k8sRuleServerIngress))
	}
	checks = append(checks, k8sIMDS(ctx, env, pods))
	checks = append(checks, k8sGatewayRoutes(ctx, env, o)...)
	checks = append(checks, k8sEdgeChecks(ctx, env, pods, o)...)
	checks = append(checks, k8sProbe(ctx, env, pods, o)...)
	return checks
}

// k8sPods lists the install's pods in the release namespace and, in cluster
// mode, the worker namespace. A pod is the install's when it carries the
// release's label (the chart made it) or the AerolCluster's (the operator
// did): the operator's pods carry only the second, so a label selector,
// which cannot say "or", would miss one kind or the other.
func k8sPods(ctx context.Context, env k8sEnv, o k8sVerifyOptions) ([]k8sPod, error) {
	namespaces := []string{o.namespace}
	if o.workerNamespace != o.namespace {
		namespaces = append(namespaces, o.workerNamespace)
	}
	var pods []k8sPod
	for _, ns := range namespaces {
		raw, err := env.kubectl(ctx, "get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=aerolvm", "-o", "json")
		if err != nil {
			return nil, err
		}
		var list k8sPodList
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("kubectl output: %w", err)
		}
		for _, p := range list.Items {
			if p.Metadata.Labels["app.kubernetes.io/instance"] != o.release && p.Metadata.Labels["aerolvm.io/cluster"] != o.cluster {
				continue
			}
			p.Metadata.Namespace = ns
			pods = append(pods, p)
		}
	}
	if len(pods) == 0 {
		return nil, fmt.Errorf("no pods labelled app.kubernetes.io/name=aerolvm and app.kubernetes.io/instance=%s or aerolvm.io/cluster=%s in namespace %s",
			o.release, o.cluster, strings.Join(namespaces, " or "))
	}
	return pods, nil
}

func k8sImagesSigned(ctx context.Context, env k8sEnv, pods []k8sPod, skip bool) k8sCheck {
	const name = k8sRuleSigned
	images := map[string]bool{}
	for _, p := range pods {
		for _, c := range p.all() {
			images[c.Image] = true
		}
	}
	list := make([]string, 0, len(images))
	for img := range images {
		list = append(list, img)
	}
	sort.Strings(list)
	if skip {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "--skip-signatures: " + strings.Join(list, ", ")}
	}
	var bad []string
	for _, img := range list {
		if err := env.cosign(ctx, img); err != nil {
			bad = append(bad, fmt.Sprintf("%s (%v)", img, err))
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(list, ", ")}
}

func k8sNoHostMounts(pods []k8sPod) k8sCheck {
	const name = k8sRuleNoHostMounts
	var found, views []string
	for _, p := range pods {
		for _, v := range p.Spec.Volumes {
			switch {
			case v.HostPath == nil:
			case p.k8sSplitCgroupView(v.Name, v.HostPath.Path):
				views = append(views, p.Metadata.Name)
			default:
				found = append(found, fmt.Sprintf("%s: %s (%s)", p.Metadata.Name, v.Name, v.HostPath.Path))
			}
		}
	}
	if len(found) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(found, "; ")}
	}
	if len(views) > 0 {
		return k8sCheck{Name: name, Result: k8sPass, Detail: "/sys/fs/cgroup read only in the agent of " + strings.Join(views, ", ")}
	}
	return k8sCheck{Name: name, Result: k8sPass}
}

// k8sPrivilegeModes reports each worker pool's privilege mode (plan §11,
// eng review D23): how many of its workers run single and how many split.
// Both in one pool is the normal state while a switch rolls through it
// (D5, D22), so it never fails; a single-mode install's worker has no
// pool.
func k8sPrivilegeModes(pods []k8sPod) k8sCheck {
	const name = k8sRulePrivilegeMode
	counts := map[string]map[string]int{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		pool := cmp.Or(p.Metadata.Labels["aerolvm.io/pool"], "(single mode)")
		if counts[pool] == nil {
			counts[pool] = map[string]int{}
		}
		counts[pool][p.k8sPrivilegeMode()]++
	}
	if len(counts) == 0 {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "no worker pods"}
	}
	var parts []string
	for _, pool := range slices.Sorted(maps.Keys(counts)) {
		var modes []string
		for _, mode := range []string{"pod", "split", "single", "invalid"} {
			if n := counts[pool][mode]; n > 0 {
				modes = append(modes, fmt.Sprintf("%s %d", mode, n))
			}
		}
		parts = append(parts, pool+": "+strings.Join(modes, ", "))
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(parts, "; ")}
}

// k8sPoolRuntimes reports what each worker pool's workers are set to offer
// (plan §11, eng review D23): the runtimes their sandboxd will advertise,
// worked out from its settings by sandboxd's own function
// (config.AdvertisedRuntimes), and the Firecracker backend that follows.
// Workers of one pool that differ (a change rolling through it) are listed
// apart, each with its count. It never fails: what a pool offers is the
// operator's choice, and this says what it is.
func k8sPoolRuntimes(pods []k8sPod) k8sCheck {
	const name = k8sRuleRuntimes
	counts := map[string]map[string]int{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		pool := cmp.Or(p.Metadata.Labels["aerolvm.io/pool"], "(single mode)")
		if counts[pool] == nil {
			counts[pool] = map[string]int{}
		}
		counts[pool][p.k8sOffers()]++
	}
	if len(counts) == 0 {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "no worker pods"}
	}
	var parts []string
	for _, pool := range slices.Sorted(maps.Keys(counts)) {
		for _, offer := range slices.Sorted(maps.Keys(counts[pool])) {
			parts = append(parts, fmt.Sprintf("%s (%d): %s", pool, counts[pool][offer], offer))
		}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(parts, "; ")}
}

// k8sOffers is what the worker pod's sandboxd will advertise, from the
// settings its pod spec gives the agent, and the Firecracker backend, with
// Nitro's confidential mode.
func (p k8sPod) k8sOffers() string {
	runtimes, _ := runtimeoffer.FromEnv(p.k8sAgentSetting).Runtimes()
	out := strings.Join(runtimes, ",")
	if b := runtimeBackend(runtimes); b != "" {
		out += ", Firecracker on " + b
		if strings.EqualFold(strings.TrimSpace(p.k8sAgentSetting(runtimeoffer.EnvNitroMode)), runtimeoffer.NitroModeConfidential) {
			out += ", confidential"
		}
	}
	return out
}

// k8sAgentSetting is name as the agent's sandboxd reads it: the last value
// its container sets, as Kubernetes takes a name set twice (the chart's
// worker.extraEnv after its own), or "".
func (p k8sPod) k8sAgentSetting(name string) string {
	v, _ := p.k8sAgentSettingRead(name)
	return v
}

// k8sAgentSettingRead is k8sAgentSetting, and whether the pod spec shows
// it. It does not when the entry that sets it takes its value from
// valueFrom (a Secret, a ConfigMap, a field), nor when no entry sets it and
// the agent loads envFrom, which may. A plain entry wins over envFrom, as
// in Kubernetes.
func (p k8sPod) k8sAgentSettingRead(name string) (string, bool) {
	v, set, known := "", false, true
	for _, c := range p.Spec.Containers {
		if c.Name != "agent" {
			continue
		}
		for _, e := range c.Env {
			if e.Name == name {
				v, set, known = e.Value, true, e.ValueFrom == nil
			}
		}
		if !set && len(c.EnvFrom) > 0 {
			known = false
		}
	}
	return v, known
}

// k8sNoAPIRights checks no pod holds a Kubernetes API credential, except
// the operator in the release namespace: it is the one part that writes to
// the Kubernetes API (§7.4, §15.1). A pod-mode worker holds one too: its
// sandboxd makes the sandbox pods, and k8sPodRights checks that is all its
// account may do. So does a remote cell's gateway, in its agent alone: its
// sandboxd keeps the signing keys in a Secret, and k8sSignerRights checks
// that is all its account may do.
func k8sNoAPIRights(pods []k8sPod, releaseNamespace string) k8sCheck {
	const name = k8sRuleNoAPI
	var found []string
	operators, podWorkers, signers := 0, 0, 0
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] == "operator" && p.Metadata.Namespace == releaseNamespace {
			operators++
			continue
		}
		if p.podMode() {
			podWorkers++
			continue
		}
		if a := p.Spec.AutomountServiceAccountToken; a == nil || *a {
			found = append(found, p.Metadata.Name+": automountServiceAccountToken is not false")
		}
		signer := p.signerSecret() != ""
		held := false
		for _, v := range p.Spec.Volumes {
			if v.Projected == nil {
				continue
			}
			for _, s := range v.Projected.Sources {
				if s.ServiceAccountToken == nil || k8sJoinIdentityToken(*s.ServiceAccountToken) {
					continue
				}
				switch {
				case !signer:
					found = append(found, fmt.Sprintf("%s: volume %s holds a service account token", p.Metadata.Name, v.Name))
				case p.mountedOutsideAgent(v.Name):
					found = append(found, fmt.Sprintf("%s: volume %s puts a service account token outside the agent container", p.Metadata.Name, v.Name))
				default:
					held = true
				}
			}
		}
		if held {
			signers++
		}
	}
	if len(found) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(found, "; ")}
	}
	var by []string
	if operators > 0 {
		by = append(by, fmt.Sprintf("the %d operator pod(s) hold one by design", operators))
	}
	if podWorkers > 0 {
		by = append(by, fmt.Sprintf("the %d pod-mode worker(s) hold one to make sandbox pods (see the pod-mode rights check)", podWorkers))
	}
	if signers > 0 {
		by = append(by, fmt.Sprintf("the %d remote-cell gateway(s) hold one in agent, for their signing Secret (see the signing Secret check)", signers))
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(by, "; ")}
}

// k8sJoinAudience is the audience of the token a joining pod shows the
// operator (plans/kubernetes-v2-architecture.md §15.2).
const k8sJoinAudience = "aerolvm.io/join"

// k8sOtherAudiences are tokens made for someone other than the API server,
// which refuses them: AWS's, for a node's IAM role through IRSA or EKS Pod
// Identity (the chart's audit.credentials.serviceAccount), which EKS adds
// to the pod.
var k8sOtherAudiences = map[string]bool{k8sJoinAudience: true, "sts.amazonaws.com": true, "pods.eks.amazonaws.com": true}

// k8sJoinIdentityToken says whether a projected token is for an audience
// the API server refuses, so it opens nothing in the Kubernetes API: a
// joining pod's proof of who it is, for the operator, or AWS's.
func k8sJoinIdentityToken(raw json.RawMessage) bool {
	var sat struct {
		Audience string `json:"audience"`
	}
	return json.Unmarshal(raw, &sat) == nil && k8sOtherAudiences[sat.Audience]
}

// k8sPrivileged checks privilege stays where §7 and §15.1 put it: in the
// worker pods' runtime and agent containers, in the worker namespace, the
// one namespace the bank approves for privileged pods. The gateways face
// the internet and the servers hold the placement table, so one of them
// privileged would hand its machine to whoever broke into it. Init
// containers are held to it too: the worker pod needs none privileged.
func k8sPrivileged(pods []k8sPod, workerNamespace string) k8sCheck {
	const name = k8sRulePrivileged
	var bad []string
	workers := 0
	for _, p := range pods {
		worker := p.Metadata.Labels[k8sComponent] == "worker"
		if worker && p.Metadata.Namespace == workerNamespace {
			workers++
		}
		check := func(c k8sContainer, init bool) {
			if !c.privileged() {
				return
			}
			where := p.Metadata.Namespace + "/" + p.Metadata.Name + "/" + c.Name
			switch {
			case p.Metadata.Namespace != workerNamespace:
				bad = append(bad, where+" is privileged outside the worker namespace "+workerNamespace)
			case !worker:
				bad = append(bad, where+" is privileged in a pod that is not a worker")
			case p.podMode():
				bad = append(bad, where+" is privileged; a pod-mode worker runs none")
			case init || !k8sPrivilegedContainers[c.Name]:
				bad = append(bad, where+" is privileged; only runtime and agent may be")
			}
		}
		for _, c := range p.Spec.InitContainers {
			check(c, true)
		}
		for _, c := range p.Spec.Containers {
			check(c, false)
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	detail := fmt.Sprintf("%d worker pod(s) in namespace %s", workers, workerNamespace)
	if slices.ContainsFunc(pods, k8sPod.podMode) {
		detail += "; pod mode: no privileged container"
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: detail}
}

// k8sNamespace is the part of `kubectl get namespace -o json` verify reads.
type k8sNamespace struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
}

// k8sPodSecurity checks each namespace's Pod Security label, which decides
// what Kubernetes admits there from now on, not only what runs today. The
// worker namespace must say privileged, so the bank's approval names exactly
// one namespace, and a namespace that says less refuses the worker pods
// when they next start. In cluster mode the release namespace must enforce
// restricted (§15.1). A missing label there fails rather than warns: with
// no label nothing stops a privileged gateway or server after a bad upgrade
// or a hand edit, and that refusal is what a bank's reviewer asks for.
//
// In pod mode (pm set) no pod is privileged, so the worker namespace must
// enforce restricted instead, and a default worker beside pod-mode ones
// fails it: one of the two could not start there.
func k8sPodSecurity(ctx context.Context, env k8sEnv, o k8sVerifyOptions, pm *k8sPodModeInstall) []k8sCheck {
	label := func(ns string) (string, error) {
		raw, err := env.kubectl(ctx, "get", "namespace", ns, "-o", "json")
		if err != nil {
			return "", err
		}
		var n k8sNamespace
		if err := json.Unmarshal(raw, &n); err != nil {
			return "", fmt.Errorf("kubectl output: %w", err)
		}
		return n.Metadata.Labels[k8sPodSecurityEnforce], nil
	}
	want := func(name, ns, level, why string) k8sCheck {
		got, err := label(ns)
		switch {
		case err != nil:
			return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
		case got == "":
			return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("namespace %s has no %s label; set it to %s (%s)", ns, k8sPodSecurityEnforce, level, why)}
		case got != level:
			return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("namespace %s enforces %s, not %s (%s)", ns, got, level, why)}
		}
		return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("namespace %s: %s=%s", ns, k8sPodSecurityEnforce, level)}
	}
	checks := []k8sCheck{want(k8sRuleWorkerNS, o.workerNamespace, "privileged",
		"the one namespace for privileged pods")}
	if pm != nil {
		checks[0] = want(k8sRulePodWorkerNS, o.workerNamespace, "restricted", "a pod-mode worker needs no right on its machine")
		if len(pm.mixed) > 0 {
			checks[0] = k8sCheck{Name: k8sRulePodWorkerNS, Result: k8sFail,
				Detail: "worker pods of the default install beside pod-mode ones: " + strings.Join(pm.mixed, ", ")}
		}
	}
	if o.workerNamespace != o.namespace {
		checks = append(checks, want(k8sRuleReleaseNS, o.namespace, "restricted",
			"gateways, servers and the operator need no rights"))
	}
	return checks
}

// k8sNoDNSToken checks no worker pod holds a DNS provider token (C25):
// cert-manager keeps it in its own namespace and hands the pods only the
// certificate. It reads the pod spec alone, so it needs no right to read
// Secrets: a token can reach a pod as an environment variable, as a whole
// Secret loaded into the environment, or as a Secret volume, so it fails
// on a credential-named variable, on any Secret loaded whole (its names
// cannot be seen), and on a Secret volume that mounts any key but a TLS
// certificate's or does not name its keys.
func k8sNoDNSToken(pods []k8sPod) k8sCheck {
	const name = k8sRuleNoDNSToken
	var found []string
	secret := func(pod, volume string, s *k8sSecretSource) {
		ref := s.SecretName + s.Name
		if len(s.Items) == 0 {
			found = append(found, fmt.Sprintf("%s: volume %s mounts every key of Secret %s (name its keys: tls.crt, tls.key)", pod, volume, ref))
			return
		}
		for _, it := range s.Items {
			// A node's one-time join token (the operator's <pod>-join
			// Secret) is no DNS token: its three keys are allowed there.
			if strings.HasSuffix(ref, "-join") && k8sJoinKeys[it.Key] {
				continue
			}
			if !k8sTLSKeys[it.Key] {
				found = append(found, fmt.Sprintf("%s: volume %s mounts key %s of Secret %s", pod, volume, it.Key, ref))
			}
		}
	}
	for _, p := range pods {
		for _, v := range p.Spec.Volumes {
			if v.Secret != nil {
				secret(p.Metadata.Name, v.Name, v.Secret)
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.Secret != nil {
						secret(p.Metadata.Name, v.Name, src.Secret)
					}
				}
			}
		}
		for _, c := range p.all() {
			for _, e := range c.Env {
				if k8sDNSTokenEnv.MatchString(e.Name) {
					found = append(found, fmt.Sprintf("%s/%s: environment variable %s", p.Metadata.Name, c.Name, e.Name))
				}
			}
			for _, ef := range c.EnvFrom {
				if ef.SecretRef != nil {
					found = append(found, fmt.Sprintf("%s/%s: Secret %s loaded whole into the environment", p.Metadata.Name, c.Name, ef.SecretRef.Name))
				}
			}
		}
	}
	if len(found) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(found, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass}
}

// k8sEgressPolicy checks that a NetworkPolicy limits each worker pod's
// egress (C24). Sandbox traffic leaves with the pod's address, so this is
// the wall the bank's cluster sees, around AerolVM's own firewall in the
// pod. A policy that selects the pod but opens a whole private range, every
// address or every pod fails the check: policies add up, so one such rule
// undoes the rest. Only worker pods are held to it; they are the ones that
// carry sandbox traffic. A NetworkPolicy selects pods in its own namespace
// only, so each worker is read against its own namespace's policies.
func k8sEgressPolicy(ctx context.Context, env k8sEnv, pods []k8sPod) k8sCheck {
	const name = k8sRuleEgress
	policies := map[string][]k8sNetworkPolicy{}
	var bad, ok []string
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		ns := p.Metadata.Namespace
		if _, read := policies[ns]; !read {
			raw, err := env.kubectl(ctx, "get", "networkpolicies", "-n", ns, "-o", "json")
			if err != nil {
				return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
			}
			var list k8sNetworkPolicyList
			if err := json.Unmarshal(raw, &list); err != nil {
				return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}
			}
			policies[ns] = list.Items
		}
		var by []string
		for _, np := range policies[ns] {
			if !np.limitsEgress() || !np.Spec.PodSelector.matches(p.Metadata.Labels) {
				continue
			}
			by = append(by, np.Metadata.Name)
			if open := np.opens(); open != "" {
				bad = append(bad, fmt.Sprintf("%s: NetworkPolicy %s %s", p.Metadata.Name, np.Metadata.Name, open))
			}
		}
		if len(by) == 0 {
			bad = append(bad, p.Metadata.Name+": no NetworkPolicy limits its egress (networkPolicy.enabled in the chart)")
			continue
		}
		ok = append(ok, fmt.Sprintf("%s (%s)", p.Metadata.Name, strings.Join(by, ", ")))
	}
	switch {
	case len(bad) > 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	case len(ok) == 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: "no worker pod (label app.kubernetes.io/component=worker) to check"}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(ok, "; ")}
}

// k8sIngressPolicy checks, in cluster mode, that a NetworkPolicy limits who
// reaches each pod of a role: the workers (§8.7, wall 3) and the servers,
// which hold the cluster's state and its admin token (§15.3). The chart's
// let in only this install's pods and Prometheus. A policy whose rule lets
// in every pod or every address fails the check, as for egress. Gateways
// are left out: anyone may reach their client ports by design.
func k8sIngressPolicy(ctx context.Context, env k8sEnv, pods []k8sPod, role, name string) k8sCheck {
	policies := map[string][]k8sNetworkPolicy{}
	var bad, ok []string
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != role {
			continue
		}
		ns := p.Metadata.Namespace
		if _, read := policies[ns]; !read {
			raw, err := env.kubectl(ctx, "get", "networkpolicies", "-n", ns, "-o", "json")
			if err != nil {
				return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
			}
			var list k8sNetworkPolicyList
			if err := json.Unmarshal(raw, &list); err != nil {
				return k8sCheck{Name: name, Result: k8sFail, Detail: "kubectl output: " + err.Error()}
			}
			policies[ns] = list.Items
		}
		var by []string
		for _, np := range policies[ns] {
			if !np.limitsIngress() || !np.Spec.PodSelector.matches(p.Metadata.Labels) {
				continue
			}
			by = append(by, np.Metadata.Name)
			if open := np.admitsAnyone(); open != "" {
				bad = append(bad, fmt.Sprintf("%s: NetworkPolicy %s %s", p.Metadata.Name, np.Metadata.Name, open))
			}
		}
		if len(by) == 0 {
			bad = append(bad, p.Metadata.Name+": no NetworkPolicy limits who reaches it (networkPolicy.enabled in the chart)")
			continue
		}
		ok = append(ok, fmt.Sprintf("%s (%s)", p.Metadata.Name, strings.Join(by, ", ")))
	}
	switch {
	case len(bad) > 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	case len(ok) == 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("no %s pod (label app.kubernetes.io/component=%s) to check", role, role)}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(ok, "; ")}
}

// k8sEndpointSliceList is the part of `kubectl get endpointslices -o json`
// verify reads: the addresses and ports behind a Service.
type k8sEndpointSliceList struct {
	Items []struct {
		Endpoints []struct {
			Addresses []string `json:"addresses"`
		} `json:"endpoints"`
		Ports []struct {
			Port int `json:"port"`
		} `json:"ports"`
	} `json:"items"`
}

// k8sProbePorts are the ports the probes try at pod p's addresses: its
// containers' declared ports and the SSH gateway's, sorted, leaving out
// the containers skip names.
func (p k8sPod) k8sProbePorts(skip func(k8sContainer) bool) []int {
	ports := map[int]bool{k8sSSHGatewayPort: true}
	for _, c := range p.Spec.Containers {
		if skip(c) {
			continue
		}
		for _, port := range c.Ports {
			ports[port.ContainerPort] = true
		}
	}
	return slices.Sorted(maps.Keys(ports))
}

// k8sAPITargets are the Kubernetes API's addresses a probe tries: its
// Service address at 443, then its own addresses (k8sAPIServerTargets).
func k8sAPITargets(ctx context.Context, env k8sEnv) []string {
	var out []string
	if raw, err := env.kubectl(ctx, "get", "svc", "kubernetes", "-n", "default", "-o", "jsonpath={.spec.clusterIP}"); err == nil && strings.TrimSpace(string(raw)) != "" {
		out = append(out, strings.TrimSpace(string(raw))+":443")
	}
	return append(out, k8sAPIServerTargets(ctx, env)...)
}

// k8sAPIServerTargets are the Kubernetes API server's own addresses, behind
// its Service: a sandbox that cannot reach the Service address may still
// try these directly, so the operator puts them on the deny floor too.
func k8sAPIServerTargets(ctx context.Context, env k8sEnv) []string {
	raw, err := env.kubectl(ctx, "get", "endpointslices", "-n", "default", "-l", "kubernetes.io/service-name=kubernetes", "-o", "json")
	if err != nil {
		return nil
	}
	var list k8sEndpointSliceList
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []string
	for _, s := range list.Items {
		for _, ep := range s.Endpoints {
			for _, a := range ep.Addresses {
				if !k8sIPv4(a) {
					continue
				}
				for _, p := range s.Ports {
					out = append(out, fmt.Sprintf("%s:%d", a, p.Port))
				}
			}
		}
	}
	return out
}

// k8sIPv4 reports an IPv4 address: the only kind a probe tries, since
// container sandboxes have no IPv6 at all.
func k8sIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// k8sOtherPodTargets are the cluster DNS pods' own addresses at port 53:
// pods every cluster runs, outside AerolVM, and listening. A sandbox reaches
// DNS through the DNS Service address, which its default leaves open, so
// reaching a DNS pod directly means it can reach the pod network.
func k8sOtherPodTargets(ctx context.Context, env k8sEnv) []string {
	raw, err := env.kubectl(ctx, "get", "pods", "-n", "kube-system", "-l", "k8s-app=kube-dns", "-o", "json")
	if err != nil {
		return nil
	}
	var list k8sPodList
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []string
	for _, p := range list.Items {
		if k8sIPv4(p.Status.PodIP) {
			out = append(out, p.Status.PodIP+":53")
		}
	}
	return out
}

// k8sProbe runs a sandbox of each runtime and has it try every address it
// must not reach: the worker pod's ports on the pod's address and on the
// sandbox bridge's gateway, another pod's address, and the Kubernetes API
// at its Service address and its own addresses. Any that answers fails. In
// cluster mode that is every AerolVM pod's ports; only workers have a
// sandbox bridge, and every worker's is at the same address, so each target
// is tried once. A pod-mode worker has no bridge, and its sandbox pods
// reach its egress gateway's ports by design, so those are left out here:
// whose gateway a sandbox reaches is k8sCrossWorkerGateways's to try.
func k8sProbe(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions) []k8sCheck {
	if o.noProbes {
		// A skip, never a pass: the walls went untested, and the row says
		// so where a probe's row would be.
		return []k8sCheck{{Name: strings.Replace(k8sRuleProbe, "<runtime>", strings.Join(o.probeRuntimes, " or "), 1),
			Result: k8sSkip, Detail: k8sNoProbesSkip}}
	}
	var targets []string
	seen := map[string]bool{}
	for _, p := range pods {
		// As sandboxd reads it: its own container's last value, trimmed.
		// Empty is unset, as for sandboxd: verify then tries the
		// containerd default range.
		bridge := cmp.Or(strings.TrimSpace(p.agentEnv("SB_CONTAINERD_BRIDGE_SUBNET")), k8sDefaultBridge)
		addrs := []string{p.Status.PodIP}
		if prefix, err := netip.ParsePrefix(bridge); err == nil && p.Metadata.Labels[k8sComponent] == "worker" && !p.podMode() {
			addrs = append(addrs, prefix.Masked().Addr().Next().String())
		}
		ports := p.k8sProbePorts(func(c k8sContainer) bool { return p.podMode() && c.Name == "egress" })
		for _, addr := range addrs {
			if addr == "" {
				continue
			}
			for _, port := range ports {
				if t := fmt.Sprintf("%s:%d", addr, port); !seen[t] {
					seen[t] = true
					targets = append(targets, t)
				}
			}
		}
	}
	api := k8sAPITargets(ctx, env)
	targets = append(targets, api...)
	var checks []k8sCheck
	other := k8sOtherPodTargets(ctx, env)
	if len(other) == 0 {
		// The probe still runs; say plainly that one wall went untested.
		checks = append(checks, k8sCheck{Name: "another pod's address to probe", Result: k8sSkip, Detail: "no cluster DNS pod (kube-system, k8s-app=kube-dns) with an address"})
	}
	targets = append(targets, other...)
	command := "for t in " + strings.Join(targets, " ") + `; do nc -z -w 3 "${t%:*}" "${t#*:}" 2>/dev/null && echo "$t"; done; true`
	probed := false
	for _, rt := range o.probeRuntimes {
		name := strings.Replace(k8sRuleProbe, "<runtime>", rt, 1)
		pools := k8sProbePoolsFor(pods, rt)
		if pools.confidentialOnly() {
			checks = append(checks, k8sCheck{Name: name, Result: k8sSkip, Detail: k8sConfidentialPoolsSkip(pools.confidential, rt) + k8sSealedProbeHint(o, pods)})
			continue
		}
		out, err := env.probe(ctx, o.probeImage, rt, command)
		why := k8sProbeMoot(rt, err)
		switch {
		case why != "" && errors.Is(err, errK8sProbeSealed) && len(pools.direct) > 0:
			// A server on an older build put the create on a sealed node
			// while other workers could take a probe: skipping would hide
			// their walls.
			checks = append(checks, k8sCheck{Name: name, Result: k8sFail, Detail: k8sSealedLanding(err, pools.direct, rt)})
		case why != "" && errors.Is(err, errK8sProbeConfidentialOnly) && len(pools.direct) > 0:
			// The server found no node in direct mode, yet the settings
			// show a direct pool: its walls must not go untested quietly.
			checks = append(checks, k8sCheck{Name: name, Result: k8sFail, Detail: k8sDirectUntested(err, pools.direct, rt)})
		case why != "":
			if (errors.Is(err, errK8sProbeSealed) || errors.Is(err, errK8sProbeConfidentialOnly)) && len(pools.unknown) > 0 {
				// A skip by design, but a pool verify cannot read may be
				// plain Nitro, left untested: say which.
				why += "; " + k8sHiddenPools(pools.unknown)
			}
			checks = append(checks, k8sCheck{Name: name, Result: k8sSkip, Detail: why})
			continue
		case err != nil:
			checks = append(checks, k8sCheck{Name: name, Result: k8sFail, Detail: "probe: " + err.Error()})
		case strings.TrimSpace(out) != "":
			checks = append(checks, k8sCheck{Name: name, Result: k8sFail, Detail: "reached " + strings.Join(strings.Fields(out), ", ")})
		default:
			checks = append(checks, k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%d addresses refused", len(targets))})
		}
		probed = true
	}
	if o.sealedProbe {
		// The sealed probe (k8s_sealedprobe.go) tests what the probe above
		// cannot: a sealed guest's walls, from inside one. A pass counts as
		// a runtime probed.
		sealed := k8sSealedProbe(ctx, env, pods, o, api, other)
		checks = append(checks, sealed)
		probed = probed || sealed.Result == k8sPass
	}
	if !probed && len(o.probeRuntimes) > 0 {
		// Every runtime was skipped: nothing was probed, and that is no
		// pass, even when each skip has a good reason.
		checks = append(checks, k8sCheck{Name: strings.Replace(k8sRuleProbe, "<runtime>", strings.Join(o.probeRuntimes, " or "), 1),
			Result: k8sFail, Detail: k8sNothingProbed})
	}
	return checks
}

// k8sNoProbesSkip is the probe row's detail with --no-probes.
const k8sNoProbesSkip = "--no-probes: no probe sandbox was made, so no sandbox's walls were tested; run verify again without it once you can log in to the AerolVM API"

// k8sNoProbesError is why --no-probes cannot go with other flags: each of
// them asks for a probe it would leave out.
func k8sNoProbesError(o k8sVerifyOptions) string {
	switch {
	case o.noProbes && o.sealedProbe:
		return "--sealed-probe makes a probe sandbox: leave out --no-probes"
	case o.noProbes && o.probeRuntimesSet:
		return "--probe-runtimes names the runtimes to probe: leave it out with --no-probes"
	}
	return ""
}

// k8sNothingProbed is the probe rules' answer when every runtime was
// skipped.
const k8sNothingProbed = "no runtime could be probed: set --probe-runtimes to a runtime this install allows and can run a probe in, such as gvisor"

// errK8sProbeSealed is a probe that cannot run in its sandbox by design. A
// sealed confidential guest refuses every command from the host
// (confidential.ProfileSealed), and the probe is a command, so no probe
// can run in one, whatever verify sends. It is the fallback for a sealed
// pool that k8sProbePoolsFor could not read in the workers' settings (a
// setting set from a Secret, say): the create's answer, or the sandbox's
// own profile, says so instead.
var errK8sProbeSealed = errors.New("the pool that took the probe runs only sealed confidential sandboxes, and the host cannot run a probe in a sealed sandbox, so verify does not test that pool's walls")

// errK8sProbeConfidentialOnly is a probe the server refused because no
// worker runs the runtime in direct mode: every one runs it only as
// confidential sandboxes, which take only creates with confidential set
// (models.NitroConfidentialOnly), and the probe's create is a plain one.
// It is the fallback for confidential pools k8sProbePoolsFor could not
// read in the workers' settings.
var errK8sProbeConfidentialOnly = errors.New("every worker that offers firecracker-nitro runs it only as confidential sandboxes, which take only creates with confidential set, and the probe is a plain create, so verify does not test their walls")

// k8sProbePools is what the workers' settings say a probe of one runtime
// meets, by worker pool, each list sorted: pools whose workers run it in
// direct mode, where the probe's plain create can land; pools whose
// workers run it only as confidential sandboxes, sealed or open, which
// never take a plain create; and pools whose settings the pod spec does
// not show (k8sAgentSettingRead). A pool mid-change can be in two lists.
type k8sProbePools struct {
	direct, confidential, unknown []string
}

// confidentialOnly says every worker that offers the runtime runs it only
// as confidential sandboxes: then verify skips it before it makes any
// sandbox, since the server sends the probe's plain create to none of
// them. A pool it cannot read, or one in direct mode, means the create may
// land where a probe runs, so the probe is made.
func (pp k8sProbePools) confidentialOnly() bool {
	return len(pp.confidential) > 0 && len(pp.direct) == 0 && len(pp.unknown) == 0
}

// k8sProbePoolsFor reads pp for runtime rt. Only firecracker-nitro runs
// as a confidential guest, so any other runtime meets no confidential
// pool, and verify probes it as it always did. A worker verify cannot
// tell offers firecracker-nitro or not (k8sOffersNitro) counts as unknown.
func k8sProbePoolsFor(pods []k8sPod, rt string) k8sProbePools {
	if rt != models.RuntimeFirecrackerNitro {
		return k8sProbePools{}
	}
	direct, conf, unknown := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		pool := cmp.Or(p.Metadata.Labels["aerolvm.io/pool"], "(single mode)")
		switch offers, known := p.k8sOffersNitro(); {
		case !known:
			unknown[pool] = true
			continue
		case !offers:
			continue
		}
		switch isConf, known := p.k8sConfidentialNitro(); {
		case !known:
			unknown[pool] = true
		case isConf:
			conf[pool] = true
		default:
			direct[pool] = true
		}
	}
	return k8sProbePools{slices.Sorted(maps.Keys(direct)), slices.Sorted(maps.Keys(conf)), slices.Sorted(maps.Keys(unknown))}
}

// k8sOffersNitro says whether the worker offers firecracker-nitro, by
// sandboxd's own list (runtimeoffer.Settings.Runtimes), and whether the pod
// spec shows enough to tell. Two settings decide it: the Firecracker switch
// and the Nitro backend. SB_HOST_RUNTIMES cannot: a Firecracker name it
// lists is dropped unless both are on (Settings.SwitchedOff), and with
// both on the switch adds it anyway. A hidden one (k8sAgentSettingRead)
// leaves it unknown, unless the other one, shown, already rules it out.
func (p k8sPod) k8sOffersNitro() (offers, known bool) {
	s := runtimeoffer.FromEnv(p.k8sAgentSetting)
	_, switchShown := p.k8sAgentSettingRead(runtimeoffer.EnvEnableFirecracker)
	_, backendShown := p.k8sAgentSettingRead(runtimeoffer.EnvFirecrackerBackend)
	switch {
	case switchShown && !s.Firecracker, backendShown && s.FirecrackerBackend != runtimeoffer.BackendNitro:
		return false, true
	case !switchShown || !backendShown:
		return false, false
	}
	runtimes, _ := s.Runtimes()
	return slices.Contains(runtimes, models.RuntimeFirecrackerNitro), true
}

// k8sHiddenPools is the note a sealed skip gets when some pools' settings
// are hidden: one of them may be a plain Nitro pool the probe missed.
func k8sHiddenPools(pools []string) string {
	if len(pools) == 1 {
		return "the settings of worker pool " + pools[0] + " are hidden (from a Secret or a ConfigMap), so it may be untested"
	}
	return "the settings of worker pools " + strings.Join(pools, ", ") + " are hidden (from a Secret or a ConfigMap), so they may be untested"
}

// k8sPoolNames names pools in a sentence: "worker pool a runs", or
// "worker pools a, b run" (verb is the singular).
func k8sPoolNames(pools []string, verb string) string {
	if len(pools) == 1 {
		return "worker pool " + pools[0] + " " + verb
	}
	return "worker pools " + strings.Join(pools, ", ") + " " + strings.TrimSuffix(verb, "s")
}

// k8sConfidentialPoolsSkip is the probe rule's detail for a runtime that
// only confidential pools run, and verify skips before any create.
func k8sConfidentialPoolsSkip(pools []string, rt string) string {
	whose := "this pool's"
	if len(pools) > 1 {
		whose = "these pools'"
	}
	return fmt.Sprintf("%s only confidential %s sandboxes, which take only creates with confidential set, and the probe is a plain create, so verify does not test %s walls from one (read from the workers' settings; no probe sandbox was made)",
		k8sPoolNames(pools, "runs"), rt, whose)
}

// k8sSealedLanding is the probe rule's detail when a server on an older
// build put the probe on a sealed pool while pools in direct mode offer
// the runtime too: nothing was tested, and the direct pools' walls, which
// a probe could test, went untested. A failure, not a skip: a run of
// verify again may land elsewhere.
func k8sSealedLanding(err error, direct []string, rt string) string {
	return fmt.Sprintf("%s; but %s %s sandboxes a probe can run in, and their walls went untested: run verify again, as each create may land on another worker",
		err.Error(), k8sPoolNames(direct, "runs"), rt)
}

// k8sDirectUntested is the probe rule's detail when the server found no
// node in direct mode (errK8sProbeConfidentialOnly) while the workers'
// settings show pools in direct mode: those pools took no sandbox, so
// their walls went untested. A failure: their workers may be down,
// drained or full, which a skip would hide.
func k8sDirectUntested(err error, direct []string, rt string) string {
	whose := "its"
	if len(direct) > 1 {
		whose = "their"
	}
	return fmt.Sprintf("%s; but by the workers' settings %s %s in direct mode, and %s walls went untested: check that those workers are up and take sandboxes",
		err.Error(), k8sPoolNames(direct, "runs"), rt, whose)
}

// k8sConfidentialNitro reports a worker whose Firecracker VMs are all
// confidential guests, by sandboxd's own rule: the Nitro backend in
// confidential mode (config Config.FirecrackerConfidential). Its profile
// does not matter here: sealed or open, such a worker takes only creates
// with confidential set, never the probe's plain one. known is false when
// a setting that decides it is not in the pod spec: verify then does not
// guess, and the probe's own answer decides.
func (p k8sPod) k8sConfidentialNitro() (conf, known bool) {
	if _, ok := p.k8sAgentSettingRead(runtimeoffer.EnvFirecrackerBackend); !ok {
		return false, false
	}
	if runtimeoffer.FromEnv(p.k8sAgentSetting).FirecrackerBackend != runtimeoffer.BackendNitro {
		return false, true
	}
	mode, ok := p.k8sAgentSettingRead(runtimeoffer.EnvNitroMode)
	if !ok {
		return false, false
	}
	return strings.EqualFold(strings.TrimSpace(mode), runtimeoffer.NitroModeConfidential), true
}

// k8sConfidentialOnlyRefusal is the probe's create error when the server
// sent it to no worker because none runs the runtime in direct mode
// (models.NitroDirectUnavailableError: placement_unsatisfiable, with the
// phrase models.NitroConfidentialOnly): errK8sProbeConfidentialOnly. Any
// other error is nil, and the caller reads it on.
func k8sConfidentialOnlyRefusal(err error) error {
	if e := agenttools.Classify(err); e == nil || e.Code != models.ErrorCodePlacementUnsatisfiable || !strings.Contains(e.Message, models.NitroConfidentialOnly) {
		return nil
	}
	return fmt.Errorf("%w (the server refused the create: %s)", errK8sProbeConfidentialOnly, models.ErrorCodePlacementUnsatisfiable)
}

// k8sProbeMoot says why a probe of runtime rt that failed with err proves
// nothing about the walls, or "" when err is a real failure (or none). The
// probe rules skip such a runtime and go on to the next one:
//   - the install's create policy runs no such sandbox (the bank preset
//     allows gVisor only), so its walls are moot, not broken. The refusal
//     has the code create_policy_denied, which every rule shares, so its
//     rule is read from the text;
//   - the pool that took it runs only sealed confidential sandboxes
//     (errK8sProbeSealed), so no probe can run there.
func k8sProbeMoot(rt string, err error) string {
	switch {
	case err == nil:
		return ""
	case strings.Contains(err.Error(), `policy rule "runtimes"`):
		return "the create policy allows no " + rt + " sandbox: " + err.Error()
	case errors.Is(err, errK8sProbeSealed), errors.Is(err, errK8sProbeConfidentialOnly):
		return err.Error()
	}
	return ""
}

// k8sSealedRefusal is the probe's create error as the probe rules read it.
// A node whose confidential guests get their disk key from the customer's
// KMS key makes every Firecracker sandbox confidential, and refuses one
// without the sandbox's own AWS role: 409 confidential_refused, its
// message ending in models.ConfidentialNeedsAWSRole, the phrase the node
// puts there for clients. verify has no role to give. A role would not
// help when every confidential node runs the sealed profile (GET
// /v1/confidential): the sandbox would be sealed and take no command. Then
// the error is errK8sProbeSealed. Anything else is err as it came, and
// fails the rule: another confidential refusal (an operator's setting may
// be wrong), a message cut short before the phrase (the API sends this
// code's message whole today), or a failed read of the profiles.
func k8sSealedRefusal(ctx context.Context, client *microvm.Client, err error) error {
	if e := agenttools.Classify(err); e.Code != agenttools.CodeConfidentialRefused || !strings.Contains(e.Message, models.ConfidentialNeedsAWSRole) {
		return err
	}
	info, infoErr := client.ConfidentialInfo(ctx)
	if infoErr != nil || !slices.Equal(info.Profiles, []string{confidential.ProfileSealed}) {
		return err
	}
	return fmt.Errorf("%w (the server refused the create: %s)", errK8sProbeSealed, agenttools.CodeConfidentialRefused)
}

// k8sSealed reports a sandbox whose guest runs the sealed profile, which
// refuses exec (403). A node without KMS makes one when its
// SB_FIRECRACKER_NITRO_PROFILE is sealed; a node with KMS refuses the
// probe's create before that (k8sSealedRefusal).
func k8sSealed(sb *microvm.Sandbox) bool {
	return sb.Confidential != nil && sb.Confidential.Profile == confidential.ProfileSealed
}

// cosignFailure is a failed `cosign verify`: its last line, and a hint when
// the cosign here is too old for the release's signatures. The release signs
// with cosign v3, in its newer bundle format, which cosign v2 cannot find:
// it reports "no signatures found" for an image that is signed.
func cosignFailure(err error, out []byte) error {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	last := lines[len(lines)-1]
	if strings.Contains(string(out), "no signatures found") {
		last += " (the release signs with cosign v3; check with cosign v3 or later)"
	}
	return fmt.Errorf("%v: %s", err, last)
}

// k8sExit ends the process after a second Ctrl-C; tests replace it.
var k8sExit = os.Exit

// k8sCleanupBound is how long a probe sandbox's create may still run after
// Ctrl-C, and how long its delete may take. A var so tests can shorten it.
var k8sCleanupBound = 2 * time.Minute

// k8sLetFinish is ctx for a probe sandbox's create. Ctrl-C (ctx's end)
// does not cut the create short at once, only k8sCleanupBound later: a
// create cut short may still make the sandbox on the server, and verify
// would then never learn its ID, nor delete it.
func k8sLetFinish(ctx context.Context) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancel(context.WithoutCancel(ctx))
	bound := k8sCleanupBound
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(bound, cancel) })
	return c, func() { stop(); cancel() }
}

// k8sProbeIdleLimit is each probe sandbox's idle-destroy timer: the
// server's own backstop for what verify cannot delete itself (a second
// Ctrl-C, a killed process, a laptop gone to sleep, a create that finishes
// after verify looked for it). A probe runs for seconds, so it never fires
// while verify uses one. The MCP server's idle stop is the same length
// (agenttools.DefaultMCPLifecycle).
const k8sProbeIdleLimit = 30 * time.Minute

// k8sCreateLeft sorts a failed probe create by what the server may hold.
// made: it may have made the sandbox, so verify looks the name up. running:
// the create may still be under way, so after Ctrl-C a name not found yet
// may still appear. A lookup is one read, so any doubt counts as made.
//
// Only a 4xx says nothing was made, with three exceptions. Our handler and
// any proxy answer a 4xx before the create runs. The SDK re-sends a create
// after a 503 or 429, and a re-send that meets a sandbox an earlier try
// made gets a name clash (409) or a full team quota (429). The three
// exceptions:
//   - 429: the answer is given before any work (admission, a team quota, a
//     proxy's rate limit), so nothing is still running from it. But it can
//     be the last answer after an earlier try made the sandbox, as above.
//   - 408: a proxy's request timeout (Envoy's, for one) answers it when no
//     reply came, while the request may already be upstream.
//   - 409 with no machine code: a name clash ("sandbox name already in
//     use"). Verify's names are fresh and random, so only an earlier try of
//     this same create can hold one. GetOrCreate looks the name up after a
//     409 and returns the 409 when that lookup misses or fails, so the
//     sandbox may exist, or still be on its way. A 409 that carries a code
//     (a placement rule, a confidential refusal) is a refusal.
//
// Every 5xx counts as made and running, 503 included: an ingress, a
// Service with no endpoints or Caddy can answer it, and a create forwarded
// to a peer whose reply was lost is answered 503 though the peer made the
// sandbox. So does a broken connection, or a create cut short.
func k8sCreateLeft(err error) (made, running bool) {
	var apiErr *microvm.APIError
	if !errors.As(err, &apiErr) {
		return true, true
	}
	switch code := apiErr.StatusCode; {
	case code == http.StatusTooManyRequests:
		return true, false
	case code == http.StatusRequestTimeout:
		return true, true
	case code == http.StatusConflict && apiErr.Code == "":
		return true, true
	case code >= 400 && code < 500:
		return false, false
	}
	return true, true
}

// k8sDropByName deletes the probe sandbox called name whose create failed
// in a way that may have made it, if the server did, and says so when it
// cannot. When the server has not made it: if verify stopped (Ctrl-C) while
// the create may still be under way (mayFinish), it may finish once verify
// is gone, so it is kept as one that may still appear and a warning names
// it; otherwise it is dropped with no word, and the idle timer
// (k8sProbeIdleLimit) deletes one that shows up later.
func k8sDropByName(ctx context.Context, a *app, client *microvm.Client, probes *k8sProbeSet, name string, mayFinish bool) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k8sCleanupBound)
	defer cancel()
	sb, err := client.GetByName(dctx, name)
	switch {
	case err == nil:
		if err = client.Destroy(dctx, sb.ID); err == nil {
			probes.drop(name)
			return
		}
	case errors.Is(err, microvm.ErrNotFound):
		if !mayFinish {
			probes.drop(name)
			return
		}
		probes.mayAppear(name)
		probes.warn(a, "aerolvm: warning: the probe sandbox %s was not made before verify stopped, but its create may still finish; if it shows up, delete it with: aerolvm destroy %s", name, name)
		return
	}
	probes.warn(a, "aerolvm: warning: the probe sandbox %s may be left (%v); delete it with: aerolvm destroy %s", name, err, name)
}

// k8sHoldFor is the real k8sEnv.hold: a create through the API the CLI is
// logged in to, with the same name form and tags as any CLI create, and an
// idle-destroy timer (k8sProbeIdleLimit). The name is chosen here, before
// the create, and kept in probes until the sandbox is deleted, so a create
// whose answer was lost, or that was cut short after Ctrl-C, can still be
// found by it (k8sDropByName), and whatever is left can be named.
func k8sHoldFor(a *app, c *commonFlags, probes *k8sProbeSet) func(ctx context.Context, image, runtime, zone string) (*k8sHeld, error) {
	return func(ctx context.Context, image, runtime, zone string) (*k8sHeld, error) {
		// Nothing new is made once Ctrl-C has stopped the run.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tools, err := a.tools(ctx, c)
		if err != nil {
			return nil, err
		}
		name, err := agenttools.NewName()
		if err != nil {
			return nil, err
		}
		spec := agenttools.CreateSpec{Name: name, Image: image, Runtime: runtime,
			Lifecycle: &models.Lifecycle{DestroyIfIdleFor: k8sProbeIdleLimit}}
		if zone != "" {
			spec.Placement = &models.PlacementRule{Zone: zone}
		}
		probes.add(name)
		createCtx, done := k8sLetFinish(ctx)
		res, err := tools.GetOrCreate(createCtx, spec)
		done()
		if err != nil {
			// The server may have made it before the error: a lost answer,
			// or a create that outlasted k8sCleanupBound after Ctrl-C (and
			// may still be under way).
			if made, running := k8sCreateLeft(err); made {
				k8sDropByName(ctx, a, tools.Client(), probes, name, running && ctx.Err() != nil)
			} else {
				probes.drop(name)
			}
			if moot := k8sConfidentialOnlyRefusal(err); moot != nil {
				return nil, moot
			}
			return nil, k8sSealedRefusal(ctx, tools.Client(), err)
		}
		sb := res.Sandbox
		var once sync.Once
		h := &k8sHeld{pod: sb.ContainerID}
		h.release = func() {
			once.Do(func() {
				dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k8sCleanupBound)
				defer cancel()
				if err := tools.Client().Destroy(dctx, sb.ID); err != nil {
					probes.warn(a, "aerolvm: warning: the probe sandbox %s (%s) was not deleted: %v; delete it with: aerolvm destroy %s", name, sb.ID, err, name)
					return
				}
				probes.drop(name)
			})
		}
		h.run = func(ctx context.Context, command string) (string, error) {
			out, err := tools.Exec(ctx, sb, agenttools.ExecRequest{Command: command})
			if err != nil {
				return "", err
			}
			return out.Stdout, nil
		}
		switch {
		case ctx.Err() != nil:
			// Ctrl-C came while the create ran.
			h.release()
			return nil, ctx.Err()
		case k8sSealed(sb):
			// A current server never puts this plain create on a
			// confidential node. An older one may: only a --probe-image
			// named by its digest gets here there, as its driver refuses
			// any other image (internal/runtime/firecracker
			// checkConfidentialCreate).
			h.release()
			return nil, errK8sProbeSealed
		}
		return h, nil
	}
}

// kubectlRunner runs the kubectl on this machine with the caller's own
// kubeconfig, against kubeContext when it is not empty. A failed run's
// error carries kubectl's stderr; `support bundle` keeps that out of a
// bundle unless asked (support.go).
func kubectlRunner(kubeContext string) func(ctx context.Context, args ...string) ([]byte, error) {
	return func(ctx context.Context, args ...string) ([]byte, error) {
		return kubectlRun(ctx, kubeContext, nil, args)
	}
}

// kubectlInRunner is kubectlRunner with stdin, for kubectl create -f -.
func kubectlInRunner(kubeContext string) func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		return kubectlRun(ctx, kubeContext, stdin, args)
	}
}

func kubectlRun(ctx context.Context, kubeContext string, stdin []byte, args []string) ([]byte, error) {
	if kubeContext != "" {
		args = append([]string{"--context", kubeContext}, args...)
	}
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		stderr := strings.TrimSpace(string(ee.Stderr))
		return nil, &kubectlError{msg: fmt.Sprintf("kubectl %s: %s", strings.Join(args, " "), stderr), stdout: out, code: ee.ExitCode(), stderr: stderr}
	}
	return out, err
}

// kubectlError is a kubectl run that exited with an error, and what it
// printed on stdout all the same: kubectl api-resources lists every kind
// it could read and fails for the API groups it could not
// (k8sPartialKinds). Its text is the one callers have always read.
type kubectlError struct {
	msg    string
	stdout []byte
	// code is kubectl's exit status, and stderr what it printed there. A
	// caller that must not show kubectl's own words (the root's key went
	// in on stdin: k8sKubectlReason) names the failure by the class on
	// stderr's first line, or by this code.
	code   int
	stderr string
}

func (e *kubectlError) Error() string { return e.msg }

// k8sEnvFor builds the real environment; tests replace it.
var k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
	probes := &k8sProbeSet{}
	hold := k8sHoldFor(a, c, probes)
	return k8sEnv{
		hold:       hold,
		probes:     probes,
		servedCert: edgedns.ServedCert,
		kubectl:    kubectlRunner(kubeContext),
		kubectlIn:  kubectlInRunner(kubeContext),
		helm:       helmRunner,
		fetch:      k8sFetch,
		cosign: func(ctx context.Context, image string) error {
			cmd := exec.CommandContext(ctx, "cosign", "verify", image,
				"--certificate-identity-regexp", k8sSignerIdentity,
				"--certificate-oidc-issuer", k8sSignerIssuer)
			if out, err := cmd.CombinedOutput(); err != nil {
				return cosignFailure(err, out)
			}
			return nil
		},
		probe: func(ctx context.Context, image, runtime, command string) (string, error) {
			h, err := hold(ctx, image, runtime, "")
			if err != nil {
				return "", err
			}
			defer h.release()
			return h.run(ctx, command)
		},
		cosignDigest: func(ctx context.Context, image string) (string, error) {
			cmd := exec.CommandContext(ctx, "cosign", "verify", image,
				"--certificate-identity-regexp", k8sSignerIdentity,
				"--certificate-oidc-issuer", k8sSignerIssuer,
				"--output", "json")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				return "", cosignFailure(err, stderr.Bytes())
			}
			return k8sCosignDigest(stdout.Bytes())
		},
		sealedProbe: func(ctx context.Context, spec k8sSealedSpec) (k8sSealedRun, error) {
			tools, err := a.tools(ctx, c)
			if err != nil {
				return k8sSealedRun{}, err
			}
			return k8sRunSealedProbe(ctx, a, tools.Client(), probes, spec)
		},
		// The aws CLI reads the caller's own credentials (environment,
		// profile, SSO) as it always does; verify neither asks for nor keeps
		// them.
		aws: func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "aws", args...)
			// The output is read here, not by a person: no pager.
			cmd.Env = append(os.Environ(), "AWS_PAGER=")
			out, err := cmd.Output()
			var ee *exec.ExitError
			switch {
			case errors.Is(err, exec.ErrNotFound):
				return nil, errK8sNoAWSCLI
			case errors.As(err, &ee):
				return nil, awsFailure(ee.ExitCode(), ee.Stderr)
			}
			return out, err
		},
	}
}

func runK8s(ctx context.Context, a *app, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "preflight":
			return runK8sPreflight(ctx, a, args[1:])
		case "install":
			return runK8sInstall(ctx, a, args[1:])
		case "uninstall":
			return runK8sUninstall(ctx, a, args[1:])
		case "root":
			return runK8sRoot(ctx, a, args[1:])
		}
	}
	if len(args) == 0 || args[0] != "verify" {
		_, c := a.newFlagSet("k8s")
		return a.usageError(c, "k8s", "expected: aerolvm k8s verify, aerolvm k8s preflight, aerolvm k8s install, aerolvm k8s uninstall or aerolvm k8s root renew")
	}
	fs, c := a.newFlagSet("k8s verify")
	var o k8sVerifyOptions
	var kubeContext, runtimes string
	fs.StringVar(&o.namespace, "namespace", "aerolvm", "")
	fs.StringVar(&o.workerNamespace, "worker-namespace", "", "")
	fs.StringVar(&o.release, "release", "aerolvm", "")
	fs.StringVar(&o.cluster, "cluster", "", "")
	fs.StringVar(&kubeContext, "kube-context", "", "")
	fs.StringVar(&o.probeImage, "probe-image", "alpine:3.20", "")
	fs.StringVar(&runtimes, "probe-runtimes", "", "")
	fs.BoolVar(&o.noProbes, "no-probes", false, "")
	fs.BoolVar(&o.skipSignatures, "skip-signatures", false, "")
	fs.BoolVar(&o.sealedProbe, "sealed-probe", false, "")
	fs.StringVar(&o.sealedProbeImage, "sealed-probe-image", "", "")
	fs.StringVar(&o.sealedProbeControl, "sealed-probe-control", "", "")
	fs.StringVar(&o.sealedProbeRoleTag, "role-tag", "", "")
	fs.StringVar(&o.sealedProbeRoleARN, "aws-role-arn", "", "")
	fs.StringVar(&o.sealedProbeRegistryAuthFile, "sealed-probe-registry-auth-file", "", "")
	var dnsServers string
	fs.StringVar(&dnsServers, "dns-server", "", "")
	pos, _, err := parseArgs(fs, args[1:])
	if err != nil {
		return a.flagError(c, "k8s", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "k8s", "unexpected argument %q", pos[0])
	}
	if o.dnsServers, err = k8sDNSServers(dnsServers); err != nil {
		return a.usageError(c, "k8s", "--dns-server: %v", err)
	}
	if msg := k8sSealedFlagsError(o); msg != "" {
		return a.usageError(c, "k8s", "%s", msg)
	}
	o.probeRuntimesSet = runtimes != ""
	if msg := k8sNoProbesError(o); msg != "" {
		return a.usageError(c, "k8s", "%s", msg)
	}
	if !o.probeRuntimesSet {
		runtimes = "docker,gvisor"
	}
	for _, rt := range strings.Split(runtimes, ",") {
		if rt = strings.TrimSpace(rt); rt != "" {
			o.probeRuntimes = append(o.probeRuntimes, rt)
		}
	}
	// Ctrl-C stops the run through ctx, so each probe sandbox's deferred
	// delete still runs; the default signal action would end the process
	// with the sandboxes still there. A second Ctrl-C stops at once, and
	// names the probe sandboxes that may be left.
	env := k8sEnvFor(a, c, kubeContext)
	// The "stopping" note prints as Ctrl-C comes, from ctx's AfterFunc.
	// Every later note waits for it (noted): each probe sandbox warning
	// (k8sProbeSet.warn), the final note and the second Ctrl-C's note. So
	// the notes keep their order.
	noted := make(chan struct{})
	ctx = withSecondInterrupt(ctx, func(sig os.Signal) {
		<-noted
		a.note("aerolvm: k8s verify stopped at once (%v); %s", sig, k8sLeftNote(env.probes))
		k8sExit(signalExit(sig))
	})
	ctx, received, stop := a.notifySignals(ctx)
	defer stop()
	if env.probes != nil {
		// A signal cancels ctx right after received() reports it, so the
		// AfterFunc below runs and noted closes. With no signal, a warning
		// waits for nothing.
		env.probes.settled = func() {
			if received() != nil {
				<-noted
			}
		}
	}
	// The note counts the probe sandboxes left. A probe gone after Ctrl-C
	// waits for this note before it leaves the set (k8sProbeSet.drop), so
	// the count is the one at Ctrl-C however late this goroutine starts.
	stopping := context.AfterFunc(ctx, func() {
		defer close(noted)
		sig := received()
		if k8sStoppingNoteHook != nil {
			k8sStoppingNoteHook()
		}
		switch n := len(env.probes.left()); {
		case sig == nil:
		case n == 0:
			a.note("aerolvm: stopping (%v)", sig)
		default:
			a.note("aerolvm: stopping (%v): deleting %d probe sandbox(es); press Ctrl-C again to stop at once and leave them", sig, n)
		}
	})
	defer stopping()
	checks := k8sVerify(ctx, env, o)
	if sig := received(); sig != nil {
		// A signal cancels ctx right after received() reports it, so the
		// AfterFunc runs and noted closes.
		<-noted
		// The checks after it ran on a stopped context: none is a result.
		a.note("aerolvm: k8s verify stopped (%v) before it finished; %s", sig, k8sLeftNote(env.probes))
		return signalExit(sig)
	}
	failed := 0
	for _, ch := range checks {
		switch ch.Result {
		case k8sFail:
			failed++
		case k8sSkip:
			// A skip passes the run, so say it where a person or a CI log
			// will see it, apart from the table.
			a.note("aerolvm: warning: not checked: %s: %s", ch.Name, ch.Detail)
		case k8sWarn:
			a.note("aerolvm: warning: %s: %s", ch.Name, ch.Detail)
		}
	}
	if c.json {
		a.printJSON(map[string]any{"ok": failed == 0, "checks": checks})
	} else {
		rows := make([][]string, 0, len(checks))
		for _, ch := range checks {
			rows = append(rows, []string{strings.ToUpper(ch.Result), ch.Name, ch.Detail})
		}
		table(a.stdout, "RESULT\tCHECK\tDETAIL", rows)
	}
	if failed > 0 {
		a.note("aerolvm: %d check(s) failed", failed)
		return exitError
	}
	return exitOK
}

const k8sHelp = `Check a Kubernetes cluster before you install AerolVM in it, install a
managed cell, and check an install against its security rules.

Usage: aerolvm k8s preflight [-f values.yaml ...] [--chart <ref>] [--version <v>]
                             [--namespace aerolvm] [--release aerolvm]
                             [--kube-context <name>] [--root-ca <file>]
                             [--no-probes] [--probe-timeout 3m]
                             [--accept-unenforced-network-policy] [--json]
       aerolvm k8s preflight --cleanup [--kube-context <name>]

preflight renders the chart with your values, as helm install would, and
checks the cluster for what it needs. Pass the same -f files you will
install with. It needs helm and kubectl. --chart is
oci://ghcr.io/aerol-ai/charts/aerolvm by default, and --version the newest.

In cluster mode it also runs probe pods, in a namespace of their own
(aerolvm-preflight-<random>, labelled aerolvm.io/preflight=true) that it
deletes at the end, on Ctrl-C too. A second Ctrl-C stops at once and
names the namespace. --cleanup deletes any a killed run left: every
namespace with that label, so a preflight still running elsewhere loses
its probes. --no-probes leaves them out: preflight then only reads. Each
probe runs the chart's aerolvm image on the nodes the chart puts its part
on. No probe pod is privileged: each runs as a non-root user with every
capability dropped, as the chart's own preflight container does.

The probes need these rights: create and delete namespaces; create
configmaps, networkpolicies and pods in the probe namespace, and get and
list its pods, their logs (pods/log) and its serviceaccounts; in the
NetworkPolicy probe's target namespace (the probe namespace's name with
-target), create services, networkpolicies and pods, get services and
serviceaccounts, and list pods and endpointslices; and create pods in the
worker namespace (a server-side dry run, which makes nothing).

Checks, and exits 1 if any fails:
  - Kubernetes is 1.30 or later;
  - the chart renders: a guard in the chart that refuses your values fails
    here with its own message. It runs the chart's checks of the API the
    cluster serves too;
  - in cluster mode, cert-manager serves its API and its webhook has a
    ready endpoint;
  - in pod mode, each RuntimeClass podMode.runtimeClasses names exists;
  - on a remote cell, the Secrets the values name exist with their keys:
    the enrollment credential, the CA bundle, and the data ring's wrapped
    key and key store settings (which must hold no credential). On a cell
    that Aerol manages, the one-time enrollment token in place of the
    credential (by key name; its value is never read), and the chain in
    dataPlaneCASecret: your data-plane CA first, on rolePins.dataPlane,
    your root last, and no CA in it with name limits;
  - the edge certificate's issuer is Ready, the acme-dns login Secret has
    its keys, or the certificate you bring covers <domain> and *.<domain>
    for 14 days or more (it warns under 30);
  - cluster.externalCA's issuer is Ready, and no CA in its chain carries
    name limits (a node:<id> name fails under any of them). For a
    cert-manager CA issuer it reads tls.crt and ca.crt of its Secret,
    never tls.key; a ClusterIssuer's Secret is in cert-manager's cluster
    resource namespace (its controller's --cluster-resource-namespace,
    $(VAR) expanded as the kubelet does, or kube-system). A chain it
    cannot read warns;
  - the issuer that signs the orchestrator's sub-CA (subCAIssuerRef) can
    sign a CA under your root that keeps the request's extended key usage. It
    warns when the sub-CA gets no path length 0 (cert-manager's CA issuer
    drops it), unless --root-ca gives the certificate of the CA that signs
    the sub-CA (your root, or the intermediate the issuer signs with), with
    path length 1. It fails when subCAIssuerRef is the data plane's issuer,
    or signs with its CA (the same Secret, or a CA with the same key), and
    when a CA in its chain or --root-ca carries name limits. A row that
    could not check those name limits (a chain it cannot read, or an issuer
    that is not a CA issuer and no --root-ca) warns, never passes. It
    never asks the issuer to sign. It also warns unless only
    the operator's ServiceAccount can have a CA request to that issuer
    approved (cert-manager's own approval off, approver-policy on);
  - the servers' StorageClass exists, and warns unless it binds
    WaitForFirstConsumer.
  - the probes: the nodes pull the image and take the pods; the gateways
    reach the link endpoints and the join URL, and each worker pool the
    join URL (DNS, TCP and TLS); the operator reaches the API URL, its
    certificate checked against caBundleSecret or the system roots, and,
    on a cell that Aerol manages, the enrollment URL against the system
    roots. With an enrollment token and no caBundleSecret, an API URL
    certificate from a root the system roots lack only warns, as the trade
    brings the CA bundle; a wrong name or a date out of range still fails;
    each
    worker pool's machines pass the worker's own preflight and offer the
    pool's runtimes; the worker namespace admits the privileged worker
    pod (a dry run); in pod mode, a pod runs in each RuntimeClass. Before
    the install the cell cannot be checked against its CA, so a cell
    whose issuer is not AerolVM's, or matches the API URL's, warns that a
    device may be ending TLS: the AerolVM name is a hint, not a trust
    check.
  - in default mode, the network plugin enforces NetworkPolicy: two
    probe pods, on one node of the first worker pool, dial a listener the
    probe runs in a second namespace, on a random high port, once it
    takes connections: one under a deny-all egress policy, which must not
    get through, and one allowed out, which must. Each tries every 5
    seconds for a minute. The shut pod stops once two tries in a row are
    held back, and fails the row only if its last try still connects; if
    the listener did not stay up the whole time, nothing is proven. The
    chart's NetworkPolicies around the workers and the gateways need
    it. It fails on the Amazon VPC CNI on its defaults, flannel on its
    own, and k3s with --disable-network-policy and no other enforcer, or
    warns with --accept-unenforced-network-policy. With --no-probes it is
    skipped. It adds about a minute to preflight, and the time the
    listener takes to start (up to --probe-timeout), so preflight can
    take about twice --probe-timeout before it gives up.
INFO rows say what pod mode leaves out and what is not there yet.

Usage: aerolvm k8s install --managed --kube-context <name>
                           --api-url <url> --join-url <url> --endpoints <host:port,...>
                           --enroll-url <url> --enrollment-token-file <file|->
                           --key-store vault|openbao|awskms [key store flags]
                           [-f values.yaml ...] [--chart <ref>] [--chart-version <v>]
                           [--namespace aerolvm-system] [--worker-namespace aerolvm-workers]
                           [--release aerolvm] [--cluster <name>] [--cell-name <name>]
                           [--ca new | --ca existing --data-plane-issuer <Kind/name>
                            --root-issuer <Kind/name> --ca-chain-file <pem>]
                           [--domain <name> --acme-dns-host <host>]
                           [--gateway-service clusterip|nodeport|loadbalancer]
                           [--zones a,b,c] [--label-zone <zone> [--label-zone-nodes k=v]]
                           [--worker-nodes k=v] [--approve-node-setup]
                           [--adopt-namespace] [--allow-shared-nodes]
                           [--worker-cpu <n>] [--worker-memory <size>] [--worker-headroom 20]
                           [--worker-min-cpu 2] [--worker-min-memory 4Gi]
                           [--vault-ca-file <pem>] [--identity-file <file>]
                           [--cert-manager-manifest <file>] [--config <file>]
                           [--enroll-timeout 30m] [--edge-timeout 10m]
                           [--no-preflight] [--no-probes] [--no-verify] [--dry-run]
                           [--accept-unenforced-network-policy]
       aerolvm k8s uninstall --managed --kube-context <name> [--namespace aerolvm-system]
                             [--worker-namespace <ns>] [--release aerolvm]
                             [--cluster <name>] [--force-sandboxes] [--force-cert-manager]
                             [--node-check-image <image>]
                             [--timeout 10m] [--dry-run]
       aerolvm k8s root renew --kube-context <name> [--namespace aerolvm-system]
                              [--release aerolvm] [--dry-run]

install puts a managed cell (a remote cell that Aerol runs the orchestrator
for) on any Kubernetes 1.30 or later: k3s, kubeadm, AKS, GKE or EKS. The
EKS stack runs this same command. It needs kubectl and helm, and the chart
of v0.8.1 or later (the chart's release counts, not this CLI's). Each step
is safe to run again; a re-run goes on from where a run stopped:
  - cert-manager: uses the one in the cluster (v1.15 or later), or installs
    the pinned one with its own approval of requests off;
  - approver-policy: uses the one in the cluster, or installs the pinned
    one, which may approve only for the cell's issuers; then the cell's
    approval policies;
  - the cell's root and data-plane CAs (--ca new), approved once; or your
    issuers (--ca existing) and their chain, from --ca-chain-file;
  - the chain Secret, and rolePins.dataPlane from the data-plane CA's key;
  - the key store's settings, and with Vault or OpenBao its token in a
    Secret of its own (--vault-addr, --vault-key, --vault-transit-mount,
    --vault-namespace, --vault-token-file; --vault-ca-file when the
    server's certificate is from a private CA, which goes in a Secret of
    its own and which every pod of the cell trusts). AWS KMS needs --kms-key-arn,
    --aws-region and --kms-role-arn, the IAM role (IRSA) the gateways and
    workers use: no AWS key goes in the cluster;
  - the enrollment token in a Secret, until the cell has linked;
  - the identity file (--identity-file, or identity.file in your values,
    not both): the issuers your people sign in with and their roles. It
    goes in the values, and is refused without an https issuer and an
    admin binding. Without one it warns: nobody can sign in to the cell,
    and no gateway will make its first API token;
  - the values (your -f files first, the install's last), k8s preflight on
    them, then helm upgrade --install; a network plugin that does not
    enforce NetworkPolicy stops it, unless --accept-unenforced-network-policy,
    which the install record notes;
  - the data ring, once, wrapped by the key store in a pod: the plain ring
    never leaves it;
  - waits for the cell to link (condition Enrolled), deletes the spent
    token, waits for the edge certificate with --domain, and runs
    k8s verify --no-probes.
Secrets come from files or stdin only, never from a flag's value: it
refuses --enrollment-token and --vault-token. It refuses the lab
switches (insecureAPI, insecureDataRing, insecureNoRolePins), pkcs11, a
key store other than the one the cell's ring is wrapped with, and a chart
older than v0.8.1. Without --label-zone it labels no node: the operator
pins every server, gateway and worker to its node's
topology.kubernetes.io/zone, and --label-zone labels the nodes that have
none (--label-zone-nodes picks them). With no
cluster.workerPools in your values it needs --worker-nodes: nodes kept
for AerolVM, as a worker pod takes its whole node at a high priority. It
makes one pool of them, sized by what the tightest offers after its
DaemonSets, and tolerates their taints whose key is the selector's
(aerolvm.io/pool=workers:NoSchedule). It refuses nodes that run other
workloads (DaemonSets aside) unless --allow-shared-nodes; then a worker
takes only what the pods there leave, less --worker-headroom per cent of
the node and what the cell's gateways and operator ask for. --worker-cpu
and --worker-memory set the size, which must fit. The first run's size
is recorded and kept by later runs, so the workers do not restart. It
prints each node's worker size, and refuses one under --worker-min-cpu
or --worker-min-memory. It takes no system namespace
(kube-*, default, cert-manager), and a namespace that is there and runs
others' pods only with --adopt-namespace. It refuses cert-manager or
approver-policy CRDs with no controller it can find. It approves the
new CAs' first requests once, only those cert-manager made for them,
and never on a later run: a renewal waits for a person (cmctl approve).
--approve-node-setup runs a privileged DaemonSet that loads br_netfilter,
now and at boot, on the --worker-nodes nodes (on every node when your
values bring their own worker pools). The gateways' Service is ClusterIP
unless --gateway-service or your values say otherwise. --dry-run reads the
cluster and prints every change instead, with each Secret by name only.
It records what it made in ConfigMap kube-system/aerolvm-install.<namespace>.<release>.
Exit status: 0 when linked, 3 when the cell has not linked by the end of
--enroll-timeout, or its edge certificate is not ready by the end of
--edge-timeout (run it again to keep waiting), 1 on a failure.

uninstall takes off what install put on: the AerolCluster (while the
operator still runs), the release, the namespaces the install made
when nothing in them is someone else's (else, and in one it found,
AerolVM's objects only), the chart's cluster-wide objects
and CRDs (unless another cell uses them), the CAs it made, and the
approval policies. cert-manager, approver-policy and zone labels go only
when install's record says it put them there; one that was there before
stays. It takes the AerolCluster's name and the worker namespace from
install's record (else the release's values, else aerolvm and
aerolvm-workers); --cluster and --worker-namespace must match the
record. Before it changes anything, it refuses while an APIService is
unavailable, and names its API group: no namespace can finish deleting
until it is back. It refuses while sandboxes run, and when the cert-manager or
approver-policy it would remove holds objects it did not make (they go
with its CRDs). --force-sandboxes and --force-cert-manager each let one
through. Then a
DaemonSet looks on every node for firewall chains, nft tables, folders and
mounts named aerol*, and it lists anything named aerol* left in the API. It
prints "nothing named aerol* left" and exits 0, or names what is left and
exits 1. --dry-run prints each delete instead.

install makes a new cell's root CA on this machine, with path length 1,
and writes it to Secret aerolvm-root-ca in cert-manager's namespace
(create only). A root cert-manager made for an older install stays.
root renew renews the root on its own key: a root the install made is
re-signed here for 10 more years; one cert-manager made is issued again
by cert-manager, on the same key. Then it has cert-manager issue the
data-plane CA again under the renewed root and waits for it, so new
gateway and worker certificates carry the renewed root, updates the
chain Secret aerolvm-data-plane-ca-chain, and notes the renewal on the
install record. Each step looks first: run it again after any stop.
--dry-run reads the certificate only, prints when it expires, and says
to renew when less than 2 years are left.

Usage: aerolvm k8s verify [--namespace aerolvm] [--worker-namespace <ns>]
                          [--release aerolvm] [--cluster <name>]
                          [--kube-context <name>] [--skip-signatures]
                          [--probe-image alpine:3.20] [--probe-runtimes docker,gvisor]
                          [--no-probes]
                          [--sealed-probe [--sealed-probe-image <image>]
                           [--role-tag <tag> --aws-role-arn <arn>]
                           [--sealed-probe-control <host:port>]
                           [--sealed-probe-registry-auth-file <file>]]
                          [--dns-server <host[:port]>,...]
                          [--json]

Checks, and exits 1 if any fails:
  - every image is signed by the AerolVM release workflow (needs cosign);
  - no pod mounts a folder from the machine;
  - no pod but the operator holds a Kubernetes API credential;
  - on a remote cell, each gateway holds its link to the control cell
    (cluster_link on its /health, read through the API server's pod
    proxy; for a gateway whose link is down, the last failed dial in its
    log), and a cell that Aerol manages is Enrolled (Linked).
    A /health it cannot read is "not proven" (a skip). It needs get on
    pods/proxy and pods/log in the release namespace;
  - no pod holds a DNS provider token (Secret volumes may mount only
    tls.crt, tls.key and ca.crt, by name);
  - only the worker pods' runtime and agent containers are privileged, and
    only in the worker namespace;
  - the worker namespace is labelled pod-security.kubernetes.io/enforce=
    privileged, and in cluster mode the release namespace enforces
    restricted;
  - a NetworkPolicy limits each worker pod's egress, and none of the
    policies on it opens a whole private range, every address or every pod;
  - on AWS, each machine that runs a worker pod allows IMDSv2 only, with a
    hop limit of 1, so no pod or sandbox can reach the metadata service;
  - with gateways.gatewayRef, your Gateway accepted the HTTPRoute
    <cluster>-api, the TLSRoute <cluster>-links and the TCPRoute
    <cluster>-ssh, and the listener for sandbox links passes TLS through;
  - with the edge on, <domain> and a random name under it resolve, from
    this machine, to the edge Service's load balancer (a proxy in front
    fails), and the certificate in the edge's Secret names <domain> and
    *.<domain> with 14 days or more left; when <domain>:443 answers from
    this machine, the certificate it serves is the Secret's. It warns,
    and does not fail, when the Secret's chain does not lead to a root
    this machine trusts (a missing intermediate, a staging or private CA);
  - with the edge's certificate from acme-dns (edge.acmeDNS),
    _acme-challenge.<domain> is a CNAME to the acme-dns account's
    fulldomain;
  - a sandbox of each probe runtime cannot reach the AerolVM pods' own
    ports, a cluster DNS pod's address, or the Kubernetes API at its
    Service address and its own addresses.

It also reports, and never fails on, each worker pool's privilege mode,
and the runtimes its workers will offer with their Firecracker backend
(kvm or nitro), worked out from the workers' own settings.

In pod mode (install.mode: pod, found from the worker pods' settings) no
pod may be privileged, and in place of the privileged worker namespace and
the worker egress policy it checks:
  - the worker namespace enforces restricted, and the sandbox namespace
    baseline or restricted;
  - the worker's account may only create, delete, get, list and watch pods
    in the sandbox namespace (and read the cluster's OIDC keys);
  - a NetworkPolicy limits every sandbox pod both ways, none lets one
    sandbox pod reach another, and the workers count on it
    (podMode.networkPolicyEnforced);
  - in cluster mode, each worker has its own gateway policy, and no policy
    lets sandbox pods reach another worker's gateway;
  - in cluster mode, a probe sandbox reaches its own worker's gateway, and
    no other worker's gateway answers it on any port. A connection or a
    DNS reply fails; only a timed-out try passes. A try refused at once is
    "not proven" (a skip), as the network may reject rather than drop. It
    needs another worker that runs a sandbox pod before and after the
    probe: when none does, a second probe sandbox is made on another
    worker (in another zone, when the workers span zones) and held
    through the probe. When it cannot be made (no room, a quota), the
    rule is "not proven" too;
  - each RuntimeClass the workers name exists, and a ValidatingAdmissionPolicy
    bound to Deny covers pod creates in the sandbox namespace. A server-side
    dry run of a pod with no RuntimeClass there must be refused by that
    policy, and a control pod that names one of those classes must be
    admitted. The dry run makes nothing, so --no-probes still runs it, and
    it needs no AerolVM login. If the dry run cannot answer (no right to
    create pods, a quota, Pod Security, a webhook that does not support
    dry run, a timeout, a refused control, a cluster that fills in the
    class itself, or a policy with matchConditions), the rule is "not
    proven" (a skip). It needs create on pods in the sandbox namespace.
The probe then uses the runtimes the install offers, unless
--probe-runtimes is given.

--namespace is where the chart is installed. In cluster mode the worker
pods run in their own namespace: pass it as --worker-namespace (by default
the same namespace, as in single mode). --cluster is the AerolCluster's
name, the release name by default.

It reads the cluster with your kubectl, and creates the probe sandboxes
through the AerolVM API you are logged in to (aerolvm login, or SB_API_URL
and SB_PAT_TOKEN, for example through kubectl port-forward). The probe
sandboxes are deleted afterwards. --no-probes leaves them out, and with
them the login: each probe row is then a skip, never a pass. In pod mode
the RuntimeClass dry run still runs: it makes no sandbox. Use --no-probes
where no API token exists yet, such as an installer of a remote cell, whose
tokens come from the orchestrator. Ctrl-C stops the run and deletes them
first (it then exits 130); a second Ctrl-C stops at once and names each
probe sandbox that may be left. Each probe sandbox also has a 30-minute
idle-destroy timer, so the server deletes one verify could not. It reads
the IMDS settings with your aws
CLI and your own AWS credentials (AWS_PROFILE and the rest work as usual);
it never stores them. It needs ec2:DescribeInstances.

The edge checks ask this machine's DNS resolver, or the servers in
--dns-server (host, host:port, or tcp://host:port for a resolver reached
through kubectl port-forward). In cluster mode they also take the
AerolCluster's edge.dnsCheck.alsoAccept and nat64Prefixes. They read a
Secret with kubectl, which receives the whole Secret, key or password
included; verify itself reads only tls.crt from the edge's Secret and
only fulldomain from the acme-dns login.

A check that cannot run is reported as SKIP, with a warning, and does not
fail the run: the IMDS check when there is no aws CLI, no AWS credentials,
or the machines are not on AWS. --skip-signatures reports the image check
as skipped, for images you built yourself.

A probe runtime is skipped the same way when the create policy does not
allow it, or when every pool that offers it runs only confidential
sandboxes, sealed or open: such a pool takes only creates with
confidential set, and the probe is a plain create. The other runtimes
are still probed. If no runtime could be probed, the
run fails. If the probe lands on a sealed pool while the workers'
settings show another pool it could run in, the rule fails: run verify
again.

--sealed-probe tests a sealed pool's walls from inside a sealed sandbox
instead. The probe is that sandbox's own program: the release's
aerolvm-netprobe image, named by the digest cosign checks (by default
next to the workers' own image, at the install's release). The guest
measures the probe's command. The probe tries the same addresses, the
guest's own gateway and the cloud metadata addresses, and answers through
the toolbox port proxy with an attestation document from the guest's
Nitro Security Module, which verify checks itself (a document with a
public key is the agent's, not the probe's, and fails). A connection or a
DNS reply fails; each kind of target passes only when every try at it
timed out, and only while the control target (--sealed-probe-control; by
default STS in the KMS key's region) answered. Behind the egress gateway,
which answers DNS and TCP 80 and 443 for every address, the probe takes
one more step on a port where 192.0.2.1 (an address no host uses) answers
too: the gateway's own refusal, byte for byte, counts as closed; a web or
TLS answer the gateway never gives itself fails; anything else is "not
proven". A refusal at once is "not proven" unless the probe sandbox's own
audit log holds the egress gateway's record of it for that address and
port, from 3 s after the probe sandbox's attestation record, for a TCP
try at an address and port tried once (a record names no protocol). This
needs egress attribution (on by default) and trusts the worker, which is
the wall already. A guest that gives no document is "not proven" too. On
a pool with a KMS key the sandbox needs an AWS role:
--role-tag and --aws-role-arn name the role your key policy names, and a
role tag your token may use. For a probe image in a private registry,
--sealed-probe-registry-auth-file names a file with the registry's
credential, {"server": ..., "username": ..., "password": ...}, that only
you can read (mode 600): the worker pulls the image with it. The sandbox
is deleted afterwards, and on Ctrl-C, as is one whose create failed in a
way that may have made it; a second Ctrl-C names it. It also deletes
itself within 20 minutes. With more than one sealed pool, a run tests the
one its sandbox lands on. The probe is published
from the same release as the CLI, and verify checks the guest against the
measured guest of its own release, so use the aerolvm CLI of the
install's own release: another release's guest is "not proven". A
release build of the CLI also checks the guest's agent against its own
release's toolboxd, and another agent is "not proven" too. A pass says
the wall held for that guest at that time, seen from inside; the worker
enforces the wall, so a pass does not prove the worker honest.
`
