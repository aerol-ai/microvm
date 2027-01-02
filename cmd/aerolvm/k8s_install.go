package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/release"
)

// aerolvm k8s install --managed: a remote cell on any Kubernetes 1.30+,
// from cert-manager to the enrollment. The EKS stack runs this command
// for its managed mode too (packaging/eks/aerolvm-eks.yaml), so the path
// tested there is the path every other cluster gets.

// k8sInstallMinApp is the oldest release whose chart has every value a
// managed cell needs. It is the chart's release that counts, not this
// CLI's: a newer CLI installs this chart and its images.
const k8sInstallMinApp = "v0.8.1"

// The Secrets and objects the install makes, by name.
const (
	k8sTokenSecret      = "aerolvm-enrollment-token"
	k8sChainSecret      = "aerolvm-data-plane-ca-chain"
	k8sKeyStoreSecret   = "aerolvm-key-store"
	k8sRingSecret       = "aerolvm-data-ring-wrapped"
	k8sVaultTokenSecret = "aerolvm-vault-token"
	k8sVaultCASecret    = "aerolvm-vault-ca"
	k8sNodeSetupNS      = "aerolvm-node-setup"
	k8sMarkerNS         = "kube-system"
	k8sApproverRelease  = "cert-manager-approver-policy"
)

// The wrapped data ring's Secret. The operator keeps every Secret it makes
// for a cluster (<cluster>-gossip, <cluster>-data-ring, <cluster>-credential
// and the rest: operator OperatorSecrets) for itself, and refuses a
// dataRing that names one (operator checkDataRing, microvm#2788).
// k8sRingSecret, and the install's other dataRing Secrets, end in none of
// those suffixes, so they are never one of them, whatever the cluster's
// name (microvm#2781).
//
// k8sLegacyRingSecret is the name installs gave the ring before. With the
// chart's default cluster name it is the operator's own aerolvm-data-ring,
// and such an install was refused before it started. A cell of another
// name that holds its ring there keeps it there: a new ring would not
// open what the old one sealed.
const k8sLegacyRingSecret = "aerolvm-data-ring"

// k8sRingNames are the Secrets, in order, that may already hold cluster's
// wrapped ring.
func k8sRingNames(cluster string) []string {
	if k8sLegacyRingSecret == cluster+"-data-ring" {
		return []string{k8sRingSecret}
	}
	return []string{k8sRingSecret, k8sLegacyRingSecret}
}

// k8sInstallPoll is how long the install waits between looks at a
// request or pod. A string, so a test build of the CLI can shorten it
// with -ldflags -X; a release never does.
var k8sInstallPoll = "5s"

func k8sPollEvery() time.Duration {
	d, err := time.ParseDuration(k8sInstallPoll)
	if err != nil || d < 0 {
		return 5 * time.Second
	}
	return d
}

type k8sIssuerRef struct{ kind, name string }

func (r k8sIssuerRef) String() string { return r.kind + "/" + r.name }

// signer is the name approver-policy's approveSignerNames takes.
func (r k8sIssuerRef) signer(ns string) string {
	if r.kind == "Issuer" {
		return "issuers.cert-manager.io/" + ns + "." + r.name
	}
	return "clusterissuers.cert-manager.io/" + r.name
}

func k8sParseIssuerRef(s string) (k8sIssuerRef, error) {
	kind, name, ok := strings.Cut(s, "/")
	if !ok || name == "" || (kind != "ClusterIssuer" && kind != "Issuer") {
		return k8sIssuerRef{}, fmt.Errorf("%q is not ClusterIssuer/<name> or Issuer/<name>", s)
	}
	return k8sIssuerRef{kind: kind, name: name}, nil
}

type k8sInstallOptions struct {
	kubeContext     string
	namespace       string
	workerNamespace string
	release         string
	cluster         string
	chart           string
	chartVersion    string
	values          k8sValueFiles
	workDir         string
	fieldManager    string
	dryRun          bool
	noPreflight     bool
	noProbes        bool
	noVerify        bool
	probeTimeout    time.Duration
	// acceptUnenforcedNP is --accept-unenforced-network-policy: the install
	// goes on when the network plugin does not enforce NetworkPolicy, and
	// its record says so (preflight).
	acceptUnenforcedNP bool

	apiURL, joinURL, enrollURL string
	endpoints                  []string
	token                      []byte

	cellName        string
	ca              string // new or existing
	dataPlaneIssuer k8sIssuerRef
	rootIssuer      k8sIssuerRef
	caChain         []*x509.Certificate // existing: data-plane CA first, root last

	keyStore                                        string // vault, openbao or awskms
	vaultAddr, vaultMount, vaultKey, vaultNamespace string
	vaultToken                                      []byte
	// vaultCA: the PEM CA bundle the cell trusts the Vault server by
	// (--vault-ca-file); empty: the system roots.
	vaultCA                    []byte
	kmsKey, awsRegion, kmsRole string

	// identityFile is --identity-file, checked (k8sCheckIdentityFile):
	// the issuers people sign in with and their role bindings. It goes in
	// the chart values; identityCheck says what it holds.
	identityFile  []byte
	identityCheck k8sIdentityCheck

	domain, acmeDNSHost string
	gatewayService      string // "" keeps what the values say
	zones               []string
	labelZone           string
	labelZoneNodes      map[string]string
	workerNodes         map[string]string
	nodeSetup           bool
	certManagerFile     string
	// adoptNamespace takes a --namespace that runs others' pods;
	// allowSharedNodes takes worker nodes that do.
	adoptNamespace   bool
	allowSharedNodes bool
	// The worker's size: workerCPU (machine.cpu) and workerMemMiB (the
	// pod's memory) when given; else worked out from the nodes, with
	// workerHeadroom per cent of a shared node left free. A worker under
	// workerMinCPU or workerMinMemMiB is refused.
	workerCPU, workerMemMiB       int64
	workerHeadroom                int64
	workerMinCPU, workerMinMemMiB int64

	enrollTimeout, edgeTimeout time.Duration
	enrollBy, finishBy         time.Time
}

// The settings a key store may hold: the address and names, never a
// credential (the operator refuses one there, keyStoreSettings).
func (o *k8sInstallOptions) keyStoreSettings() [][2]string {
	switch o.keyStore {
	case "awskms":
		return [][2]string{{"SB_SECRET_PROVIDER", "awskms"}, {"SB_SECRET_AWS_KMS_KEY_ID", o.kmsKey}, {"AWS_REGION", o.awsRegion}}
	default:
		s := [][2]string{{"SB_SECRET_PROVIDER", "vault"}, {"SB_SECRET_VAULT_ADDR", o.vaultAddr},
			{"SB_SECRET_VAULT_TRANSIT_MOUNT", o.vaultMount}, {"SB_SECRET_VAULT_KEY_NAME", o.vaultKey}}
		if o.vaultNamespace != "" {
			s = append(s, [2]string{"SB_SECRET_VAULT_NAMESPACE", o.vaultNamespace})
		}
		return s
	}
}

func (o *k8sInstallOptions) provider() string {
	if o.keyStore == "awskms" {
		return "awskms"
	}
	return "vault"
}

// k8sInstaller runs one install. Reads always run; in a dry run each
// write is printed instead, and a Secret only by its name and key.
type k8sInstaller struct {
	env  k8sEnv
	o    *k8sInstallOptions
	say  func(format string, args ...any)
	plan io.Writer
	mark k8sMarker
	// What the cluster already has.
	enrolled   bool
	ringExists bool
	// ringName is the Secret that holds the wrapped ring: k8sRingSecret,
	// or k8sLegacyRingSecret for a cell that already holds it there
	// (k8sRingNames). Empty until preflight: ring() is k8sRingSecret then.
	ringName string
	image    string
	chartApp string
	// What this run works out.
	custZones   bool // your values set cluster.zones
	custGateway bool // your values set the gateways' Service type
	toLabel     []string
	pool        *k8sPool
	poolSize    int64
	pin         string
	valuesFile  string
	markShown   bool
	// cmNamespace and cmAccount are cert-manager's controller's namespace
	// and service account: the requester of the CertificateRequests it
	// makes, so the account the approval policies are bound to. casApproved
	// says an earlier run approved the new CAs, so this one approves none.
	cmNamespace, cmAccount string
	casApproved            bool
	// cmFound is the cert-manager controller check found (nil: none), so
	// certManager goes on from the same look (#2774).
	cmFound *k8sFoundCertManager
	// nsNew and workerNSNew: the namespace was not there when this run
	// looked. The record says "created" only once this run made it.
	nsNew, workerNSNew bool
	chartVals          map[string]any
	// noIdentity: neither --identity-file nor your values give an
	// identity file, so nobody can sign in (planIdentity).
	noIdentity bool
}

func (i *k8sInstaller) step(format string, args ...any) {
	i.say("aerolvm: "+format, args...)
}

// write runs a kubectl call that changes the cluster.
func (i *k8sInstaller) write(ctx context.Context, args ...string) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would run: kubectl %s\n", strings.Join(args, " "))
		return nil
	}
	_, err := i.env.kubectl(ctx, args...)
	return err
}

// apply sends manifest on stdin to a kubectl that changes the cluster.
// No manifest passed here holds a secret value.
func (i *k8sInstaller) apply(ctx context.Context, manifest string, args ...string) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would run: kubectl %s <<EOF\n%sEOF\n", strings.Join(args, " "), manifest)
		return nil
	}
	_, err := i.env.kubectlIn(ctx, []byte(manifest), args...)
	return err
}

func (i *k8sInstaller) applySS(ctx context.Context, manifest string) error {
	return i.apply(ctx, manifest, "apply", "--server-side", "--field-manager="+i.o.fieldManager, "-f", "-")
}

// secret writes a one-key Secret. Its value goes to kubectl on stdin
// only: never in an argument, a file or the log, and never in a dry
// run's plan. A client-side dry run builds the Secret and a server-side
// apply writes it, as a client-side apply would keep a copy of its data
// in an annotation. createOnly makes it with create, which fails when the
// Secret is there.
func (i *k8sInstaller) secret(ctx context.Context, ns, name, key string, value []byte, createOnly bool) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would write Secret %s/%s, key %s (%d bytes, not shown)\n", ns, name, key, len(value))
		return nil
	}
	doc, err := i.env.kubectlIn(ctx, value, "-n", ns, "create", "secret", "generic", name, "--from-file="+key+"=/dev/stdin", "--dry-run=client", "-o", "yaml")
	if err != nil {
		return err
	}
	if createOnly {
		_, err = i.env.kubectlIn(ctx, doc, "create", "-f", "-")
		return err
	}
	_, err = i.env.kubectlIn(ctx, doc, "apply", "--server-side", "--field-manager="+i.o.fieldManager, "-f", "-")
	return err
}

// settings writes a Secret of settings, by name only in a dry run.
func (i *k8sInstaller) settings(ctx context.Context, ns, name string, kv [][2]string) error {
	if i.o.dryRun {
		keys := make([]string, 0, len(kv))
		for _, p := range kv {
			keys = append(keys, p[0])
		}
		fmt.Fprintf(i.plan, "would write Secret %s/%s, keys %s (values not shown)\n", ns, name, strings.Join(keys, ", "))
		return nil
	}
	args := []string{"-n", ns, "create", "secret", "generic", name}
	for _, p := range kv {
		args = append(args, "--from-literal="+p[0]+"="+p[1])
	}
	doc, err := i.env.kubectl(ctx, append(args, "--dry-run=client", "-o", "yaml")...)
	if err != nil {
		return err
	}
	_, err = i.env.kubectlIn(ctx, doc, "apply", "--server-side", "--field-manager="+i.o.fieldManager, "-f", "-")
	return err
}

func (i *k8sInstaller) helm(ctx context.Context, args ...string) ([]byte, error) {
	if i.o.kubeContext != "" {
		args = append(args, "--kube-context", i.o.kubeContext)
	}
	return i.env.helm(ctx, args...)
}

func (i *k8sInstaller) helmWrite(ctx context.Context, args ...string) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would run: helm %s\n", strings.Join(args, " "))
		return nil
	}
	_, err := i.helm(ctx, args...)
	return err
}

func (i *k8sInstaller) sleep(ctx context.Context) error {
	if i.env.sleep != nil {
		return i.env.sleep(ctx, k8sPollEvery())
	}
	t := time.NewTimer(k8sPollEvery())
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (i *k8sInstaller) now() time.Time {
	if i.env.now != nil {
		return i.env.now()
	}
	return time.Now()
}

// errK8sWaiting is an install that did its part but whose cell has not
// linked yet: run it again later, or watch the AerolCluster.
type errK8sWaiting struct{ why string }

func (e *errK8sWaiting) Error() string { return e.why }

// install runs every step. Each is safe to run again: what is there is
// left, or brought to what this run asks, and nothing is made twice.
func (i *k8sInstaller) install(ctx context.Context) error {
	if err := i.check(ctx); err != nil {
		return err
	}
	if err := i.writeMarker(ctx); err != nil {
		return fmt.Errorf("recording the install in ConfigMap %s/%s: %w", k8sMarkerNS, i.mark.name, err)
	}
	steps := []struct {
		what string
		run  func(context.Context) error
	}{
		{"namespaces", i.namespaces},
		{"zone labels", i.labelZones},
		{"node setup", i.setupNodes},
		{"cert-manager", i.certManager},
		{"approver-policy", i.approverPolicy},
		{"the cell's CAs", i.cas},
		{"the data ring's key store", i.keyStoreSecrets},
		{"the enrollment token", i.enrollmentToken},
		{"the chart values", i.writeValues},
		{"preflight", i.preflight},
		{"helm", i.helmInstall},
		{"the data ring", i.ringWrap},
		{"the enrollment", i.waitEnrolled},
		{"the edge certificate", i.waitEdge},
		{"verify", i.verify},
	}
	for _, s := range steps {
		if err := s.run(ctx); err != nil {
			var w *errK8sWaiting
			if errors.As(err, &w) {
				return err
			}
			return fmt.Errorf("%s: %w", s.what, err)
		}
	}
	if i.noIdentity {
		// Said again at the end, where it is read: the check's line
		// scrolled away long before.
		i.step("warning: %s", k8sNoIdentityWarning)
	}
	return nil
}

// check reads the cluster and refuses before anything changes.
func (i *k8sInstaller) check(ctx context.Context) error {
	o := i.o
	i.step("checking the cluster")
	if _, row := k8sPreflightVersion(ctx, i.env); row.Result == k8sFail {
		return errors.New(row.Detail)
	}
	if err := i.checkChart(ctx); err != nil {
		return err
	}
	nodes, err := k8sReadNodes(ctx, i.env)
	if err != nil {
		return fmt.Errorf("reading the nodes: %w", err)
	}
	if err := i.planZones(nodes); err != nil {
		return err
	}
	cust, err := k8sReadValues(o.values)
	if err != nil {
		return err
	}
	if err := k8sRefuseLabValues(cust); err != nil {
		return err
	}
	if err := k8sRefuseKeyStoreValues(cust, o.keyStore); err != nil {
		return err
	}
	if err := i.planIdentity(cust); err != nil {
		return err
	}
	// Two cert-manager controllers are refused here, before the record,
	// the namespaces, the zone labels or node setup's privileged pods:
	// the look only reads (#2774). certManager goes on from this look:
	// nothing in between installs or moves cert-manager.
	if i.cmFound, err = k8sFindCertManager(ctx, i.env); err != nil {
		return err
	}
	// The record first: the worker size an earlier run chose is kept.
	if i.mark, err = k8sReadMarker(ctx, i.env, o.namespace, o.release); err != nil {
		return fmt.Errorf("reading ConfigMap %s/%s: %w", k8sMarkerNS, k8sMarkerName(o.namespace, o.release), err)
	}
	if err := i.planPool(ctx, cust, nodes); err != nil {
		return err
	}
	i.custZones = k8sDig(cust, "cluster", "zones") != nil
	i.custGateway = k8sDigStr(cust, "cluster", "gateways", "service", "type") != ""
	if name := k8sDigStr(cust, "cluster", "name"); name != "" && o.cluster == "" {
		o.cluster = name
	}
	if o.cluster == "" {
		o.cluster = "aerolvm"
	}
	if was := i.mark.data["cell-name"]; was != "" && o.ca == "new" && was != o.cellName {
		return fmt.Errorf("the cell's CAs were made for cell name %s: keep --cell-name %s (their names cannot change)", was, was)
	}
	i.casApproved = i.mark.data["cas-approved"] != ""
	if i.nsNew, err = i.claimNamespace(ctx, o.namespace, "namespace-made"); err != nil {
		return err
	}
	if err := i.checkWorkerNamespace(ctx); err != nil {
		return err
	}
	// The release's image, recorded so uninstall's node check can run it
	// even after the release is gone.
	if _, err := i.chartImage(ctx); err != nil {
		return err
	}
	if err := i.checkVaultCAValue(ctx); err != nil {
		return err
	}
	// Linked: the token is spent and the operator never trades again,
	// so it is not needed, and does not go back into the cluster. A
	// failed read stops the install: read as "not linked", it would put a
	// spent token back.
	crd, err := i.env.kubectl(ctx, "get", "crd", "aerolclusters.aerolvm.io", "--ignore-not-found", "-o", "name")
	if err != nil {
		return fmt.Errorf("checking whether the cell has linked: %w", err)
	}
	if strings.TrimSpace(string(crd)) != "" {
		st, err := i.env.kubectl(ctx, "-n", o.namespace, "get", "aerolcluster", o.cluster, "--ignore-not-found",
			"-o", `jsonpath={.status.conditions[?(@.type=="Enrolled")].status}`)
		if err != nil {
			return fmt.Errorf("checking whether the cell has linked: %w", err)
		}
		i.enrolled = strings.TrimSpace(string(st)) == "True"
	}
	if !i.enrolled && len(o.token) == 0 {
		return errors.New("the cell has not linked to Aerol yet: give the one-time enrollment token Aerol gave you with --enrollment-token-file <file> (or - for stdin)")
	}
	var rings []string
	for _, name := range k8sRingNames(o.cluster) {
		ring, err := i.env.kubectl(ctx, "-n", o.namespace, "get", "secret", name, "--ignore-not-found", "-o", "name")
		if err != nil {
			return fmt.Errorf("checking for the cell's data ring: %w", err)
		}
		if strings.TrimSpace(string(ring)) != "" {
			rings = append(rings, name)
		}
	}
	switch len(rings) {
	case 0:
	case 1:
		i.ringName, i.ringExists = rings[0], true
	default:
		// Both names hold a ring. A live cell keeps the one its
		// AerolCluster names: the other would not open what it sealed.
		// With no AerolCluster naming one, which sealed the cell's data
		// cannot be told here.
		named := ""
		if strings.TrimSpace(string(crd)) != "" {
			out, err := i.env.kubectl(ctx, "-n", o.namespace, "get", "aerolcluster", o.cluster, "--ignore-not-found",
				"-o", "jsonpath={.spec.orchestrator.remote.dataRing.wrappedKeySecret.name}")
			if err != nil {
				return fmt.Errorf("reading which data ring the cell uses: %w", err)
			}
			named = strings.TrimSpace(string(out))
		}
		if !slices.Contains(rings, named) {
			return fmt.Errorf("the Secrets %s hold a wrapped data ring each, and AerolCluster %s/%s names neither. Which one the cell's data is sealed with cannot be told here: keep that one, move the other out of namespace %s, and run this again",
				strings.Join(rings, " and "), o.namespace, o.cluster, o.namespace)
		}
		i.ringName, i.ringExists = named, true
	}
	if i.ringExists {
		// The ring is wrapped by one key store; another cannot unwrap it.
		raw, err := i.env.kubectl(ctx, "-n", o.namespace, "get", "secret", k8sKeyStoreSecret, "--ignore-not-found",
			"-o", "jsonpath={.data.SB_SECRET_PROVIDER}")
		if err != nil {
			return fmt.Errorf("reading the key store the data ring is wrapped with: %w", err)
		}
		was, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if len(was) > 0 && string(was) != o.provider() {
			return fmt.Errorf("the cell's data ring is wrapped with key store %s, and this install asks for %s: a ring cannot move to another key store this way. Keep --key-store as it was, or rewrap the ring first (docs: kubernetes/values, dataRing.rewrapGeneration)", was, o.provider())
		}
	}
	return nil
}

// checkChart pins the chart version for every later step, so "the
// newest" cannot move between preflight and install, and refuses a chart
// older than the managed values.
func (i *k8sInstaller) checkChart(ctx context.Context) error {
	o := i.o
	args := []string{"show", "chart", o.chart}
	if o.chartVersion != "" {
		args = append(args, "--version", o.chartVersion)
	}
	raw, err := i.env.helm(ctx, args...)
	if err != nil {
		return fmt.Errorf("reading the chart %s: %w", o.chart, err)
	}
	var meta struct {
		Version    string `yaml:"version"`
		AppVersion string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("reading the chart %s: %v", o.chart, err)
	}
	app := meta.AppVersion
	if app == "" {
		app = "v" + strings.TrimPrefix(meta.Version, "v")
	}
	if !strings.HasPrefix(app, "v") {
		app = "v" + app
	}
	c, err := release.CompareVersions(app, k8sInstallMinApp)
	if err != nil {
		return fmt.Errorf("the chart %s has release %q, which is not a release tag: %v", o.chart, app, err)
	}
	if c < 0 {
		return fmt.Errorf("the chart %s is release %s; a managed cell needs %s or later, whose chart has the values this install sets. Leave out --chart-version for the newest", o.chart, app, k8sInstallMinApp)
	}
	if o.chartVersion == "" && meta.Version != "" && !strings.HasPrefix(o.chart, ".") && !strings.HasPrefix(o.chart, "/") {
		o.chartVersion = meta.Version
	}
	i.chartApp = app
	return nil
}

// planZones works out cluster.zones, and with --label-zone the nodes to
// label. A node already in another zone is never moved.
func (i *k8sInstaller) planZones(nodes []k8sNode) error {
	o := i.o
	if o.labelZone != "" {
		for _, n := range nodes {
			if !n.matches(o.labelZoneNodes) {
				continue
			}
			switch z := n.labels[k8sZoneLabel]; z {
			case "":
				i.toLabel = append(i.toLabel, n.name)
			case o.labelZone:
			default:
				return fmt.Errorf("node %s is in zone %s already; --label-zone %s never moves a node. Leave it out with --label-zone-nodes, or use its zone", n.name, z, o.labelZone)
			}
		}
		if len(o.zones) == 0 {
			o.zones = []string{o.labelZone}
		}
	}
	if len(o.zones) > 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		if z := n.labels[k8sZoneLabel]; z != "" && !seen[z] {
			seen[z] = true
			o.zones = append(o.zones, z)
		}
	}
	sort.Strings(o.zones)
	return nil
}

// planPool works out one worker pool when the values name none: the
// nodes --worker-nodes selects, one worker each, all one size: what the
// tightest node offers (workerOffers). It sets allocatableMemoryMiB and
// cpu so the worker pod fits; the operator's EKS guess would ask for
// more than a k3s node may have, or give the worker less. --worker-cpu
// and --worker-memory set the size instead, and must fit. A worker under
// --worker-min-cpu or --worker-min-memory is refused, with the figures.
func (i *k8sInstaller) planPool(ctx context.Context, cust map[string]any, nodes []k8sNode) error {
	o := i.o
	if k8sDig(cust, "cluster", "workerPools") != nil {
		if o.workerCPU > 0 || o.workerMemMiB > 0 {
			return errors.New("--worker-cpu and --worker-memory size the pool the install makes, and your values name cluster.workerPools: set machine.cpu and machine.allocatableMemoryMiB there")
		}
		return nil
	}
	if len(o.workerNodes) == 0 {
		return errors.New("--worker-nodes is required when your values name no cluster.workerPools: label the nodes kept for AerolVM's workers (kubectl label node <node> aerolvm.io/pool=workers) and give --worker-nodes aerolvm.io/pool=workers. A worker pod takes its whole node")
	}
	var picked []k8sNode
	for _, n := range nodes {
		if n.takesWorkers(o.workerNodes) && n.allocMiB > 0 {
			picked = append(picked, n)
		}
	}
	if len(picked) == 0 {
		return errors.New("no node can take a worker: --worker-nodes selects none that is schedulable. Give your own cluster.workerPools in a values file, or another --worker-nodes")
	}
	pods, err := k8sReadPods(ctx, i.env, "")
	if err != nil {
		return fmt.Errorf("reading the pods on the worker nodes: %w", err)
	}
	names := make([]string, 0, len(picked))
	for _, n := range picked {
		names = append(names, n.name)
	}
	if err := i.checkSharedNodes(pods, names, len(nodes)); err != nil {
		return err
	}
	var cell k8sDSUse
	if o.allowSharedNodes {
		if cell, err = i.cellControlUse(ctx, cust); err != nil {
			return err
		}
	}
	offers, err := i.workerOffers(picked, pods, cell)
	if err != nil {
		return err
	}
	cpuO, memO := offers[0], offers[0]
	for _, of := range offers[1:] {
		if of.milli < cpuO.milli {
			cpuO = of
		}
		if of.mib < memO.mib {
			memO = of
		}
	}
	// The size the first run chose is kept: worked out again, it would
	// follow the other pods' requests (a rollout, an autoscaler), and a
	// new size makes the operator restart every worker. Only
	// --worker-cpu and --worker-memory change it.
	keptCPU, _ := strconv.ParseInt(i.mark.data["worker-cpu"], 10, 64)
	keptMiB, _ := strconv.ParseInt(i.mark.data["worker-memory-mib"], 10, 64)
	keptGiB, _ := strconv.ParseInt(i.mark.data["worker-memory-gib"], 10, 64)
	kept := o.workerCPU == 0 && o.workerMemMiB == 0 && keptCPU > 0 && keptMiB > 0 && keptGiB > 0
	var cpu, podMiB, gib int64
	if kept {
		cpu, podMiB, gib = keptCPU, keptMiB, keptGiB
		if k8sWorkerMilli(cpu) > cpuO.milli || podMiB > memO.mib {
			i.step("warning: the worker size kept from the first install (%d CPU(s), %d MiB) is more than the nodes offer now: node %s %dm CPU (%s), node %s %d MiB (%s). The workers keep running; a new one may wait for room. --worker-cpu and --worker-memory choose a new size, and the workers then restart",
				cpu, podMiB, cpuO.node.name, max(cpuO.milli, 0), cpuO.why, memO.node.name, max(memO.mib, 0), memO.why)
		}
	} else {
		if cpu, podMiB, gib, err = i.workerSize(cpuO, memO); err != nil {
			return err
		}
	}
	i.mark.data["worker-cpu"] = strconv.FormatInt(cpu, 10)
	i.mark.data["worker-memory-mib"] = strconv.FormatInt(podMiB, 10)
	i.mark.data["worker-memory-gib"] = strconv.FormatInt(gib, 10)
	alloc := podMiB + k8sAddOnMiB
	i.pool = &k8sPool{name: "general", selector: o.workerNodes, provisioner: "none", cpu: cpu, gib: gib, allocMiB: alloc, tolerations: k8sPoolTolerations(picked, o.workerNodes)}
	i.poolSize = int64(len(picked))
	how := ""
	if kept {
		how = " (kept from the first install)"
	}
	for _, of := range offers {
		line := fmt.Sprintf("worker size on node %s: %d CPU(s) (the pod asks for %dm) and %d MiB%s; the node offers %dm CPU and %d MiB (%s)",
			of.node.name, cpu, k8sWorkerMilli(cpu), podMiB, how, max(of.milli, 0), max(of.mib, 0), of.why)
		if o.dryRun {
			fmt.Fprintln(i.plan, line)
		} else {
			i.step("%s", line)
		}
	}
	return nil
}

// workerSize works out the worker's size from the tightest nodes (cpuO
// for CPU, memO for memory), or checks --worker-cpu and --worker-memory
// against them: machine.cpu, the pod's memory and machine.memoryGiB.
func (i *k8sInstaller) workerSize(cpuO, memO k8sOffer) (cpu, podMiB, gib int64, err error) {
	o := i.o
	cpu = o.workerCPU
	if cpu == 0 {
		for c := cpuO.node.cpu; c >= 1; c-- {
			if k8sWorkerMilli(c) > 0 && k8sWorkerMilli(c) <= cpuO.milli {
				cpu = c
				break
			}
		}
	} else if k8sWorkerMilli(cpu) > cpuO.milli {
		return 0, 0, 0, fmt.Errorf("--worker-cpu %d: the worker pod would ask for %dm CPU, and node %s offers %dm (%s)", cpu, k8sWorkerMilli(cpu), cpuO.node.name, max(cpuO.milli, 0), cpuO.why)
	}
	podMiB = o.workerMemMiB
	whole := o.workerMemMiB == 0 && !o.allowSharedNodes
	switch {
	case podMiB == 0 && whole:
		podMiB = min(memO.mib, memO.node.allocMiB-k8sAddOnMiB)
	case podMiB == 0:
		podMiB = memO.mib
	case podMiB > memO.mib:
		return 0, 0, 0, fmt.Errorf("--worker-memory %d MiB: node %s offers %d MiB (%s)", podMiB, memO.node.name, max(memO.mib, 0), memO.why)
	}
	if cpu < max(o.workerMinCPU, 1) || podMiB < max(o.workerMinMemMiB, 1) {
		fix := "Give bigger nodes, or your own cluster.workerPools in a values file"
		if o.allowSharedNodes {
			fix = "Free room on the nodes, lower --worker-headroom, or keep nodes for AerolVM"
		}
		return 0, 0, 0, fmt.Errorf("the worker nodes are too small: a worker would get %d CPU(s) and %d MiB, under the least of %d CPU(s) and %d MiB (--worker-min-cpu, --worker-min-memory). Node %s offers %dm CPU (%s); node %s offers %d MiB (%s). %s",
			cpu, max(podMiB, 0), max(o.workerMinCPU, 1), max(o.workerMinMemMiB, 1), cpuO.node.name, max(cpuO.milli, 0), cpuO.why, memO.node.name, max(memO.mib, 0), memO.why, fix)
	}
	// machine.memoryGiB bounds allocatableMemoryMiB (the operator refuses
	// more). A worker that takes the whole node gives the node's own; a
	// smaller one gives its own size, which pod mode takes as its quota.
	gib = (memO.node.memMiB + 1023) / 1024
	if !whole {
		gib = (podMiB + k8sAddOnMiB + 1023) / 1024
	}
	return cpu, podMiB, gib, nil
}

// k8sOffer is what one node offers a worker pod, and why.
type k8sOffer struct {
	node       k8sNode
	milli, mib int64
	why        string
}

// workerOffers is what each worker node offers a worker pod. A node kept
// for AerolVM offers its allocatable less what its DaemonSets ask for: a
// worker takes the rest. A shared node (--allow-shared-nodes) offers
// only what is free: its allocatable less what every pod on it asks for,
// less --worker-headroom per cent of the node, so its own pods keep room
// to grow and new ones still land. The cell's own pods are not counted,
// so a run after the cell started sizes the worker the same. What its
// gateways and operator ask for (cell) is set aside instead.
func (i *k8sInstaller) workerOffers(picked []k8sNode, pods []k8sNodePod, cell k8sDSUse) ([]k8sOffer, error) {
	o := i.o
	shared := o.allowSharedNodes
	use := map[string]k8sDSUse{}
	for _, p := range pods {
		switch {
		case p.done() || p.node == "":
			continue
		case !shared && !p.daemonSet():
			continue
		case shared && (p.aerolvm() || p.ns == o.namespace || p.ns == o.workerNamespace || p.ns == k8sNodeSetupNS):
			continue
		}
		u := use[p.node]
		u.milli += p.cpuMilli
		u.mib += p.memMiB
		use[p.node] = u
	}
	what := "its DaemonSets"
	if shared {
		what = "the pods there"
	}
	offers := make([]k8sOffer, 0, len(picked))
	for _, n := range picked {
		if n.memMiB <= 0 || n.cpu <= 0 {
			return nil, fmt.Errorf("node %s shows no CPU or memory capacity: give your own cluster.workerPools in a values file", n.name)
		}
		allocMilli := n.allocMilli
		if allocMilli <= 0 {
			allocMilli = n.cpu * 1000
		}
		u := use[n.name]
		of := k8sOffer{node: n, milli: allocMilli - u.milli, mib: n.allocMiB - u.mib,
			why: fmt.Sprintf("%dm and %d MiB allocatable, less %dm and %d MiB %s ask for", allocMilli, n.allocMiB, u.milli, u.mib, what)}
		if shared {
			of.milli -= allocMilli * o.workerHeadroom / 100
			of.mib -= n.allocMiB * o.workerHeadroom / 100
			of.why += fmt.Sprintf(", less %d%% headroom (--worker-headroom)", o.workerHeadroom)
			if cell.milli > 0 || cell.mib > 0 {
				of.milli -= cell.milli
				of.mib -= cell.mib
				of.why += fmt.Sprintf(", less %dm and %d MiB for the cell's gateways and operator", cell.milli, cell.mib)
			}
		}
		offers = append(offers, of)
	}
	return offers, nil
}

// k8sPoolTolerations are the tolerations the install's pool needs for
// the worker nodes' own taints: those whose key is the worker selector's
// (takesWorkers), such as aerolvm.io/pool=workers:NoSchedule.
func k8sPoolTolerations(picked []k8sNode, sel map[string]string) []k8sTaint {
	seen := map[k8sTaint]bool{}
	var out []k8sTaint
	for _, n := range picked {
		for _, t := range n.taints {
			if _, ok := sel[t.Key]; ok && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Slice(out, func(a, b int) bool {
		return out[a].Key+"="+out[a].Value+":"+out[a].Effect < out[b].Key+"="+out[b].Value+":"+out[b].Effect
	})
	return out
}

func (i *k8sInstaller) namespaces(ctx context.Context) error {
	o := i.o
	if !i.nsNew && i.mark.data["namespace-made"] != "created" {
		i.step("namespace %s is there already: using it as it is", o.namespace)
		return nil
	}
	i.step("namespace %s", o.namespace)
	// Restricted: only the chart's own pods run here (the gateways and the
	// operator); the privileged workers have a namespace of their own.
	ns := fmt.Sprintf("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n", o.namespace)
	if err := i.applySS(ctx, ns); err != nil {
		return err
	}
	// Only now: uninstall deletes a namespace the record says this
	// install made, and never one it did not.
	i.mark.data["namespace-made"] = "created"
	return i.writeMarker(ctx)
}

func (i *k8sInstaller) labelZones(ctx context.Context) error {
	if len(i.toLabel) == 0 {
		return nil
	}
	i.step("labelling %d node(s) with zone %s (--label-zone)", len(i.toLabel), i.o.labelZone)
	for _, n := range i.toLabel {
		// Recorded first: a run stopped between the two still lets
		// uninstall take the label off.
		i.mark.zoneLabels[n] = i.o.labelZone
		if err := i.writeMarker(ctx); err != nil {
			return err
		}
		if err := i.write(ctx, "label", "node", n, k8sZoneLabel+"="+i.o.labelZone); err != nil {
			return err
		}
	}
	return nil
}

func (i *k8sInstaller) setupNodes(ctx context.Context) error {
	if !i.o.nodeSetup {
		return nil
	}
	image, err := i.chartImage(ctx)
	if err != nil {
		return err
	}
	i.step("loading br_netfilter on each node (--approve-node-setup)")
	i.mark.data["node-setup"] = "br_netfilter"
	if err := i.writeMarker(ctx); err != nil {
		return err
	}
	if err := i.applySS(ctx, k8sNodeSetupManifest(image, i.o.workerNodes)); err != nil {
		return err
	}
	return i.write(ctx, "-n", k8sNodeSetupNS, "rollout", "status", "daemonset/aerolvm-node-setup", "--timeout=5m")
}

// k8sNodeSetupManifest loads br_netfilter on each worker node, now and at
// every boot (a modules-load.d file of its own name, which uninstall
// removes). It runs the release's own image, entering the node's mount
// namespace so the node's modprobe loads the node's modules. Opt-in only
// (--approve-node-setup): it is a privileged pod on every node.
func k8sNodeSetupManifest(image string, sel map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: apps/v1
kind: DaemonSet
metadata: { name: aerolvm-node-setup, namespace: %[1]s }
spec:
  selector: { matchLabels: { app.kubernetes.io/name: aerolvm-node-setup } }
  template:
    metadata: { labels: { app.kubernetes.io/name: aerolvm-node-setup } }
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      hostPID: true
      tolerations: [{ operator: Exists }]
`, k8sNodeSetupNS)
	if len(sel) > 0 {
		b.WriteString("      nodeSelector:\n")
		for _, k := range k8sSortedKeys(sel) {
			fmt.Fprintf(&b, "        %s: %s\n", k8sYAMLString(k), k8sYAMLString(sel[k]))
		}
	}
	fmt.Fprintf(&b, `      initContainers:
        - name: br-netfilter
          image: %s
          command: [nsenter, -t, "1", -m, --, sh, -c, 'echo br_netfilter >/etc/modules-load.d/aerolvm-br_netfilter.conf && modprobe br_netfilter']
          securityContext: { privileged: true }
      containers:
        - name: loaded
          image: %[1]s
          command: [sleep, infinity]
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          resources:
            requests: { cpu: 1m, memory: 8Mi }
            limits: { memory: 32Mi }
`, image)
	return b.String()
}

func k8sSortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// k8sYAMLString is s as a quoted YAML scalar (JSON is YAML), so no value
// from a flag can break the file it goes in.
func k8sYAMLString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// chartValues is the chart's own values (helm show values), read once.
func (i *k8sInstaller) chartValues(ctx context.Context) (map[string]any, error) {
	if i.chartVals != nil {
		return i.chartVals, nil
	}
	args := []string{"show", "values", i.o.chart}
	if i.o.chartVersion != "" {
		args = append(args, "--version", i.o.chartVersion)
	}
	raw, err := i.env.helm(ctx, args...)
	if err != nil {
		return nil, err
	}
	v := map[string]any{}
	if err := yaml.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	i.chartVals = v
	return v, nil
}

// checkVaultCAValue refuses --vault-ca-file with a chart whose values
// have no cluster.orchestrator.remote.dataRing.vaultCASecret: its
// operator would leave the CA out, and every gateway and worker would
// fail on the Vault server's certificate. It asks the chart what it
// has, not its version: a chart from main, or a release candidate, has
// the value before its appVersion says a newer release.
func (i *k8sInstaller) checkVaultCAValue(ctx context.Context) error {
	if len(i.o.vaultCA) == 0 {
		return nil
	}
	v, err := i.chartValues(ctx)
	if err != nil {
		return fmt.Errorf("reading the chart's values: %w", err)
	}
	ring, _ := k8sDig(v, "cluster", "orchestrator", "remote", "dataRing").(map[string]any)
	if _, ok := ring["vaultCASecret"]; !ok {
		return fmt.Errorf("the chart %s (release %s) has no cluster.orchestrator.remote.dataRing.vaultCASecret, so its operator cannot give the cell's pods the CA --vault-ca-file names: use a chart that has it (after v0.8.1)", i.o.chart, i.chartApp)
	}
	return nil
}

// cellControlUse is what the cell's own gateways and operator ask for, by
// the chart's values and yours: on shared nodes they may land beside a
// worker, and on a one-node cluster they must. Not there yet on a first
// run, so they are set aside here, the same on every run.
func (i *k8sInstaller) cellControlUse(ctx context.Context, cust map[string]any) (k8sDSUse, error) {
	def, err := i.chartValues(ctx)
	if err != nil {
		return k8sDSUse{}, fmt.Errorf("reading the chart's values: %w", err)
	}
	// Copies: a merge writes into the maps it merges into.
	v := map[string]any{}
	k8sMergeValues(v, k8sCopyValues(def))
	k8sMergeValues(v, k8sCopyValues(cust))
	var use k8sDSUse
	add := func(n int64, req any) {
		use.milli += n * k8sQuantityMilli(fmt.Sprint(k8sDig(req, "cpu")))
		mib, _ := k8sQuantityMiB(fmt.Sprint(k8sDig(req, "memory")))
		use.mib += n * mib
	}
	add(k8sNum(k8sDig(v, "cluster", "gateways", "minReplicas")), k8sDig(v, "cluster", "gateways", "resources", "requests"))
	if on, ok := k8sDig(v, "cluster", "operator", "enabled").(bool); !ok || on {
		req := k8sDig(v, "cluster", "operator", "resources", "requests")
		if k8sDigStr(v, "cluster", "operator", "scope") == "cluster" && k8sDig(v, "cluster", "operator", "clusterResources", "requests") != nil {
			req = k8sDig(v, "cluster", "operator", "clusterResources", "requests")
		}
		add(k8sNum(k8sDig(v, "cluster", "operator", "replicas")), req)
	}
	return use, nil
}

// chartImage is the release's aerolvm image as the chart names it, by
// digest when the chart pins one: the chart's values, then the image
// keys of the values files.
func (i *k8sInstaller) chartImage(ctx context.Context) (string, error) {
	if i.image != "" {
		return i.image, nil
	}
	v, err := i.chartValues(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the chart's image: %w", err)
	}
	img, _ := k8sCopyValues(v)["image"].(map[string]any)
	if img == nil {
		img = map[string]any{}
	}
	cust, err := k8sReadValues(i.o.values)
	if err != nil {
		return "", err
	}
	if c, ok := cust["image"].(map[string]any); ok {
		for k, x := range c {
			img[k] = x
		}
	}
	i.image = k8sImageFrom(img, i.chartApp)
	return i.image, nil
}

// k8sImageFrom is the aerolvm image from the chart's image values, as
// the chart's templates name it: the registry's aerolvm at the tag, or
// at the release with the chart's digest when neither is changed.
func k8sImageFrom(v map[string]any, app string) string {
	reg, _ := v["registry"].(string)
	tag, _ := v["tag"].(string)
	if reg == "" {
		reg = "ghcr.io/aerol-ai"
	}
	digest := ""
	if reg == "ghcr.io/aerol-ai" && tag == "" {
		if d, ok := v["digests"].(map[string]any); ok {
			digest, _ = d["aerolvm"].(string)
		}
	}
	if tag == "" {
		tag = app
	}
	img := strings.TrimRight(reg, "/") + "/aerolvm:" + tag
	if digest != "" {
		img += "@" + digest
	}
	return img
}

// certManager uses a cert-manager that is there, or installs the pinned
// one with its own approval of requests off, so approver-policy approves
// by policy alone. One it installed it keeps up to date on a re-run.
func (i *k8sInstaller) certManager(ctx context.Context) error {
	found := i.cmFound
	ours := i.mark.data["cert-manager"] == "installed"
	i.cmNamespace, i.cmAccount = "cert-manager", "cert-manager"
	if found != nil {
		i.cmNamespace, i.cmAccount = found.namespace, found.account
		// The policies and the CAs' approval trust the controller's
		// account. As default, that is every pod in its namespace that
		// names no account: its real identity, so no wider, but shared
		// (#2774).
		if found.account == "default" {
			i.step("warning: cert-manager runs as the default account of namespace %s, so the cell's approval policies also accept requests from any other pod there that runs as default: give its controller an account of its own", found.namespace)
		}
	}
	if found == nil && !ours && k8sHasCRD(ctx, i.env, "certificates.cert-manager.io") {
		return errors.New("cert-manager's CRDs are here, but no controller with the labels app.kubernetes.io/name=cert-manager and app.kubernetes.io/component=controller: one installed another way, or half removed. The install takes no such cert-manager over: label its controller, or remove what is left of it, then run this again")
	}
	if found != nil && !ours {
		if c, err := release.CompareVersions(found.version, k8sCertManagerMin); err == nil && c < 0 {
			return fmt.Errorf("cert-manager %s in namespace %s is too old: the cell needs %s or later. Upgrade it, then run this again", found.version, found.namespace, k8sCertManagerMin)
		} else if err != nil {
			i.step("warning: cert-manager in namespace %s has no version this can read (%q); using it", found.namespace, found.version)
		}
		i.step("cert-manager %s is there (namespace %s): using it", found.version, found.namespace)
		if i.mark.data["cert-manager"] == "" {
			i.mark.data["cert-manager"] = "found"
		}
		if all, err := k8sCertManagerApprovesAll(ctx, i.env); err == nil && all {
			i.step("warning: cert-manager approves every certificate request itself, so the policies cannot keep the cell's root for the operator alone: anyone who may make a CertificateRequest can get a CA under it. Turn its approver off (its Helm value disableAutoApproval: true) and run this again")
		}
		return i.writeMarker(ctx)
	}
	i.step("installing cert-manager %s", k8sCertManagerVersion)
	i.mark.data["cert-manager"] = "installed"
	if err := i.writeMarker(ctx); err != nil {
		return err
	}
	file, err := i.certManagerManifest(ctx)
	if err != nil {
		return err
	}
	if err := i.write(ctx, "apply", "--server-side", "--force-conflicts", "-f", file); err != nil {
		return err
	}
	return i.write(ctx, "-n", "cert-manager", "wait", "--for=condition=Available", "deployment", "--all", "--timeout=5m")
}

type k8sFoundCertManager struct{ namespace, version, account string }

// k8sFindCertManager is the cert-manager controller in the cluster, nil
// when there is none.
func k8sFindCertManager(ctx context.Context, env k8sEnv) (*k8sFoundCertManager, error) {
	raw, err := env.kubectl(ctx, "get", "deployments", "-A", "-l", "app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("looking for cert-manager: %w", err)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string            `json:"name"`
				Namespace string            `json:"namespace"`
				Labels    map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						ServiceAccountName string `json:"serviceAccountName"`
						Containers         []struct {
							Image string `json:"image"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("looking for cert-manager: %v", err)
	}
	if len(list.Items) == 0 {
		return nil, nil
	}
	// One controller only. The bindings, the approval policies and the
	// CAs' one-time approval follow this controller's namespace and
	// account, while the CA namespace (k8sCertManagerArgs) merges the
	// flags of every controller-labelled Deployment: with two, a second
	// one could steer what the first is trusted for (#2774).
	if len(list.Items) > 1 {
		var names []string
		for _, it := range list.Items {
			names = append(names, it.Metadata.Namespace+"/"+it.Metadata.Name)
		}
		return nil, fmt.Errorf("there are %d cert-manager controllers (Deployments labelled app.kubernetes.io/name=cert-manager, app.kubernetes.io/component=controller: %s). The install trusts one controller's account for the cell's CAs: keep one, or take the labels off the others, then run this again",
			len(list.Items), strings.Join(names, ", "))
	}
	it := list.Items[0]
	v := it.Metadata.Labels["app.kubernetes.io/version"]
	if v == "" && len(it.Spec.Template.Spec.Containers) > 0 {
		img := it.Spec.Template.Spec.Containers[0].Image
		img, _, _ = strings.Cut(img, "@")
		if j := strings.LastIndex(img, ":"); j >= 0 {
			v = img[j+1:]
		}
	}
	// A pod template that names no account runs as the namespace's default.
	account := it.Spec.Template.Spec.ServiceAccountName
	if account == "" {
		account = "default"
	}
	return &k8sFoundCertManager{namespace: it.Metadata.Namespace, version: v, account: account}, nil
}

// certManagerManifest is the pinned manifest with approval off, in a
// file: --cert-manager-manifest's, or downloaded. Either way its checksum
// must be the pinned one.
func (i *k8sInstaller) certManagerManifest(ctx context.Context) (string, error) {
	var raw []byte
	var err error
	if i.o.certManagerFile != "" {
		raw, err = os.ReadFile(i.o.certManagerFile)
	} else {
		raw, err = i.env.fetch(ctx, k8sCertManagerURL)
	}
	if err != nil {
		return "", fmt.Errorf("reading the cert-manager %s manifest: %w", k8sCertManagerVersion, err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != k8sCertManagerSHA256 {
		return "", fmt.Errorf("the cert-manager %s manifest has checksum %x, not the pinned %s", k8sCertManagerVersion, sum, k8sCertManagerSHA256)
	}
	off, err := k8sApprovalOff(raw)
	if err != nil {
		return "", err
	}
	file := filepath.Join(i.o.workDir, "cert-manager.yaml")
	if err := os.WriteFile(file, off, 0o600); err != nil {
		return "", err
	}
	return file, nil
}

// approverPolicy installs approver-policy, unless one is there that this
// install did not put in (its approveSignerNames are its owner's: they
// must list the cell's issuers, which this only says), then the cell's
// policies. Its webhook checks each policy, and may answer a little
// after its pod is ready, so the policies are tried for a minute.
func (i *k8sInstaller) approverPolicy(ctx context.Context) error {
	o := i.o
	raw, err := i.env.kubectl(ctx, "get", "deployments", "-A", "-l", "app.kubernetes.io/name=cert-manager-approver-policy", "-o", "name")
	if err != nil {
		return fmt.Errorf("looking for approver-policy: %w", err)
	}
	ours := i.mark.data["approver-policy"] == "installed"
	dp, root := i.issuers()
	if strings.TrimSpace(string(raw)) == "" && !ours && k8sHasCRD(ctx, i.env, "certificaterequestpolicies.policy.cert-manager.io") {
		return errors.New("approver-policy's CRD is here, but no deployment labelled app.kubernetes.io/name=cert-manager-approver-policy: one installed another way, or half removed. The install takes no such approver-policy over: label it, or remove what is left of it, then run this again")
	}
	if strings.TrimSpace(string(raw)) != "" && !ours {
		if i.mark.data["approver-policy"] == "" {
			i.mark.data["approver-policy"] = "found"
		}
		i.step("approver-policy is there: using it. Its approveSignerNames must list %s and %s", root.signer(o.namespace), dp.signer(o.namespace))
		if err := i.writeMarker(ctx); err != nil {
			return err
		}
	} else {
		i.step("installing approver-policy %s", k8sApproverPolicyVersion)
		i.mark.data["approver-policy"] = "installed"
		if err := i.writeMarker(ctx); err != nil {
			return err
		}
		chart := filepath.Join(o.workDir, "cert-manager-approver-policy-"+k8sApproverPolicyVersion+".tgz")
		if !o.dryRun {
			if _, err := i.env.helm(ctx, "pull", k8sApproverPolicyChartRef, "--version", k8sApproverPolicyVersion, "-d", o.workDir); err != nil {
				return err
			}
			body, err := os.ReadFile(chart)
			if err != nil {
				return err
			}
			if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != k8sApproverPolicySHA256 {
				return fmt.Errorf("the approver-policy %s chart has checksum %x, not the pinned %s", k8sApproverPolicyVersion, sum, k8sApproverPolicySHA256)
			}
		}
		values := filepath.Join(o.workDir, "values-approver-policy.yaml")
		if err := i.writeFile(values, k8sApproverPolicyValues(o.namespace, root, dp, o.domain != "")); err != nil {
			return err
		}
		if err := i.helmWrite(ctx, "upgrade", "--install", k8sApproverRelease, chart, "--namespace", "cert-manager",
			"-f", values, "--wait", "--timeout", "5m"); err != nil {
			return err
		}
	}
	i.step("writing the cell's certificate approval policies")
	policies := k8sApprovalPolicies(o.namespace, o.workerNamespace, root, dp, i.cmNamespace, i.cmAccount)
	if o.domain != "" {
		policies += k8sEdgeApprovalPolicy(o.namespace, o.domain, i.cmNamespace, i.cmAccount)
	}
	var last error
	for try := 0; try < 12; try++ {
		if last = i.apply(ctx, policies, "apply", "-f", "-"); last == nil {
			return nil
		}
		if err := i.sleep(ctx); err != nil {
			return err
		}
	}
	return last
}

func (i *k8sInstaller) issuers() (dp, root k8sIssuerRef) {
	if i.o.ca == "existing" {
		return i.o.dataPlaneIssuer, i.o.rootIssuer
	}
	return k8sIssuerRef{"ClusterIssuer", "aerolvm-data-plane-ca"}, k8sIssuerRef{"ClusterIssuer", "aerolvm-root"}
}

func (i *k8sInstaller) writeFile(path, body string) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would write %s:\n%s", path, body)
		return nil
	}
	return os.WriteFile(path, []byte(body), 0o600)
}

// cas makes the cell's root and data-plane CAs (--ca new), or checks the
// issuers you bring (--ca existing), then writes the chain the operator
// sends with the signed sub-CA, and works out the data-plane pin.
func (i *k8sInstaller) cas(ctx context.Context) error {
	o := i.o
	var chain []*x509.Certificate
	if o.ca == "existing" {
		for _, ref := range []k8sIssuerRef{o.dataPlaneIssuer, o.rootIssuer} {
			args := []string{"get", "clusterissuers.cert-manager.io", ref.name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`}
			if ref.kind == "Issuer" {
				args = []string{"-n", o.namespace, "get", "issuers.cert-manager.io", ref.name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`}
			}
			st, err := i.env.kubectl(ctx, args...)
			if err != nil {
				return fmt.Errorf("reading issuer %s: %w", ref, err)
			}
			if strings.TrimSpace(string(st)) != "True" {
				return fmt.Errorf("issuer %s is not Ready", ref)
			}
		}
		chain = o.caChain
		if i.mark.data["cas"] == "" {
			i.mark.data["cas"] = "existing"
		}
		if err := i.writeMarker(ctx); err != nil {
			return err
		}
	} else {
		caNS, err := k8sCertManagerClusterNS(ctx, i.env)
		if err != nil || caNS == "" {
			caNS = "cert-manager"
		}
		i.step("making the cell's root and data-plane CAs (in namespace %s)", caNS)
		i.mark.data["cas"] = "new"
		i.mark.data["ca-namespace"] = caNS
		// A root cert-manager made (an install before v0.8.3) stays
		// cert-manager's, and it keeps renewing it. A root Secret that is
		// there stays too, whoever made it. Else this install makes the
		// root, with a path length (makeRoot, #2783); the record says so
		// first, as it is written before each thing is made.
		cmRoot, haveRoot, err := i.rootThere(ctx, caNS)
		if err != nil {
			return err
		}
		if !cmRoot && !haveRoot {
			i.mark.data["root"] = k8sRootOwn
		}
		if err := i.writeMarker(ctx); err != nil {
			return err
		}
		certs := []string{"aerolvm-data-plane-ca"}
		manifest := k8sCAIssuers(o.cellName, caNS)
		if cmRoot {
			certs = []string{"aerolvm-root", "aerolvm-data-plane-ca"}
			manifest = k8sNewCAs(o.cellName, caNS)
		} else if !haveRoot {
			if err := i.makeRoot(ctx, caNS); err != nil {
				return err
			}
		}
		if err := i.apply(ctx, manifest, "apply", "-f", "-"); err != nil {
			return err
		}
		if o.dryRun {
			fmt.Fprintf(i.plan, "would approve the CAs' certificate requests (%s), once, and wait for them\n", strings.Join(certs, ", "))
			fmt.Fprintf(i.plan, "would write Secret %s/%s, key ca.crt: the data-plane CA, then the root (certificates only)\n", o.namespace, k8sChainSecret)
			i.pin = "sha256:<the new data-plane CA's key>"
			return nil
		}
		waits := []string{"-n", caNS, "wait"}
		for _, cert := range certs {
			if err := i.approveTrialCA(ctx, caNS, cert); err != nil {
				return err
			}
			waits = append(waits, "certificate/"+cert)
		}
		if err := i.write(ctx, append(waits, "--for=condition=Ready", "--timeout=5m")...); err != nil {
			return err
		}
		if !i.casApproved {
			// The approval is this run's, once: a later run approves none.
			i.mark.data["cas-approved"] = i.now().UTC().Format(time.RFC3339)
			if err := i.writeMarker(ctx); err != nil {
				return err
			}
		}
		for _, s := range []string{"aerolvm-data-plane-ca", "aerolvm-root-ca"} {
			raw, err := i.env.kubectl(ctx, "-n", caNS, "get", "secret", s, "-o", `jsonpath={.data.tls\.crt}`)
			if err != nil {
				return err
			}
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
			if err != nil {
				return fmt.Errorf("secret %s/%s: tls.crt: %v", caNS, s, err)
			}
			certs, err := k8sPEMCerts(der)
			if err != nil || len(certs) == 0 {
				return fmt.Errorf("secret %s/%s: tls.crt holds no certificate", caNS, s)
			}
			chain = append(chain, certs[0])
		}
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would write Secret %s/%s, key ca.crt: the data-plane CA, then the root (certificates only)\n", o.namespace, k8sChainSecret)
		i.pin = k8sSPKIPin(chain[0])
		return nil
	}
	i.pin = k8sSPKIPin(chain[0])
	var pemChain bytes.Buffer
	for _, c := range chain {
		_ = pem.Encode(&pemChain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return i.secret(ctx, o.namespace, k8sChainSecret, "ca.crt", pemChain.Bytes(), false)
}

// k8sSPKIPin is rolePins' form of a CA's key: the SHA-256 of its
// SubjectPublicKeyInfo.
func k8sSPKIPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func k8sPEMCerts(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			return out, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

func (i *k8sInstaller) keyStoreSecrets(ctx context.Context) error {
	o := i.o
	i.step("writing the data ring's key store settings (%s)", o.keyStore)
	if err := i.settings(ctx, o.namespace, k8sKeyStoreSecret, o.keyStoreSettings()); err != nil {
		return err
	}
	if o.provider() != "vault" {
		return nil
	}
	if len(o.vaultCA) > 0 {
		if err := i.secret(ctx, o.namespace, k8sVaultCASecret, "ca.crt", o.vaultCA, false); err != nil {
			return err
		}
	}
	return i.secret(ctx, o.namespace, k8sVaultTokenSecret, "token", o.vaultToken, false)
}

func (i *k8sInstaller) enrollmentToken(ctx context.Context) error {
	if i.enrolled {
		i.step("the cell has linked to Aerol: its enrollment token is spent and stays out of the cluster")
		return nil
	}
	i.step("handing the enrollment token to the cluster")
	return i.secret(ctx, i.o.namespace, k8sTokenSecret, "token", i.o.token, false)
}

// writeValues writes the remote cell's values, given to helm after your
// own files.
func (i *k8sInstaller) writeValues(ctx context.Context) error {
	i.valuesFile = filepath.Join(i.o.workDir, "values-managed.yaml")
	return i.writeFile(i.valuesFile, i.managedValues())
}

func (i *k8sInstaller) managedValues() string {
	o := i.o
	var b strings.Builder
	q := k8sYAMLString
	b.WriteString("mode: cluster\nidentity:\n  enabled: true\n")
	if len(o.identityFile) > 0 {
		// Quoted as one scalar: the file's own text cannot break this one.
		fmt.Fprintf(&b, "  file:\n    content: %s\n", q(string(o.identityFile)))
	}
	if o.keyStore == "awskms" {
		// The gateways' and workers' accounts reach KMS through IRSA.
		fmt.Fprintf(&b, "audit:\n  credentials:\n    serviceAccount:\n      create: true\n      annotations: { eks.amazonaws.com/role-arn: %s }\n", q(o.kmsRole))
	}
	if i.pool != nil {
		b.WriteString("worker:\n  defaultRuntime: gvisor\n")
	}
	b.WriteString("cluster:\n")
	if !i.custZones && len(o.zones) > 0 {
		zs := make([]string, 0, len(o.zones))
		for _, z := range o.zones {
			zs = append(zs, q(z))
		}
		fmt.Fprintf(&b, "  zones: [%s]\n", strings.Join(zs, ", "))
	}
	if t := i.gatewayType(); t != "" {
		fmt.Fprintf(&b, "  gateways:\n    service:\n      type: %s\n", t)
	}
	if p := i.pool; p != nil {
		fmt.Fprintf(&b, "  workerPools:\n    - name: %s\n      runtimes: [gvisor]\n", p.name)
		if len(p.selector) > 0 {
			b.WriteString("      nodeSelector:\n")
			for _, k := range k8sSortedKeys(p.selector) {
				fmt.Fprintf(&b, "        %s: %s\n", q(k), q(p.selector[k]))
			}
		}
		if len(p.tolerations) > 0 {
			b.WriteString("      tolerations:\n")
			for _, t := range p.tolerations {
				fmt.Fprintf(&b, "        - { key: %s, operator: Equal, value: %s, effect: %s }\n", q(t.Key), q(t.Value), q(t.Effect))
			}
		}
		fmt.Fprintf(&b, "      machine: { cpu: %d, memoryGiB: %d, allocatableMemoryMiB: %d }\n      minWorkers: %d\n      maxWorkers: %d\n      provisioner: none\n",
			p.cpu, p.gib, p.allocMiB, i.poolSize, i.poolSize)
	}
	dp, root := i.issuers()
	fmt.Fprintf(&b, `  externalCA:
    issuerRef: { kind: %s, name: %s }
    rolePins:
      dataPlane: [%s]
  orchestrator:
    remote:
      apiURL: %s
      joinURL: %s
      endpoints: [%s]
      enrollmentTokenSecret: %s
      enrollURL: %s
      dataPlaneCASecret: %s
      dataRing:
        wrappedKeySecret: %s
        keyStoreSecret: %s
        provider: %s
`, dp.kind, dp.name, q(i.pin), q(o.apiURL), q(o.joinURL), k8sQuotedList(o.endpoints), k8sTokenSecret, q(o.enrollURL),
		k8sChainSecret, i.ring(), k8sKeyStoreSecret, o.provider())
	if o.provider() == "vault" {
		fmt.Fprintf(&b, "        vaultTokenSecret: %s\n", k8sVaultTokenSecret)
		if len(o.vaultCA) > 0 {
			fmt.Fprintf(&b, "        vaultCASecret: %s\n", k8sVaultCASecret)
		}
	}
	fmt.Fprintf(&b, "      subCAIssuerRef: { kind: %s, name: %s }\n", root.kind, root.name)
	if o.domain != "" {
		// The edge: the name under Aerol's zone (records: aerol), and the
		// acme-dns login the enrollment trade brings.
		fmt.Fprintf(&b, "edge:\n  enabled: true\n  domain: %s\n  records: aerol\n  acmeDNS:\n    host: %s\n    loginSecret: aerolvm-acme-dns-login\n", q(o.domain), q(o.acmeDNSHost))
	}
	return b.String()
}

// gatewayType is the gateways' Service type this install sets: the
// flag's, else ClusterIP unless your values set one. A remote cell's
// gateways serve plain HTTP without an edge, which must not face the
// internet, so a load balancer is only on request.
func (i *k8sInstaller) gatewayType() string {
	switch i.o.gatewayService {
	case "loadbalancer":
		return "LoadBalancer"
	case "nodeport":
		return "NodePort"
	case "clusterip":
		return "ClusterIP"
	}
	if i.custGateway {
		return ""
	}
	return "ClusterIP"
}

func k8sQuotedList(xs []string) string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, k8sYAMLString(x))
	}
	return strings.Join(out, ", ")
}

func (i *k8sInstaller) valueArgs() []string {
	var args []string
	for _, f := range i.o.values {
		args = append(args, "-f", f)
	}
	return append(args, "-f", i.valuesFile)
}

// preflight runs `aerolvm k8s preflight` on the values helm will get,
// with the Secrets in place, and stops on a failed row. The data ring is
// made after helm (its pod runs under the workers' account), so its row
// may not pass yet.
func (i *k8sInstaller) preflight(ctx context.Context) error {
	o := i.o
	if o.noPreflight {
		return nil
	}
	if o.dryRun {
		accept := ""
		if o.acceptUnenforcedNP {
			accept = " " + k8sNetpolAccept
		}
		fmt.Fprintf(i.plan, "would run: aerolvm k8s preflight --namespace %s --release %s --chart %s --version %s %s%s\n",
			o.namespace, o.release, o.chart, o.chartVersion, strings.Join(i.valueArgs(), " "), accept)
		fmt.Fprintln(i.plan, k8sNetpolPlan(o))
		return nil
	}
	i.step("running k8s preflight")
	po := k8sPreflightOptions{namespace: o.namespace, release: o.release, chart: o.chart, version: o.chartVersion,
		values: append(slices.Clone(o.values), i.valuesFile), noProbes: o.noProbes, probeTimeout: o.probeTimeout,
		probeNS: k8sProbeNamespace(), probeNSAsked: new(atomic.Bool), acceptUnenforcedNP: o.acceptUnenforcedNP}
	var failed []string
	unenforced, enforced := false, false
	for _, ch := range k8sInstallPreflight(ctx, i.env, po) {
		enforced = enforced || ch.Name == k8sRuleNetpol && ch.Result == k8sPass
		switch {
		case ch.Name == k8sRuleNetpol && ch.Result == k8sWarn:
			unenforced = true
			i.step("warning: preflight: %s: %s", ch.Name, ch.Detail)
		case ch.Result == k8sFail && i.ringPending(ch):
			i.step("preflight: %s: the data ring comes after helm", ch.Name)
		case ch.Result == k8sFail:
			failed = append(failed, ch.Name+": "+ch.Detail)
		case ch.Result == k8sWarn:
			i.step("warning: preflight: %s: %s", ch.Name, ch.Detail)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("k8s preflight failed, so nothing was installed with helm:\n  - %s", strings.Join(failed, "\n  - "))
	}
	return i.recordNetpol(ctx, unenforced, enforced)
}

// k8sInstallPreflight is the preflight the install runs: k8sPreflight,
// which tests stand in for.
var k8sInstallPreflight = k8sPreflight

// k8sNetpolPlan is the dry run's line for the NetworkPolicy check.
func k8sNetpolPlan(o *k8sInstallOptions) string {
	switch {
	case o.noProbes:
		return "would not check, in the default mode, that the network plugin enforces NetworkPolicy: --no-probes"
	case o.acceptUnenforcedNP:
		return "would check, in the default mode, that the network plugin enforces NetworkPolicy (two probe pods, one under a deny-all policy), and go on if it does not (" + k8sNetpolAccept + "), noting that in the install record"
	}
	return "would check, in the default mode, that the network plugin enforces NetworkPolicy (two probe pods, one under a deny-all policy), and stop if it does not"
}

// recordNetpol notes in the install record that the network plugin does
// not enforce NetworkPolicy and that this was accepted
// (--accept-unenforced-network-policy), or takes the note off once a run
// finds it enforced: only a PASS does, never a row that proved nothing (a
// SKIP, --no-probes, pod mode).
func (i *k8sInstaller) recordNetpol(ctx context.Context, unenforced, enforced bool) error {
	const key = "network-policy"
	switch {
	case unenforced && i.mark.data[key] != k8sNetpolAccepted:
		i.mark.data[key] = k8sNetpolAccepted
	case enforced && i.mark.data[key] != "":
		delete(i.mark.data, key)
	default:
		return nil
	}
	return i.writeMarker(ctx)
}

// k8sNetpolAccepted is the install record's note of an accepted network
// plugin that does not enforce NetworkPolicy.
const k8sNetpolAccepted = "not enforced; accepted with " + k8sNetpolAccept

// ringPending is the one preflight failure expected before helm: the
// wrapped data ring is not there yet, as the install makes it after helm.
func (i *k8sInstaller) ringPending(ch k8sCheck) bool {
	return !i.ringExists && strings.Contains(ch.Detail, i.ring()) && strings.Contains(ch.Detail, "not")
}

func (i *k8sInstaller) helmInstall(ctx context.Context) error {
	o := i.o
	i.step("installing AerolVM %s (chart %s)", i.chartApp, o.chart)
	args := []string{"upgrade", "--install", o.release, o.chart}
	if o.chartVersion != "" {
		args = append(args, "--version", o.chartVersion)
	}
	args = append(args, "--namespace", o.namespace)
	args = append(args, i.valueArgs()...)
	args = append(args, "--wait", "--timeout", "10m")
	if o.kubeContext != "" {
		args = append(args, "--kube-context", o.kubeContext)
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would run: helm %s\n", strings.Join(args, " "))
		return nil
	}
	_, err := i.env.helm(ctx, args...)
	// Whether helm ended well or not: once it has made the worker
	// namespace, uninstall must delete it.
	if i.workerNSNew {
		if rerr := i.recordWorkerNamespace(ctx); rerr != nil && err == nil {
			err = rerr
		}
	}
	return err
}

// ringWrap makes the cell's data ring, once: a pod makes a new ring,
// wraps it with the key store and hands back only the wrapped file. The
// plain ring never leaves the pod, and this install holds no right on the
// key. Only when the cell has no ring: a second would split it.
func (i *k8sInstaller) ringWrap(ctx context.Context) error {
	o := i.o
	if i.ringExists {
		return nil
	}
	i.step("wrapping a new data ring with the cell's key store")
	// AWS KMS: the pod runs as the nodes' account the chart made for this
	// release (managedValues), which carries the KMS role. The account's
	// name follows the release: another name would be no account, or
	// another release's.
	podNS, sa, tokenSecret, caSecret := o.workerNamespace, k8sNodeServiceAccount(o.release), "", ""
	if o.provider() == "vault" {
		// The pod reads the Vault token (and CA) from their Secrets, which
		// a pod can mount only in its own namespace.
		podNS, sa, tokenSecret = o.namespace, "", k8sVaultTokenSecret
		if len(o.vaultCA) > 0 {
			caSecret = k8sVaultCASecret
		}
	}
	image := "<the release's aerolvm image>"
	if !o.dryRun {
		raw, err := i.helm(ctx, "get", "values", o.release, "--namespace", o.namespace, "--all", "-o", "json")
		if err != nil {
			return err
		}
		var v struct {
			Image map[string]any `json:"image"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("reading the release's image: %v", err)
		}
		image = k8sImageFrom(v.Image, i.chartApp)
	}
	pod := k8sRingWrapPod(podNS, sa, image, o.keyStoreSettings(), tokenSecret, caSecret)
	if err := i.write(ctx, "-n", podNS, "delete", "pod", k8sRingPodName, "--ignore-not-found"); err != nil {
		return err
	}
	if err := i.apply(ctx, pod, "apply", "-f", "-"); err != nil {
		return err
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would create Secret %s/%s, key wrapped, from the pod's termination message (create only, never apply)\n", o.namespace, i.ring())
		return nil
	}
	phase := ""
	for try := 0; try < 120; try++ {
		raw, _ := i.env.kubectl(ctx, "-n", podNS, "get", "pod", k8sRingPodName, "-o", "jsonpath={.status.phase}")
		if phase = strings.TrimSpace(string(raw)); phase == "Succeeded" || phase == "Failed" {
			break
		}
		if err := i.sleep(ctx); err != nil {
			return err
		}
	}
	msg, err := i.env.kubectl(ctx, "-n", podNS, "get", "pod", k8sRingPodName, "-o", "jsonpath={.status.containerStatuses[0].state.terminated.message}")
	if err != nil {
		return err
	}
	if phase != "Succeeded" {
		// On a failure the message is the end of sandboxd's log.
		return fmt.Errorf("the data ring pod %s/%s is %s: %s", podNS, k8sRingPodName, cmpOrStr(phase, "not finished"), strings.TrimSpace(string(msg)))
	}
	if len(msg) == 0 {
		return fmt.Errorf("the data ring pod %s/%s handed back nothing", podNS, k8sRingPodName)
	}
	// Create only, never apply: if a ring appeared meanwhile, the create
	// fails and the cell keeps that ring.
	if err := i.secret(ctx, o.namespace, i.ring(), "wrapped", msg, true); err != nil {
		return err
	}
	i.ringExists = true
	return i.write(ctx, "-n", podNS, "delete", "pod", k8sRingPodName, "--ignore-not-found")
}

func cmpOrStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// budget is how long a wait may take: d, and never past by (unless by
// is zero). Under a minute left: one look, bound so a slow API server
// cannot use up the time the answer needs.
func (i *k8sInstaller) budget(d time.Duration, by time.Time) (timeout string, oneLook bool) {
	if !by.IsZero() {
		if left := by.Sub(i.now()); left < d {
			d = left
		}
	}
	if d < time.Minute {
		return "0s", true
	}
	return strconv.Itoa(int(d.Seconds())) + "s", false
}

// waitEnrolled waits until a gateway links (condition Enrolled). The
// token is spent then, so its copy in the cluster goes.
func (i *k8sInstaller) waitEnrolled(ctx context.Context) error {
	o := i.o
	i.step("waiting for the cell to link to Aerol")
	timeout, oneLook := i.budget(o.enrollTimeout, o.enrollBy)
	args := []string{"-n", o.namespace, "wait", "aerolcluster/" + o.cluster, "--for=condition=Enrolled", "--timeout=" + timeout}
	if oneLook {
		args = append(args, "--request-timeout=20s")
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would run: kubectl %s\nwould run: kubectl -n %s delete secret %s --ignore-not-found\n", strings.Join(args, " "), o.namespace, k8sTokenSecret)
		return nil
	}
	if _, err := i.env.kubectl(ctx, args...); err != nil {
		where, _ := i.env.kubectl(ctx, "-n", o.namespace, "get", "aerolcluster", o.cluster, "-o",
			`jsonpath={range .status.conditions[?(@.type=="Enrolled")]}{.reason}: {.message}{end}`)
		w := cmpOrStr(strings.TrimSpace(string(where)), "no Enrolled condition yet")
		waited := "after " + timeout
		if oneLook {
			waited = "no time was left to wait, so it looked once"
		}
		return &errK8sWaiting{why: "the cell has not linked to Aerol (" + waited + "): its enrollment is at " + w +
			". Run this again to keep waiting, or watch kubectl -n " + o.namespace + " get aerolcluster " + o.cluster}
	}
	return i.write(ctx, "-n", o.namespace, "delete", "secret", k8sTokenSecret, "--ignore-not-found")
}

// waitEdge waits for the edge's certificate, which comes through
// acme-dns once the cell has linked: the trade carries the acme-dns
// login. Without it https://<domain> serves nothing.
func (i *k8sInstaller) waitEdge(ctx context.Context) error {
	o := i.o
	if o.domain == "" {
		return nil
	}
	i.step("waiting for the edge's certificate")
	timeout, oneLook := i.budget(o.edgeTimeout, o.finishBy)
	args := []string{"-n", o.namespace, "wait", "certificate/aerolvm-edge", "--for=condition=Ready", "--timeout=" + timeout}
	if oneLook {
		args = append(args, "--request-timeout=20s")
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would run: kubectl %s\n", strings.Join(args, " "))
		return nil
	}
	if _, err := i.env.kubectl(ctx, args...); err != nil {
		why, _ := i.env.kubectl(ctx, "-n", o.namespace, "get", "certificate", "aerolvm-edge", "-o",
			`jsonpath={range .status.conditions[?(@.type=="Ready")]}{.reason}: {.message}{end}`)
		waited := "after " + timeout
		if oneLook {
			waited = "no time was left to wait, so it looked once"
		}
		return &errK8sWaiting{why: "the edge's certificate is not ready (" + waited + "): " + cmpOrStr(strings.TrimSpace(string(why)), "no Ready condition yet")}
	}
	return nil
}

// verify runs aerolvm k8s verify --no-probes: its probe sandboxes need an
// API token, and a remote cell's gateways make those only for someone who
// signed in there, which nobody has yet.
func (i *k8sInstaller) verify(ctx context.Context) error {
	o := i.o
	if o.noVerify {
		return nil
	}
	if o.dryRun {
		fmt.Fprintf(i.plan, "would run: aerolvm k8s verify --namespace %s --worker-namespace %s --release %s --no-probes\n", o.namespace, o.workerNamespace, o.release)
		return nil
	}
	i.step("checking the cell with k8s verify --no-probes")
	var failed []string
	for _, ch := range k8sVerify(ctx, i.env, k8sVerifyOptions{namespace: o.namespace, workerNamespace: o.workerNamespace,
		release: o.release, cluster: o.cluster, noProbes: true}) {
		switch ch.Result {
		case k8sFail:
			failed = append(failed, ch.Name+": "+ch.Detail)
		case k8sWarn:
			i.step("warning: verify: %s: %s", ch.Name, ch.Detail)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("the cell is linked, and k8s verify failed:\n  - %s", strings.Join(failed, "\n  - "))
	}
	return nil
}

// k8sReadValues merges your values files as helm does for maps (a later
// file's key wins; a list is replaced whole).
func k8sReadValues(files []string) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var v map[string]any
		if err := yaml.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		k8sMergeValues(out, v)
	}
	return out, nil
}

// k8sCopyValues copies the maps of v, so a merge into the copy leaves v
// as it was.
func k8sCopyValues(v map[string]any) map[string]any {
	out := make(map[string]any, len(v))
	for k, x := range v {
		if m, ok := x.(map[string]any); ok {
			x = k8sCopyValues(m)
		}
		out[k] = x
	}
	return out
}

func k8sMergeValues(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				k8sMergeValues(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

// k8sRefuseLabValues refuses a lab switch in your values: each makes a
// cell that trusts what a production cell must not.
func k8sRefuseLabValues(v map[string]any) error {
	remote := k8sDig(v, "cluster", "orchestrator", "remote")
	for _, k := range []string{"insecureAPI", "insecureDataRing", "insecureNoRolePins", "insecureSharedRing"} {
		if b, _ := k8sDig(remote, k).(bool); b {
			return fmt.Errorf("your values set cluster.orchestrator.remote.%s: a lab switch, which k8s install never sets. Take it out", k)
		}
	}
	if k8sDigStr(remote, "enrollmentSecret") != "" {
		return errors.New("your values set cluster.orchestrator.remote.enrollmentSecret: a cell that Aerol manages enrolls with its one-time enrollment token (--enrollment-token-file). Take it out")
	}
	if p := k8sDigStr(remote, "dataRing", "provider"); p == "pkcs11" {
		return errors.New("your values set dataRing.provider pkcs11, which the operator does not support yet: use --key-store vault, openbao or awskms")
	}
	return nil
}

// k8sRefuseKeyStoreValues refuses values the key store cannot work
// with. AWS KMS: the pod that wraps the data ring runs as the nodes'
// account (k8sNodeServiceAccount), which carries the KMS role, and the
// chart makes that account only in the default install mode
// (node-serviceaccount.yaml). With install.mode pod there is none, and
// the install would stop at the data ring, after the chart is in (#2774).
func k8sRefuseKeyStoreValues(v map[string]any, keyStore string) error {
	if keyStore == "awskms" && k8sDigStr(v, "install", "mode") == "pod" {
		return errors.New("your values set install.mode pod, and --key-store awskms wraps the data ring as the nodes' account, which the chart makes only in the default install mode: leave install.mode at default, or use --key-store vault or openbao")
	}
	return nil
}

// ring is the Secret that holds, or will hold, the cell's wrapped data
// ring (ringName, or k8sRingSecret before preflight has looked).
func (i *k8sInstaller) ring() string {
	if i.ringName != "" {
		return i.ringName
	}
	return k8sRingSecret
}
