package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// aerolvm k8s uninstall --managed: takes off what k8s install put on,
// and only that. cert-manager, approver-policy and zone labels go only
// where the install's record (k8sMarker) says it made them; one that was
// there before stays. It ends by looking for anything it made that is
// still in the cluster's API, and anything named aerol* on every node.

const k8sCheckNS = "aerolvm-uninstall-check"

type k8sUninstallOptions struct {
	kubeContext     string
	namespace       string
	workerNamespace string
	release         string
	cluster         string
	dryRun          bool
	// The two refusals each have their own override: one never lets the
	// other through.
	forceSandboxes   bool
	forceCertManager bool
	certManagerFile  string
	image            string
	workDir          string
	timeout          time.Duration
}

type k8sUninstaller struct {
	k8sInstaller
	u     *k8sUninstallOptions
	notes []string // what stays, and why
	// certSecrets are the Secrets of this release's Certificates, by
	// namespace, read before the release goes (cellCertSecrets).
	certSecrets map[string]map[string]bool
	// nsKinds are the API's namespaced, listable kinds, read once per run.
	nsKinds []string
	// nsUnreadGroups are the API groups kubectl api-resources could not
	// read (an aggregated API that is down), whose kinds keep every
	// namespace the install made: their objects could not be listed.
	nsUnreadGroups []string
	// keptCRDs is set when the AerolVM CRDs stay on purpose, as another
	// cell uses them: the leftover check then does not count them.
	keptCRDs bool
}

func runK8sUninstall(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("k8s uninstall")
	u := &k8sUninstallOptions{}
	var managed bool
	fs.BoolVar(&managed, "managed", false, "")
	fs.StringVar(&u.kubeContext, "kube-context", "", "")
	fs.StringVar(&u.namespace, "namespace", "aerolvm-system", "")
	// Empty unless given: the install's record names both (resolveNames).
	fs.StringVar(&u.workerNamespace, "worker-namespace", "", "")
	fs.StringVar(&u.release, "release", "aerolvm", "")
	fs.StringVar(&u.cluster, "cluster", "", "")
	fs.BoolVar(&u.dryRun, "dry-run", false, "")
	fs.BoolVar(&u.forceSandboxes, "force-sandboxes", false, "")
	fs.BoolVar(&u.forceCertManager, "force-cert-manager", false, "")
	var oldForce bool
	fs.BoolVar(&oldForce, "force", false, "")
	fs.StringVar(&u.certManagerFile, "cert-manager-manifest", "", "")
	fs.StringVar(&u.image, "node-check-image", "", "")
	fs.DurationVar(&u.timeout, "timeout", 10*time.Minute, "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "k8s", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "k8s", "unexpected argument %q", pos[0])
	}
	switch {
	case !managed:
		return a.usageError(c, "k8s", "k8s uninstall takes off a managed cell that k8s install put on: add --managed")
	case u.kubeContext == "" && !u.dryRun:
		return a.usageError(c, "k8s", "--kube-context is required: name the cluster to uninstall from, as kubectl config get-contexts lists it")
	case oldForce:
		return a.usageError(c, "k8s", "--force is two flags now: --force-sandboxes deletes sandboxes that still run, and --force-cert-manager deletes cert-manager objects the install did not make. Give the one you mean")
	case u.timeout <= 0:
		return a.usageError(c, "k8s", "--timeout must be more than 0")
	}
	if err := k8sCheckNames(map[string]string{"--namespace": u.namespace, "--worker-namespace": u.workerNamespace, "--release": u.release, "--cluster": u.cluster},
		k8sDNSLabel, "a Kubernetes name (lower case letters, digits and -, at most 63)"); err != nil {
		return a.usageError(c, "k8s", "%v", err)
	}
	if u.workDir, err = os.MkdirTemp("", "aerolvm-uninstall-"); err != nil {
		a.note("aerolvm: %v", err)
		return exitError
	}
	defer os.RemoveAll(u.workDir)
	env := k8sEnvFor(a, c, u.kubeContext)
	ctx, received, stop := a.notifySignals(ctx)
	defer stop()
	un := newK8sUninstaller(env, u, a.note, a.stdout)
	left, err := un.uninstall(ctx)
	if sig := received(); sig != nil {
		a.note("aerolvm: k8s uninstall stopped (%v); run it again to go on", sig)
		return signalExit(sig)
	}
	if err != nil {
		a.note("aerolvm: k8s uninstall: %v", err)
		return exitError
	}
	for _, n := range un.notes {
		a.note("aerolvm: %s", n)
	}
	if u.dryRun {
		a.note("aerolvm: dry run: nothing was changed")
		return exitOK
	}
	if len(left) > 0 {
		a.note("aerolvm: still there after the uninstall:\n  - %s", strings.Join(left, "\n  - "))
		return exitError
	}
	fmt.Fprintln(a.stdout, "nothing the install made is left")
	return exitOK
}

func newK8sUninstaller(env k8sEnv, u *k8sUninstallOptions, say func(string, ...any), plan io.Writer) *k8sUninstaller {
	o := &k8sInstallOptions{kubeContext: u.kubeContext, namespace: u.namespace, workerNamespace: u.workerNamespace,
		release: u.release, cluster: u.cluster, dryRun: u.dryRun, certManagerFile: u.certManagerFile, workDir: u.workDir,
		fieldManager: "aerolvm-install"}
	return &k8sUninstaller{k8sInstaller: k8sInstaller{env: env, o: o, say: say, plan: plan}, u: u}
}

// uninstall removes the cell, then returns what of it is still there.
func (un *k8sUninstaller) uninstall(ctx context.Context) ([]string, error) {
	u := un.u
	var err error
	if un.mark, err = k8sReadMarker(ctx, un.env, u.namespace, u.release); err != nil {
		return nil, fmt.Errorf("reading ConfigMap %s/%s: %w", k8sMarkerNS, k8sMarkerName(u.namespace, u.release), err)
	}
	if len(un.mark.data) == 0 {
		un.notes = append(un.notes, "no install record ("+k8sMarkerNS+"/"+un.mark.name+"): cert-manager, approver-policy and node labels stay, as nothing says this install put them in")
	}
	if err := un.resolveNames(ctx); err != nil {
		return nil, err
	}
	if err := un.refuseUnavailableAPIs(ctx); err != nil {
		return nil, err
	}
	crds, err := un.env.kubectl(ctx, "get", "crd", "aerolclusters.aerolvm.io", "aerolnodes.aerolvm.io", "--ignore-not-found", "-o", "name")
	if err != nil {
		return nil, fmt.Errorf("reading the AerolVM CRDs: %w", err)
	}
	haveCRDs := strings.TrimSpace(string(crds)) != ""
	if haveCRDs {
		if err := un.refuseSandboxes(ctx); err != nil {
			return nil, err
		}
	}
	if err := un.refuseForeignCM(ctx); err != nil {
		return nil, err
	}
	un.findImage(ctx)
	// Before helm takes the Certificates: their Secrets stay behind.
	un.certSecrets = un.cellCertSecrets(ctx)
	steps := []struct {
		what string
		run  func(context.Context) error
	}{
		{"the cell", func(ctx context.Context) error { return un.removeCell(ctx, haveCRDs) }},
		{"the namespaces", un.removeNamespaces},
		{"the chart's cluster objects", un.removeClusterObjects},
		{"the CAs and approval policies", un.removeCAs},
		{"approver-policy", un.removeApproverPolicy},
		{"cert-manager", un.removeCertManager},
		{"the zone labels", un.removeZoneLabels},
	}
	for _, s := range steps {
		if err := s.run(ctx); err != nil {
			return nil, fmt.Errorf("%s: %w", s.what, err)
		}
	}
	nodeLeft, err := un.checkNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("the node check: %w", err)
	}
	if err := un.write(ctx, "-n", k8sMarkerNS, "delete", "configmap", un.mark.name, "--ignore-not-found"); err != nil {
		return nil, err
	}
	if u.dryRun {
		return nil, nil
	}
	apiLeft, err := un.leftInAPI(ctx)
	if err != nil {
		return nil, err
	}
	return append(apiLeft, nodeLeft...), nil
}

// resolveNames settles the cell's AerolCluster and worker namespace: each
// flag when given, else the install's record, else the release's values
// (cluster.name, cluster.workerNamespace), else the chart's defaults. The
// record names what the install made, whatever the values called it, so
// the uninstall no longer deletes the chart's default name while the cell
// runs under another, and leaves the cell's objects behind as someone
// else's (#2784). A flag that disagrees with the record is refused before
// anything is deleted: it would be another cell's name.
func (un *k8sUninstaller) resolveNames(ctx context.Context) error {
	u := un.u
	var vals any
	values := func() any {
		if vals == nil {
			vals = map[string]any{}
			if raw, err := un.helm(ctx, "get", "values", u.release, "--namespace", u.namespace, "--all", "-o", "json"); err == nil {
				var v map[string]any
				if json.Unmarshal(raw, &v) == nil && v != nil {
					vals = v
				}
			}
		}
		return vals
	}
	for _, n := range []struct {
		flag, key, def string
		val            *string
		path           []string
	}{
		{"--cluster", "cluster", "aerolvm", &u.cluster, []string{"cluster", "name"}},
		{"--worker-namespace", "worker-namespace", "aerolvm-workers", &u.workerNamespace, []string{"cluster", "workerNamespace"}},
	} {
		rec := un.mark.data[n.key]
		switch {
		case *n.val != "" && rec != "" && rec != *n.val:
			return fmt.Errorf("%s %s, but the install record (%s/%s) says the install used %s: give %s %s, or leave %s out",
				n.flag, *n.val, k8sMarkerNS, un.mark.name, rec, n.flag, rec, n.flag)
		case *n.val != "":
		case rec != "":
			*n.val = rec
		default:
			*n.val = cmpOrStr(k8sDigStr(values(), n.path...), n.def)
		}
		if err := k8sCheckNames(map[string]string{n.flag: *n.val}, k8sDNSLabel, "a Kubernetes name (lower case letters, digits and -, at most 63)"); err != nil {
			return err
		}
	}
	un.o.cluster, un.o.workerNamespace = u.cluster, u.workerNamespace
	return nil
}

// refuseUnavailableAPIs stops the uninstall, before it changes anything,
// while an aggregated API is unavailable: an APIService whose Available
// condition is not True (a metrics-server that is down, say). Until API
// discovery is whole again no namespace can finish deleting, as the
// namespace controller cannot list every kind in it, and the uninstall
// deletes namespaces (the cell's, and its own node check's): it would
// wait out --timeout and fail half done (#2784). A dry run says what it
// would refuse.
func (un *k8sUninstaller) refuseUnavailableAPIs(ctx context.Context) error {
	raw, err := un.env.kubectl(ctx, "get", "apiservices", "-o", "json")
	if err != nil {
		return fmt.Errorf("reading the cluster's APIServices: %w", err)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Group   string          `json:"group"`
				Service json.RawMessage `json:"service"`
			} `json:"spec"`
			Status struct {
				Conditions []struct {
					Type    string `json:"type"`
					Status  string `json:"status"`
					Reason  string `json:"reason"`
					Message string `json:"message"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("reading the cluster's APIServices: %v", err)
	}
	var down []string
	for _, it := range list.Items {
		status, why := "", "it reports no Available condition"
		for _, c := range it.Status.Conditions {
			if c.Type == "Available" {
				status, why = c.Status, oneLine(cmpOrStr(c.Message, cmpOrStr(c.Reason, "Available is "+c.Status)))
			}
		}
		// A built-in API (no service behind it) is served by the API server
		// itself: with no condition yet, it is not down.
		aggregated := len(it.Spec.Service) > 0 && string(it.Spec.Service) != "null"
		if status == "True" || status == "" && !aggregated {
			continue
		}
		group := it.Spec.Group
		if group == "" {
			group = "core"
		}
		down = append(down, fmt.Sprintf("API group %s (APIService %s: %s)", group, it.Metadata.Name, why))
	}
	if len(down) == 0 {
		return nil
	}
	sort.Strings(down)
	msg := "the cluster's API discovery is not whole: " + strings.Join(down, "; ") +
		". No namespace can finish deleting until every APIService is available, so the uninstall would hang"
	if un.u.dryRun {
		fmt.Fprintf(un.plan, "would refuse: %s\n", msg)
		return nil
	}
	return fmt.Errorf("%s. Nothing was changed. Fix that API's service, or delete its APIService if nothing serves it any more, then run uninstall again", msg)
}

// refuseSandboxes stops the uninstall while sandboxes run, unless
// --force-sandboxes: they would end with no word to their users.
func (un *k8sUninstaller) refuseSandboxes(ctx context.Context) error {
	raw, err := un.env.kubectl(ctx, "-n", un.u.namespace, "get", "aerolnodes", "-o", "json")
	if err != nil {
		return fmt.Errorf("counting the cell's sandboxes: %w", err)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Sandboxes int `json:"sandboxes"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("counting the cell's sandboxes: %v", err)
	}
	n, where := 0, []string{}
	for _, it := range list.Items {
		if it.Status.Sandboxes > 0 {
			n += it.Status.Sandboxes
			where = append(where, fmt.Sprintf("%s: %d", it.Metadata.Name, it.Status.Sandboxes))
		}
	}
	if n == 0 {
		return nil
	}
	if un.u.forceSandboxes {
		un.step("warning: %d sandbox(es) still run (%s); --force-sandboxes deletes them with the cell", n, strings.Join(where, ", "))
		return nil
	}
	return fmt.Errorf("%d sandbox(es) still run on the cell (%s): end them first, or give --force-sandboxes to delete them with the cell", n, strings.Join(where, ", "))
}

// findImage is the image the node check runs: the install's record,
// the release's values, or --node-check-image.
func (un *k8sUninstaller) findImage(ctx context.Context) {
	if un.u.image != "" {
		un.image = un.u.image
		return
	}
	if img := un.mark.data["image"]; img != "" {
		un.image = img
		return
	}
	raw, err := un.helm(ctx, "get", "values", un.u.release, "--namespace", un.u.namespace, "--all", "-o", "json")
	if err != nil {
		return
	}
	var v struct {
		Image map[string]any `json:"image"`
	}
	if json.Unmarshal(raw, &v) == nil && v.Image != nil {
		meta, _ := un.helm(ctx, "get", "metadata", un.u.release, "--namespace", un.u.namespace, "-o", "json")
		var m struct {
			AppVersion string `json:"appVersion"`
		}
		_ = json.Unmarshal(meta, &m)
		un.image = k8sImageFrom(v.Image, m.AppVersion)
	}
}

// removeCell deletes the AerolCluster while the operator still runs, so
// it takes down its workers and gateways in order, then the release.
func (un *k8sUninstaller) removeCell(ctx context.Context, haveCRDs bool) error {
	u := un.u
	if haveCRDs {
		un.step("deleting AerolCluster %s/%s", u.namespace, u.cluster)
		if err := un.write(ctx, "-n", u.namespace, "delete", "aerolcluster", u.cluster, "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(u.timeout)); err != nil {
			un.step("warning: the AerolCluster did not go in time (%v); its finalizers are taken off below", err)
		}
	}
	if _, err := un.helm(ctx, "status", u.release, "--namespace", u.namespace); err == nil {
		un.step("helm uninstall %s", u.release)
		if err := un.helmWrite(ctx, "uninstall", u.release, "--namespace", u.namespace, "--wait", "--timeout", k8sSeconds(u.timeout)); err != nil {
			return err
		}
	}
	if !haveCRDs {
		return nil
	}
	// With the operator gone, nothing takes its finalizers off.
	for _, ns := range []string{u.namespace, u.workerNamespace} {
		raw, err := un.env.kubectl(ctx, "-n", ns, "get", "aerolclusters.aerolvm.io,aerolnodes.aerolvm.io", "-o", "name", "--ignore-not-found")
		if err != nil {
			continue
		}
		for _, obj := range strings.Fields(string(raw)) {
			if err := un.write(ctx, "-n", ns, "patch", obj, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`); err != nil {
				return err
			}
			if err := un.write(ctx, "-n", ns, "delete", obj, "--ignore-not-found", "--wait=false"); err != nil {
				return err
			}
		}
	}
	return nil
}

func k8sSeconds(d time.Duration) string { return fmt.Sprintf("%ds", int(d.Seconds())) }

// removeNamespaces deletes the cell's namespaces and waits for them: the
// worker pods stop with their grace period, so each worker's supervisor
// unmounts its sandboxes' mounts, and every firewall chain goes with the
// pod's own network namespace.
func (un *k8sUninstaller) removeNamespaces(ctx context.Context) error {
	u := un.u
	for _, n := range []struct{ ns, key string }{{u.workerNamespace, "worker-namespace-made"}, {u.namespace, "namespace-made"}, {k8sNodeSetupNS, "node-setup"}} {
		if un.mark.data[n.key] == "" || un.mark.data[n.key] == "found" {
			// Not made by the install (or no record says so): it stays,
			// less AerolVM's own objects in it. With no record at all, it
			// may be the install's: the note says so, and the leftover check
			// does not count it.
			noRecord := len(un.mark.data) == 0
			if n.ns == k8sNodeSetupNS {
				if noRecord {
					un.notes = append(un.notes, "namespace "+n.ns+" stays, if it is there: there is no install record, so it may be the install's. Delete it yourself if it is")
				}
				continue
			}
			if noRecord {
				un.notes = append(un.notes, "namespace "+n.ns+" stays: there is no install record, so it may be the install's. Delete it yourself if it is")
			} else {
				un.notes = append(un.notes, "namespace "+n.ns+" stays: the install did not make it (its record says "+cmpOrStr(un.mark.data[n.key], "nothing")+")")
			}
			if err := un.removeCellObjects(ctx, n.ns); err != nil {
				return err
			}
			continue
		}
		// Made by the install, but someone may have put things there since:
		// another release, another team. Those keep the namespace, and so
		// does a kind that could not be read: unread is never empty.
		others, unread, err := un.othersIn(ctx, n.ns)
		if err != nil {
			return fmt.Errorf("reading what is in namespace %s: %w", n.ns, err)
		}
		if len(others) > 0 || len(unread) > 0 {
			why := "namespace " + n.ns + " stays: the install made it, but "
			switch {
			case len(others) > 0:
				why += "it now holds objects that are not this release's (" + k8sNameList(others) + "). Move or delete them, then run uninstall again to delete the namespace"
			default:
				why += "these kinds in it could not be read (" + k8sNameList(unread) + "), so it is not known whether someone else's objects are there. Fix that, then run uninstall again to delete the namespace"
			}
			un.notes = append(un.notes, why)
			if u.dryRun {
				fmt.Fprintf(un.plan, "would keep namespace %s: %s\n", n.ns, strings.TrimPrefix(why, "namespace "+n.ns+" stays: "))
			}
			if n.ns != k8sNodeSetupNS {
				if err := un.removeCellObjects(ctx, n.ns); err != nil {
					return err
				}
			} else if err := un.write(ctx, "-n", n.ns, "delete", "daemonset", "aerolvm-node-setup", "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(u.timeout)); err != nil {
				return err
			}
			continue
		}
		un.step("deleting namespace %s", n.ns)
		if err := un.write(ctx, "delete", "namespace", n.ns, "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(u.timeout)); err != nil {
			return err
		}
	}
	return nil
}

// k8sMirrorKinds are kinds whose objects stand for other objects, and
// come and go with them: events, a Service's endpoints, a pod's metrics.
// Their objects are not judged (the objects they stand for are), but a
// failed read of them still keeps the namespace.
var k8sMirrorKinds = map[string]bool{"Event": true, "Endpoints": true, "EndpointSlice": true, "PodMetrics": true}

// k8sInstallRBAC are the Roles and RoleBindings the install makes in the
// release's namespace, each named for the approval policy it lets an
// account use (k8sApprovalPolicies, k8sEdgeApprovalPolicy).
var k8sInstallRBAC = []string{"aerolvm-operator-sub-ca", "aerolvm-edge-policy"}

// k8sOperatorLease is the operator's leader-election Lease, which it makes
// in its own namespace and nothing removes (operator main.go).
const k8sOperatorLease = "aerolvm-operator.aerolvm.io"

// k8sNSObject is an object of a namespace, as othersIn judges it.
type k8sNSObject struct {
	Kind     string `json:"kind"`
	Type     string `json:"type"`
	Metadata struct {
		Name            string            `json:"name"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		SecretName string `json:"secretName"`
	} `json:"spec"`
}

// readNSObjects reads every object in ns of every namespaced kind the API
// lists (kubectl api-resources): a Role, an Ingress or someone's custom
// resource keeps a namespace as much as a pod does. unread names each kind
// that could not be listed (an API that is down, a kind the uninstall may
// not read) and, if the kinds themselves could not be read, says so: a
// read that failed is never taken for an empty one. One call for all the
// kinds; only when it fails, one per kind, to name the ones that failed.
func (un *k8sUninstaller) readNSObjects(ctx context.Context, ns string) (objs []k8sNSObject, unread []string) {
	if un.nsKinds == nil {
		raw, err := un.env.kubectl(ctx, "api-resources", "--verbs=list", "--namespaced", "-o", "name")
		if err != nil {
			// An aggregated API that is down (a sick metrics-server, say) fails
			// the command, which still lists every other kind: judge those,
			// and count only the groups it could not read as unread.
			kinds, unreadGroups, ok := k8sPartialKinds(err)
			if !ok {
				return nil, []string{"the API's kinds (kubectl api-resources: " + oneLine(err.Error()) + ")"}
			}
			un.nsKinds, un.nsUnreadGroups = kinds, unreadGroups
		} else {
			un.nsKinds = strings.Fields(string(raw))
		}
	}
	kinds := un.nsKinds
	if len(kinds) == 0 {
		return nil, []string{"the API's kinds (kubectl api-resources listed none)"}
	}
	unread = append(unread, un.nsUnreadGroups...)
	read := func(kinds ...string) ([]k8sNSObject, error) {
		raw, err := un.env.kubectl(ctx, "-n", ns, "get", strings.Join(kinds, ","), "-o", "json", "--ignore-not-found")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(raw)) == "" {
			return nil, nil
		}
		var list struct {
			Items []k8sNSObject `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		return list.Items, nil
	}
	if objs, err := read(kinds...); err == nil {
		return objs, unread
	}
	for _, k := range kinds {
		got, err := read(k)
		if err != nil {
			unread = append(unread, k+" ("+oneLine(err.Error())+")")
			continue
		}
		objs = append(objs, got...)
	}
	return objs, unread
}

// oneLine is s on one line, cut short.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// othersIn lists the objects in ns that are not this release's, as
// "Kind name", and the kinds that could not be read. This release's:
//   - the chart's: its instance label, or helm's release annotations for
//     this release in its namespace;
//   - the operator's for this cell: aerolvm.io/cluster is this cluster
//     (another cell's operator objects are someone else's);
//   - the install's own: its Secrets and ring pod in the release's
//     namespace, the operator's leader Lease there, and the node-setup
//     DaemonSet;
//   - helm's release records of this release only;
//   - the Secrets of this release's Certificates (spec.secretName), read
//     before the release went (cellCertSecrets) and from those still here;
//   - what Kubernetes puts in every namespace: kube-root-ca.crt, the
//     default ServiceAccount and its token.
//
// An object with none of these marks is this release's when its owner is:
// an object listed here that is, or the AerolCluster of this cluster.
func (un *k8sUninstaller) othersIn(ctx context.Context, ns string) (others, unread []string, err error) {
	u := un.u
	objs, unread := un.readNSObjects(ctx, ns)
	installSecrets := []string{k8sTokenSecret, k8sChainSecret, k8sKeyStoreSecret, k8sVaultTokenSecret, k8sVaultCASecret, k8sRingSecret, k8sLegacyRingSecret}
	byKey := map[string]int{}
	certSecrets := map[string]bool{}
	for name := range un.certSecrets[ns] {
		certSecrets[name] = true
	}
	for i, it := range objs {
		byKey[it.Kind+"/"+it.Metadata.Name] = i
	}
	releaseMarked := func(it k8sNSObject) bool {
		l, a := it.Metadata.Labels, it.Metadata.Annotations
		return l["app.kubernetes.io/instance"] == u.release ||
			a["meta.helm.sh/release-name"] == u.release && a["meta.helm.sh/release-namespace"] == u.namespace ||
			un.cellMarked(l)
	}
	for _, it := range objs {
		if it.Kind == "Certificate" && it.Spec.SecretName != "" && releaseMarked(it) {
			certSecrets[it.Spec.SecretName] = true
		}
	}
	marked := func(it k8sNSObject) bool {
		l, a, name := it.Metadata.Labels, it.Metadata.Annotations, it.Metadata.Name
		switch {
		case releaseMarked(it):
			return true
		case ns == u.namespace && it.Kind == "Pod" && name == k8sRingPodName && l["app.kubernetes.io/name"] == "aerolvm-ring-wrap",
			ns == u.namespace && it.Kind == "Secret" && slices.Contains(installSecrets, name),
			ns == u.namespace && it.Kind == "Lease" && name == k8sOperatorLease,
			ns == u.namespace && (it.Kind == "Role" || it.Kind == "RoleBinding") && slices.Contains(k8sInstallRBAC, name):
			return true
		case ns == k8sNodeSetupNS && (it.Kind == "DaemonSet" && name == "aerolvm-node-setup" ||
			it.Kind == "Pod" && l["app.kubernetes.io/name"] == "aerolvm-node-setup"):
			return true
		case ns == u.namespace && it.Kind == "Secret" && it.Type == "helm.sh/release.v1" && l["owner"] == "helm" && l["name"] == u.release &&
			strings.HasPrefix(name, "sh.helm.release.v1."+u.release+".v"):
			return true
		case it.Kind == "Secret" && certSecrets[name]:
			return true
		case it.Kind == "ConfigMap" && name == "kube-root-ca.crt", it.Kind == "ServiceAccount" && name == "default",
			it.Kind == "Secret" && it.Type == "kubernetes.io/service-account-token" && a["kubernetes.io/service-account.name"] == "default":
			return true
		}
		return false
	}
	memo := map[int]bool{}
	var ours func(i, depth int) bool
	ours = func(i, depth int) bool {
		if v, ok := memo[i]; ok {
			return v
		}
		memo[i] = false // a loop of owners proves nothing
		v := marked(objs[i])
		for _, o := range objs[i].Metadata.OwnerReferences {
			if v || depth > 8 {
				break
			}
			switch j, ok := byKey[o.Kind+"/"+o.Name]; {
			case o.Kind == "AerolCluster":
				v = o.Name == u.cluster
			case ok:
				v = ours(j, depth+1)
			}
		}
		memo[i] = v
		return v
	}
	for i, it := range objs {
		if !k8sMirrorKinds[it.Kind] && !ours(i, 0) {
			others = append(others, it.Kind+" "+it.Metadata.Name)
		}
	}
	sort.Strings(others)
	sort.Strings(unread)
	return others, unread, nil
}

// cellCertSecrets reads, before the release goes, the Secrets of its
// Certificates in the cell's namespaces (spec.secretName of each that is
// this release's or this cell's), by namespace. helm uninstall takes the
// Certificates, and cert-manager leaves their Secrets: these names are
// how the namespace check knows them as this release's. With no
// cert-manager, or a read that fails, there are none, and such a Secret
// keeps its namespace (never the other way).
func (un *k8sUninstaller) cellCertSecrets(ctx context.Context) map[string]map[string]bool {
	u := un.u
	out := map[string]map[string]bool{}
	if !k8sHasCRD(ctx, un.env, "certificates.cert-manager.io") {
		return out
	}
	for _, ns := range []string{u.namespace, u.workerNamespace} {
		raw, err := un.env.kubectl(ctx, "-n", ns, "get", "certificates.cert-manager.io", "-o", "json", "--ignore-not-found")
		if err != nil || strings.TrimSpace(string(raw)) == "" {
			continue
		}
		var list struct {
			Items []k8sNSObject `json:"items"`
		}
		if json.Unmarshal(raw, &list) != nil {
			continue
		}
		for _, it := range list.Items {
			l, a := it.Metadata.Labels, it.Metadata.Annotations
			if it.Spec.SecretName == "" || !(l["app.kubernetes.io/instance"] == u.release ||
				a["meta.helm.sh/release-name"] == u.release && a["meta.helm.sh/release-namespace"] == u.namespace || un.cellMarked(l)) {
				continue
			}
			if out[ns] == nil {
				out[ns] = map[string]bool{}
			}
			out[ns][it.Spec.SecretName] = true
		}
	}
	return out
}

// k8sClusterLabel and k8sClusterNSLabel are the operator's labels on every
// object it makes for a cell: the AerolCluster's name and its namespace
// (operator clusterLabels). An operator before the namespace label sets
// the name alone.
const (
	k8sClusterLabel   = "aerolvm.io/cluster"
	k8sClusterNSLabel = "aerolvm.io/cluster-namespace"
)

// cellMarked reports whether an object's labels make it this cell's
// operator object: this cluster's name, and this cluster's namespace or,
// from an older operator, none. A name is unique only in its namespace, so
// a cell of the same name from another namespace that shares the worker
// namespace is someone else's (#2792).
func (un *k8sUninstaller) cellMarked(l map[string]string) bool {
	if l[k8sClusterLabel] != un.u.cluster {
		return false
	}
	ns, ok := l[k8sClusterNSLabel]
	return !ok || ns == un.u.namespace
}

// k8sCellSelectors select this cell's operator objects, as cellMarked
// judges them: one selector for those with the namespace label, one for an
// older operator's, without it. kubectl takes no "or" in one selector.
func k8sCellSelectors(cluster, ns string) []string {
	return []string{k8sClusterLabel + "=" + cluster + "," + k8sClusterNSLabel + "=" + ns, k8sClusterLabel + "=" + cluster + ",!" + k8sClusterNSLabel}
}

// removeCellObjects deletes AerolVM's objects in a namespace the install
// did not make, or one it keeps: the chart's that helm keeps, this cell's
// operator objects (its cluster's name and namespace: never another
// cell's), the install's own Secrets, and the Secrets of this release's
// Certificates. The worker pods stop with their grace period.
func (un *k8sUninstaller) removeCellObjects(ctx context.Context, ns string) error {
	un.step("deleting AerolVM's objects in namespace %s", ns)
	for _, sel := range append([]string{"app.kubernetes.io/instance=" + un.u.release}, k8sCellSelectors(un.u.cluster, un.u.namespace)...) {
		if err := un.write(ctx, "-n", ns, "delete", "pods,services,secrets,configmaps,serviceaccounts,roles,rolebindings,networkpolicies,certificates.cert-manager.io,issuers.cert-manager.io",
			"-l", sel, "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(un.u.timeout)); err != nil {
			return err
		}
	}
	if ns == un.u.namespace {
		// The install's own Role and RoleBinding (k8sApprovalPolicies,
		// k8sEdgeApprovalPolicy), which carry no label of the release's.
		if err := un.write(ctx, append(append([]string{"-n", ns, "delete", "role,rolebinding"}, k8sInstallRBAC...), "--ignore-not-found")...); err != nil {
			return err
		}
	}
	names := []string{k8sTokenSecret, k8sChainSecret, k8sKeyStoreSecret, k8sVaultTokenSecret, k8sVaultCASecret, k8sRingSecret, k8sLegacyRingSecret}
	if ns != un.u.namespace {
		names = nil
	}
	for name := range un.certSecrets[ns] {
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return un.write(ctx, append(append([]string{"-n", ns, "delete", "secret"}, names...), "--ignore-not-found")...)
}

// k8sChartClusterKinds are the cluster-wide kinds the chart makes: helm
// uninstall takes most, but not its pre-upgrade hooks' RBAC, and the
// agent-sandbox CRDs are kept on purpose.
const k8sChartClusterKinds = "clusterroles,clusterrolebindings,validatingwebhookconfigurations,mutatingwebhookconfigurations,validatingadmissionpolicies,validatingadmissionpolicybindings,priorityclasses,apiservices"

func (un *k8sUninstaller) removeClusterObjects(ctx context.Context) error {
	u := un.u
	sel := "app.kubernetes.io/name=aerolvm,app.kubernetes.io/instance=" + u.release
	un.step("deleting the chart's cluster-wide objects (%s)", sel)
	if err := un.write(ctx, "delete", k8sChartClusterKinds, "-l", sel, "--ignore-not-found"); err != nil {
		return err
	}
	// The CRDs, unless another cell in the cluster still uses them. Not
	// this cell's own AerolCluster: a dry run deletes nothing, so it is
	// still there, and the real run must say the same.
	raw, err := un.env.kubectl(ctx, "get", "aerolclusters.aerolvm.io", "-A", "-o", `jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}`)
	var others []string
	for _, c := range strings.Fields(string(raw)) {
		if c != u.namespace+"/"+u.cluster {
			others = append(others, c)
		}
	}
	if err == nil && len(others) > 0 {
		un.notes = append(un.notes, "the AerolVM CRDs stay: another AerolCluster uses them ("+strings.Join(others, ", ")+")")
		un.keptCRDs = true
		return nil
	}
	if err := un.write(ctx, "delete", "crd", "aerolclusters.aerolvm.io", "aerolnodes.aerolvm.io", "--ignore-not-found"); err != nil {
		return err
	}
	return un.write(ctx, "delete", "crd", "-l", sel, "--ignore-not-found")
}

// removeCAs deletes the approval policies (always the install's own, by
// name) and, when the install made them, the cell's CAs. CAs you brought
// (--ca existing) stay.
func (un *k8sUninstaller) removeCAs(ctx context.Context) error {
	if k8sHasCRD(ctx, un.env, "certificaterequestpolicies.policy.cert-manager.io") {
		if err := un.write(ctx, "delete", "certificaterequestpolicies.policy.cert-manager.io", "aerolvm-operator-sub-ca", "aerolvm-nodes",
			"aerolvm-operator-webhook-ca", "aerolvm-operator-webhook", "aerolvm-edge", "--ignore-not-found"); err != nil {
			return err
		}
	}
	if err := un.write(ctx, "delete", "clusterrole,clusterrolebinding", "aerolvm-cert-manager-policies", "--ignore-not-found"); err != nil {
		return err
	}
	if un.mark.data["cas"] != "new" {
		if un.mark.data["cas"] == "existing" {
			un.notes = append(un.notes, "your CA issuers stay: the install used them (--ca existing)")
		}
		return nil
	}
	if !k8sHasCRD(ctx, un.env, "clusterissuers.cert-manager.io") {
		return nil
	}
	ns := cmpOrStr(un.mark.data["ca-namespace"], "cert-manager")
	un.step("deleting the cell's root and data-plane CAs")
	if err := un.write(ctx, "delete", "clusterissuers.cert-manager.io", "aerolvm-root", "aerolvm-data-plane-ca", "aerolvm-selfsigned", "--ignore-not-found"); err != nil {
		return err
	}
	if err := un.write(ctx, "-n", ns, "delete", "certificates.cert-manager.io", "aerolvm-root", "aerolvm-data-plane-ca", "--ignore-not-found"); err != nil {
		return err
	}
	return un.write(ctx, "-n", ns, "delete", "secret", "aerolvm-root-ca", "aerolvm-data-plane-ca", "--ignore-not-found")
}

func k8sHasCRD(ctx context.Context, env k8sEnv, name string) bool {
	raw, err := env.kubectl(ctx, "get", "crd", name, "--ignore-not-found", "-o", "name")
	return err == nil && strings.TrimSpace(string(raw)) != ""
}

func (un *k8sUninstaller) removeApproverPolicy(ctx context.Context) error {
	switch un.mark.data["approver-policy"] {
	case "installed":
	case "found":
		un.notes = append(un.notes, "approver-policy stays: it was there before the install")
		return nil
	default:
		return nil
	}
	un.step("removing approver-policy (the install put it in)")
	if _, err := un.helm(ctx, "status", k8sApproverRelease, "--namespace", "cert-manager"); err == nil {
		if err := un.helmWrite(ctx, "uninstall", k8sApproverRelease, "--namespace", "cert-manager", "--wait", "--timeout", "5m"); err != nil {
			return err
		}
	}
	return un.write(ctx, "delete", "crd", "certificaterequestpolicies.policy.cert-manager.io", "--ignore-not-found")
}

// removeCertManager deletes the pinned cert-manager manifest's objects,
// when the install put cert-manager in; one that was there stays, with
// every certificate of yours.
func (un *k8sUninstaller) removeCertManager(ctx context.Context) error {
	switch un.mark.data["cert-manager"] {
	case "installed":
	case "found":
		un.notes = append(un.notes, "cert-manager stays: it was there before the install")
		return nil
	default:
		return nil
	}
	un.step("removing cert-manager %s (the install put it in)", k8sCertManagerVersion)
	file, err := un.certManagerManifest(ctx)
	if err != nil {
		return err
	}
	return un.write(ctx, "delete", "-f", file, "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(un.u.timeout))
}

// removeZoneLabels takes off each zone label the install set, while it
// still says the zone the install gave it.
func (un *k8sUninstaller) removeZoneLabels(ctx context.Context) error {
	for _, n := range k8sSortedKeys(un.mark.zoneLabels) {
		raw, err := un.env.kubectl(ctx, "get", "node", n, "--ignore-not-found", "-o", `jsonpath={.metadata.labels.topology\.kubernetes\.io/zone}`)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(raw)) != un.mark.zoneLabels[n] {
			continue
		}
		un.step("taking zone label %s off node %s", un.mark.zoneLabels[n], n)
		if err := un.write(ctx, "label", "node", n, k8sZoneLabel+"-"); err != nil {
			return err
		}
	}
	return nil
}

// k8sNodeCheckScript runs on every node, in the node's own network
// namespace, and prints what AerolVM left there: firewall chains and nft
// tables named aerol*, its folders, and sandbox mounts a worker that
// was killed did not take off. With rmSetup it first deletes the
// br_netfilter boot file --approve-node-setup wrote (the module stays
// loaded: unloading it could cut other pods' traffic).
func k8sNodeCheckScript(rmSetup bool) string {
	s := ""
	if rmSetup {
		s = "nsenter -t 1 -m -- rm -f /etc/modules-load.d/aerolvm-br_netfilter.conf\n"
	}
	return s + `left=""
for t in iptables-legacy-save iptables-nft-save ip6tables-legacy-save ip6tables-nft-save; do
  c="$($t 2>/dev/null | sed -n 's/^:\([^ ]*[Aa][Ee][Rr][Oo][Ll][^ ]*\) .*/\1/p' | LC_ALL=C sort -u | tr '\n' ' ')"
  [ -z "$c" ] || left="$left $t: $c;"
done
n="$(nft list tables 2>/dev/null | grep -i aerol | tr '\n' ' ')"
[ -z "$n" ] || left="$left nft: $n;"
f="$(nsenter -t 1 -m -- sh -c 'for p in /var/lib/sandboxd /run/aerolvm /run/aerolvm-rootd /etc/modules-load.d/aerolvm-br_netfilter.conf /run/netns/*aerol*; do [ -e "$p" ] && printf "%s " "$p"; done; true')"
[ -z "$f" ] || left="$left files: $f;"
m="$(awk '$5 ~ /kubernetes.io~empty-dir\/(netns|isolate-jail)\// {print $5}' /proc/1/mountinfo | LC_ALL=C sort -u | tr '\n' ' ')"
[ -z "$m" ] || left="$left mounts: $m;"
echo "${left:- clean}" >/dev/termination-log
`
}

func k8sNodeCheckManifest(image string, rmSetup bool) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: apps/v1
kind: DaemonSet
metadata: { name: aerolvm-uninstall-check, namespace: %[1]s }
spec:
  selector: { matchLabels: { app.kubernetes.io/name: aerolvm-uninstall-check } }
  template:
    metadata: { labels: { app.kubernetes.io/name: aerolvm-uninstall-check } }
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      hostNetwork: true
      hostPID: true
      tolerations: [{ operator: Exists }]
      initContainers:
        - name: check
          image: %[2]s
          command: [sh, -c, %[3]s]
          securityContext: { privileged: true }
      containers:
        - name: done
          image: %[2]s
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
`, k8sCheckNS, image, k8sYAMLString(k8sNodeCheckScript(rmSetup)))
}

// checkNodes runs the node check on every node and returns what it
// found, then deletes it. Without an image it cannot run, and says so.
func (un *k8sUninstaller) checkNodes(ctx context.Context) ([]string, error) {
	if un.image == "" {
		un.notes = append(un.notes, "the nodes were not checked: no image to run the check with (give --node-check-image, the release's aerolvm image)")
		return []string{"nodes: not checked (no --node-check-image)"}, nil
	}
	un.step("checking every node for chains, folders and mounts AerolVM left")
	rm := un.mark.data["node-setup"] != ""
	if err := un.apply(ctx, k8sNodeCheckManifest(un.image, rm), "apply", "-f", "-"); err != nil {
		return nil, err
	}
	if err := un.write(ctx, "-n", k8sCheckNS, "rollout", "status", "daemonset/aerolvm-uninstall-check", "--timeout="+k8sSeconds(un.u.timeout)); err != nil {
		return nil, err
	}
	var left []string
	if !un.u.dryRun {
		raw, err := un.env.kubectl(ctx, "-n", k8sCheckNS, "get", "pods", "-o",
			`jsonpath={range .items[*]}{.spec.nodeName}{"\t"}{.status.initContainerStatuses[0].state.terminated.message}{"\n"}{end}`)
		if err != nil {
			return nil, err
		}
		left = k8sNodeLeftovers(string(raw))
	}
	if err := un.write(ctx, "delete", "namespace", k8sCheckNS, "--ignore-not-found", "--wait=true", "--timeout="+k8sSeconds(un.u.timeout)); err != nil {
		return nil, err
	}
	return left, nil
}

// k8sNodeLeftovers is each node whose check found something.
func k8sNodeLeftovers(raw string) []string {
	var left []string
	for _, line := range strings.Split(raw, "\n") {
		node, msg, ok := strings.Cut(line, "\t")
		if !ok || node == "" {
			continue
		}
		msg = strings.TrimSpace(msg)
		switch msg {
		case "clean":
		case "":
			left = append(left, "node "+node+": the check printed nothing")
		default:
			left = append(left, "node "+node+": "+msg)
		}
	}
	sort.Strings(left)
	return left
}

// k8sOwnPrefix starts every name the install and the chart give their
// fixed objects: the namespaces, the install's Secrets and ring pod, the
// CAs and approval policies, the checks, the install record. Objects
// named after the release carry the chart's labels instead.
const k8sOwnPrefix = "aerolvm"

// k8sLeftColumns prints, for each object, what leftInAPI judges it by:
// its kind, namespace and name, the chart's two labels, the operator's
// cell label, helm's two release annotations, and the operator's cell
// namespace label. A label or annotation an object lacks prints as
// nothing.
const k8sLeftColumns = `jsonpath={range .items[*]}{.kind}{"\t"}{.metadata.namespace}{"\t"}{.metadata.name}` +
	`{"\t"}{.metadata.labels.app\.kubernetes\.io/name}{"\t"}{.metadata.labels.app\.kubernetes\.io/instance}` +
	`{"\t"}{.metadata.labels.aerolvm\.io/cluster}` +
	`{"\t"}{.metadata.annotations.meta\.helm\.sh/release-name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-namespace}` +
	`{"\t"}{.metadata.labels.aerolvm\.io/cluster-namespace}{"\n"}{end}`

// k8sLeftObject is one line of k8sLeftColumns.
type k8sLeftObject struct {
	kind, ns, name             string
	appName, instance, cell    string
	helmRelease, helmReleaseNS string
	// cellNS is the operator's cell namespace label, "" when the object
	// has none (an older operator's).
	cellNS string
}

// k8sParseLeft reads one line of k8sLeftColumns.
func k8sParseLeft(line string) (k8sLeftObject, bool) {
	f := strings.Split(strings.TrimRight(line, "\r"), "\t")
	if len(f) != 9 || f[0] == "" || f[2] == "" {
		return k8sLeftObject{}, false
	}
	return k8sLeftObject{kind: f[0], ns: f[1], name: f[2], appName: f[3], instance: f[4], cell: f[5], helmRelease: f[6], helmReleaseNS: f[7], cellNS: f[8]}, true
}

// leftInAPI is what is left in the API of what this install made, among
// the kinds AerolVM and this install make. Only what the install makes
// counts: a name with its prefix (aerolvm), a CRD of its API groups, the
// chart's labels for this release, the operator's label for this cell,
// helm's annotations or records for this release, the Secrets of this
// release's Certificates, and the namespaces its record says it made.
// Another team's objects whose names merely have "aerol" in them are not
// this install's, and are never reported. Nor is a namespace the record
// says the install found, or one with no record, nor the AerolVM CRDs when
// another cell keeps them: those stay on purpose, and the notes say so.
func (un *k8sUninstaller) leftInAPI(ctx context.Context) ([]string, error) {
	var left []string
	queries := [][]string{
		{"get", "namespaces,crds," + k8sChartClusterKinds + ",storageclasses,runtimeclasses", "-o", k8sLeftColumns},
		{"get", "configmaps,secrets,serviceaccounts,roles,rolebindings,services,deployments,daemonsets,statefulsets,jobs,pods", "-A", "-o", k8sLeftColumns},
	}
	for _, crd := range []string{"clusterissuers.cert-manager.io", "issuers.cert-manager.io", "certificates.cert-manager.io", "certificaterequestpolicies.policy.cert-manager.io"} {
		if k8sHasCRD(ctx, un.env, crd) {
			queries = append(queries, []string{"get", crd, "-A", "-o", k8sLeftColumns})
		}
	}
	for _, q := range queries {
		raw, err := un.env.kubectl(ctx, q...)
		if err != nil {
			return nil, fmt.Errorf("listing what is left: %w", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			o, ok := k8sParseLeft(line)
			if !ok || !un.ownLeftover(o) {
				continue
			}
			if o.ns == "" {
				left = append(left, o.kind+" "+o.name)
			} else {
				left = append(left, o.kind+" "+o.ns+" "+o.name)
			}
		}
	}
	return left, nil
}

// ownLeftover reports whether the install made o, or the chart or the
// operator did for this release and cell.
func (un *k8sUninstaller) ownLeftover(o k8sLeftObject) bool {
	u := un.u
	if o.kind == "Namespace" {
		// A namespace the install made is left if it is still here,
		// whatever its name. One it found stays on purpose, and so does
		// one no record speaks for (the uninstall's notes say so).
		if state, ok := un.recordedNamespace(o.name); ok {
			return state != "" && state != "found"
		}
	}
	switch {
	case o.kind == "CustomResourceDefinition" && un.keptCRDs:
		// Kept on purpose: another cell uses them.
		return false
	case o.ns == k8sNodeSetupNS && un.mark.data["node-setup"] == "":
		// No record says this install set the nodes up, so the node-setup
		// namespace stays with all in it (removeNamespaces, and its note),
		// and its DaemonSet and pods are not counted either (#2779).
		return false
	case o.kind == "Secret" && un.certSecrets[o.ns][o.name]:
		// The Secret of one of this release's Certificates: cert-manager
		// gives it no label of the release's.
		return true
	case o.cell != "" && (o.cell != u.cluster || o.cellNS != "" && o.cellNS != u.namespace):
		// The operator's object of another cell (another name, or this
		// name from another namespace): never this install's, whatever its
		// name says. A cell of the default name names its objects aerolvm-*
		// too (#2792).
		return false
	case strings.HasPrefix(o.name, k8sOwnPrefix):
		return true
	case o.kind == "CustomResourceDefinition" && (strings.HasSuffix(o.name, ".aerolvm.io")):
		return true
	case o.appName == "aerolvm" && o.instance == u.release:
		return true
	case o.cell != "":
		// This cell's operator object: its name, and its namespace or (an
		// older operator's) none.
		return true
	case o.helmRelease == u.release && o.helmReleaseNS == u.namespace:
		return true
	case o.kind == "Secret" && o.ns == u.namespace && strings.HasPrefix(o.name, "sh.helm.release.v1."+u.release+".v"):
		return true
	}
	return false
}

// recordedNamespace is what the install record says of namespace ns, when
// ns is one of the install's (the cell's two, and node setup's): "found"
// (it was there), what the install did when it made it, or "" when it did
// not make it or there is no record. ok is false for any other namespace.
func (un *k8sUninstaller) recordedNamespace(ns string) (state string, ok bool) {
	u := un.u
	switch ns {
	case u.namespace:
		return un.mark.data["namespace-made"], true
	case u.workerNamespace:
		return un.mark.data["worker-namespace-made"], true
	case k8sNodeSetupNS:
		return un.mark.data["node-setup"], true
	}
	return "", false
}

// refuseForeignCM stops the uninstall, before it deletes anything, when
// it would remove a cert-manager or approver-policy the install put in
// that now holds objects someone else made: removing either deletes its
// CRDs, and every Certificate, Issuer and policy in the cluster with
// them. --force-cert-manager deletes them anyway. A dry run says what it
// would refuse. Only the kinds whose CRDs go: cert-manager's own when it
// goes, and approver-policy's CertificateRequestPolicies when it does.
func (un *k8sUninstaller) refuseForeignCM(ctx context.Context) error {
	var kinds []string
	if un.mark.data["cert-manager"] == "installed" {
		kinds = append(kinds, k8sCertManagerKinds...)
	}
	if un.mark.data["approver-policy"] == "installed" {
		kinds = append(kinds, k8sApproverPolicyKind)
	}
	if len(kinds) == 0 {
		return nil
	}
	foreign, err := un.foreignCMObjects(ctx, kinds)
	if err != nil {
		return err
	}
	if len(foreign) == 0 {
		return nil
	}
	msg := fmt.Sprintf("the cert-manager or approver-policy the install put in holds objects it did not make (%s): removing it deletes them, with its CRDs",
		k8sNameList(foreign))
	switch {
	case un.u.forceCertManager:
		un.step("warning: %s; --force-cert-manager deletes them", msg)
		return nil
	case un.u.dryRun:
		fmt.Fprintf(un.plan, "would refuse without --force-cert-manager: %s\n", msg)
		return nil
	}
	return fmt.Errorf("%s. Move them, or give --force-cert-manager to delete them with it", msg)
}

// k8sMetricsGroups serve metrics only: read-only figures about other
// objects, never an object anyone can put in a namespace. One that is down
// (a sick metrics-server is common) hides nothing that could keep a
// namespace, so it is not unread.
var k8sMetricsGroups = map[string]bool{"metrics.k8s.io": true, "custom.metrics.k8s.io": true, "external.metrics.k8s.io": true}

// k8sDiscoveryFailed starts kubectl's error when some API groups could not
// be read; the groups follow, each as "group/version: why", comma-separated.
const k8sDiscoveryFailed = "unable to retrieve the complete list of server APIs:"

// k8sFailedGroup is one entry of that list: "group/version: why", or
// "version: why" for the core group. A group needs no dot (apps, batch).
var k8sFailedGroup = regexp.MustCompile(`^(?:([a-z0-9][a-z0-9.-]*)/)?(v[0-9][a-z0-9]*):(?: |$)`)

// k8sPartialKinds reads a failed kubectl api-resources: the kinds it
// listed despite the error, and, as unread, the API groups it names as
// failed (but the metrics groups). ok is false, so the caller keeps every
// namespace as before, when the error is not that one, came with no kinds
// listed, or holds anything this cannot read as that list: an entry it
// skipped could be a failed group whose objects would then go unseen.
func k8sPartialKinds(err error) (kinds, unread []string, ok bool) {
	var kerr *kubectlError
	if !errors.As(err, &kerr) {
		return nil, nil, false
	}
	_, list, found := strings.Cut(kerr.msg, k8sDiscoveryFailed)
	list = strings.TrimSpace(list)
	// kubectl prints the list last, on one line: text after it is not that
	// list. An empty list fails below, as no entry parses.
	if !found || strings.Contains(list, "\n") {
		return nil, nil, false
	}
	kinds = strings.Fields(string(kerr.stdout))
	if len(kinds) == 0 {
		return nil, nil, false
	}
	for _, entry := range strings.Split(list, ", ") {
		m := k8sFailedGroup.FindStringSubmatch(entry)
		if m == nil {
			return nil, nil, false
		}
		switch group, version := m[1], m[2]; {
		case k8sMetricsGroups[group]:
		case group == "":
			unread = append(unread, "the kinds of the core API "+version+" (kubectl api-resources could not read it)")
		default:
			unread = append(unread, "the kinds of API group "+group+"/"+version+" (kubectl api-resources could not read it)")
		}
	}
	return kinds, unread, true
}
