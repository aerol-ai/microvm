package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unKinds is what the fake API lists as its namespaced, listable kinds:
// core and apps kinds, RBAC, networking, cert-manager, a monitoring CR,
// and events (whose objects are not judged).
var unKinds = []string{"configmaps", "events", "pods", "secrets", "serviceaccounts", "services", "deployments.apps", "replicasets.apps",
	"leases.coordination.k8s.io", "roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io", "ingresses.networking.k8s.io",
	"certificates.cert-manager.io", "servicemonitors.monitoring.coreos.com"}

const unAPIResources = "api-resources --verbs=list --namespaced -o name"

// unNSList is the one read of every kind in ns; unNSKind one kind's.
func unNSList(ns string, kinds ...string) string {
	if len(kinds) == 0 {
		kinds = unKinds
	}
	return "-n " + ns + " get " + strings.Join(kinds, ",") + " -o json --ignore-not-found"
}

func unNSKind(ns, kind string) string {
	return "-n " + ns + " get " + kind + " -o json --ignore-not-found"
}

// unWorkersOurs is what the worker namespace holds after the cell went:
// this cell's and this release's objects, and what Kubernetes puts in
// every namespace.
const unWorkersOurs = `{"items":[
 {"kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt"}},
 {"kind":"ServiceAccount","metadata":{"name":"default"}},
 {"kind":"Secret","type":"kubernetes.io/service-account-token","metadata":{"name":"default-token-x","annotations":{"kubernetes.io/service-account.name":"default"}}},
 {"kind":"Pod","metadata":{"name":"worker-general-0","labels":{"aerolvm.io/cluster":"aerolvm","app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"Deployment","metadata":{"name":"aerolvm-thing","labels":{"app.kubernetes.io/instance":"aerolvm"}}},
 {"kind":"ReplicaSet","metadata":{"name":"aerolvm-thing-1","ownerReferences":[{"kind":"Deployment","name":"aerolvm-thing"}]}},
 {"kind":"Pod","metadata":{"name":"aerolvm-thing-1-x","ownerReferences":[{"kind":"ReplicaSet","name":"aerolvm-thing-1"}]}},
 {"kind":"Pod","metadata":{"name":"aerolvm-thing-1-y","ownerReferences":[{"kind":"ReplicaSet","name":"aerolvm-thing-1"}]}},
 {"kind":"Secret","metadata":{"name":"node-identity","ownerReferences":[{"kind":"AerolCluster","name":"aerolvm"}]}},
 {"kind":"Certificate","metadata":{"name":"aerolvm-node","labels":{"aerolvm.io/cluster":"aerolvm"}},"spec":{"secretName":"aerolvm-node-tls"}},
 {"kind":"Secret","metadata":{"name":"aerolvm-node-tls","annotations":{"cert-manager.io/certificate-name":"aerolvm-node"}}},
 {"kind":"Event","metadata":{"name":"shop-web.1789"}},
 {"kind":"ConfigMap","metadata":{"name":"cm","annotations":{"meta.helm.sh/release-name":"aerolvm","meta.helm.sh/release-namespace":"aerolvm-system"}}}]}`

// unSystemOurs is the release's namespace after the cell went: the
// install's Secrets and ring pod, the operator's leader Lease, helm's
// record of this release, the Secret of a chart Certificate helm already
// took, and the install's own Roles and RoleBindings (k8sInstallRBAC),
// which carry no label of the release's.
const unSystemOurs = `{"items":[
 {"kind":"Secret","metadata":{"name":"aerolvm-enrollment-token"}},
 {"kind":"Pod","metadata":{"name":"aerolvm-ring-wrap","labels":{"app.kubernetes.io/name":"aerolvm-ring-wrap"}}},
 {"kind":"Lease","metadata":{"name":"aerolvm-operator.aerolvm.io"}},
 {"kind":"Secret","type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.aerolvm.v3","labels":{"owner":"helm","name":"aerolvm"}}},
 {"kind":"Secret","metadata":{"name":"aerolvm-edge-tls","annotations":{"cert-manager.io/certificate-name":"aerolvm-edge"}}},
 {"kind":"Role","metadata":{"name":"aerolvm-operator-sub-ca"}},
 {"kind":"RoleBinding","metadata":{"name":"aerolvm-operator-sub-ca"}},
 {"kind":"Role","metadata":{"name":"aerolvm-edge-policy"}},
 {"kind":"RoleBinding","metadata":{"name":"aerolvm-edge-policy"}}]}`

// with is list with more items.
func with(list string, items ...string) string {
	return strings.TrimSuffix(list, "]}") + ",\n " + strings.Join(items, ",\n ") + "]}"
}

// A namespace the install made is deleted only when nothing in it is
// someone else's, read in every namespaced kind the API lists. Another
// release's or another cell's objects keep it, and so does a kind that
// could not be read; a note says which. AerolVM's own objects in a kept
// namespace still go.
func TestK8sUninstallKeepsANamespaceWithOthers(t *testing.T) {
	instPinStubs(t)
	for _, tc := range []struct {
		name     string
		workers  string
		set      map[string]string
		dry      bool
		want     string // in the error
		deleted  bool
		notes    string
		plan     string
		noSystem bool // the release's namespace is kept too
	}{
		{name: "only this release's and this cell's", workers: unWorkersOurs, deleted: true},
		{name: "nothing in it", workers: "", deleted: true},
		{name: "another release's Deployment", workers: with(unWorkersOurs,
			`{"kind":"Deployment","metadata":{"name":"web","labels":{"app.kubernetes.io/instance":"shop"}}}`,
			`{"kind":"ReplicaSet","metadata":{"name":"web-1","ownerReferences":[{"kind":"Deployment","name":"web"}]}}`),
			notes: "it now holds objects that are not this release's (Deployment web, ReplicaSet web-1)"},
		// (a) kinds beyond pods and workloads.
		{name: "a Role, an Ingress and a ServiceMonitor", workers: with(unWorkersOurs,
			`{"kind":"Role","metadata":{"name":"shop-reader"}}`, `{"kind":"Ingress","metadata":{"name":"shop"}}`,
			`{"kind":"ServiceMonitor","metadata":{"name":"shop"}}`),
			notes: "(Ingress shop, Role shop-reader, ServiceMonitor shop)"},
		// (b) another cell's operator objects.
		{name: "another cell's objects", workers: with(unWorkersOurs,
			`{"kind":"Pod","metadata":{"name":"cell-b-worker","labels":{"aerolvm.io/cluster":"cell-b","app.kubernetes.io/managed-by":"aerolvm-operator"}}}`,
			`{"kind":"ConfigMap","metadata":{"name":"cell-b-thing","labels":{"app.kubernetes.io/managed-by":"aerolvm-operator"}}}`,
			`{"kind":"Secret","metadata":{"name":"cell-b-identity","ownerReferences":[{"kind":"AerolCluster","name":"cell-b"}]}}`),
			notes: "(ConfigMap cell-b-thing, Pod cell-b-worker, Secret cell-b-identity)"},
		// (c) a cert-manager Secret of no Certificate of this release.
		{name: "a TLS Secret of someone else's Certificate", workers: with(unWorkersOurs,
			`{"kind":"Secret","metadata":{"name":"aerolvm-shop-tls","annotations":{"cert-manager.io/certificate-name":"aerolvm-shop"}}}`,
			`{"kind":"Certificate","metadata":{"name":"shop","labels":{"app.kubernetes.io/instance":"shop"}},"spec":{"secretName":"shop-tls"}}`,
			`{"kind":"Secret","metadata":{"name":"shop-tls","annotations":{"cert-manager.io/certificate-name":"shop"}}}`),
			notes: "(Certificate shop, Secret aerolvm-shop-tls, Secret shop-tls)"},
		// (d) helm's record of another release, in the release's namespace.
		{name: "helm's record of another release", workers: unWorkersOurs, set: map[string]string{
			unNSList("aerolvm-system"): with(unSystemOurs,
				`{"kind":"Secret","type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.shop.v1","labels":{"owner":"helm","name":"shop"}}}`,
				`{"kind":"Secret","type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.aerolvm-2.v1","labels":{"owner":"helm","name":"aerolvm"}}}`)},
			deleted: true, noSystem: true},
		// A kind that cannot be read keeps the namespace: never taken as empty.
		{name: "a kind whose list fails", workers: unWorkersOurs, set: map[string]string{
			unNSList("aerolvm-workers"): "!the server is currently unable to handle the request",
			unNSKind("aerolvm-workers", "servicemonitors.monitoring.coreos.com"): "!the server could not find the requested resource",
		}, notes: "these kinds in it could not be read (servicemonitors.monitoring.coreos.com (the server could not find the requested resource))"},
		{name: "the API's kinds cannot be read", workers: unWorkersOurs, set: map[string]string{unAPIResources: "!error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1"},
			notes: "these kinds in it could not be read (the API's kinds (kubectl api-resources: error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1))", noSystem: true},
		{name: "the API lists no kinds", workers: unWorkersOurs, set: map[string]string{unAPIResources: ""},
			notes: "kubectl api-resources listed none", noSystem: true},
		// An aggregated API that is down fails kubectl api-resources, which
		// still lists every other kind (#2768). Those are judged. The metrics
		// groups hold no object, so their outage keeps nothing; any other
		// group that failed keeps the namespace, named. A failure that lists
		// no kind, or names no group, keeps it as before.
		{name: "metrics-server down", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!kubectl api-resources --verbs=list --namespaced -o name: error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: the server is currently unable to handle the request"},
			deleted: true},
		{name: "metrics and a custom API down", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: stale GroupVersion discovery: metrics.k8s.io/v1beta1, backup.example.com/v1alpha1: the server is currently unable to handle the request"},
			notes: "these kinds in it could not be read (the kinds of API group backup.example.com/v1alpha1 (kubectl api-resources could not read it))", noSystem: true},
		{name: "a partial failure that lists no kind", workers: unWorkersOurs, set: map[string]string{unAPIResources: "\x00!error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: the server is currently unable to handle the request"},
			notes: "the API's kinds (kubectl api-resources: error: unable to retrieve", noSystem: true},
		{name: "a failure that names no group", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") + "\x00!error: the server has asked for the client to provide credentials"},
			notes: "the API's kinds (kubectl api-resources: error: the server has asked", noSystem: true},
		// A failed group with no dot (apps), or the core group, is still a
		// failed group: the namespace stays, named.
		{name: "a failed group with no dot beside metrics", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: unable to retrieve the complete list of server APIs: apps/v1: boom, metrics.k8s.io/v1beta1: down"},
			notes: "these kinds in it could not be read (the kinds of API group apps/v1 (kubectl api-resources could not read it))", noSystem: true},
		{name: "the core group failed", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: unable to retrieve the complete list of server APIs: v1: boom"},
			notes: "these kinds in it could not be read (the kinds of the core API v1 (kubectl api-resources could not read it))", noSystem: true},
		// A list it cannot read in full keeps the namespace, as before: a
		// skipped entry could be a failed group.
		{name: "the marker, then no group", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: unable to retrieve the complete list of server APIs: oops"},
			notes: "the API's kinds (kubectl api-resources: error: unable to retrieve", noSystem: true},
		{name: "an entry it cannot read beside metrics", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: down, ???: boom"},
			notes: "the API's kinds (kubectl api-resources: error: unable to retrieve", noSystem: true},
		// A group named without kubectl's marker is no partial list.
		{name: "a group named with no marker", workers: unWorkersOurs, set: map[string]string{unAPIResources: strings.Join(unKinds, "\n") +
			"\x00!error: couldn't get resource list for metrics.k8s.io/v1beta1: the server is currently unable to handle the request"},
			notes: "the API's kinds (kubectl api-resources: error: couldn't get resource list", noSystem: true},
		{name: "a list that is not JSON", workers: "{", set: map[string]string{unNSKind("aerolvm-workers", "pods"): "{"},
			notes: "pods ("},
		{name: "someone else's, dry run", workers: with(unWorkersOurs, `{"kind":"Role","metadata":{"name":"shop-reader"}}`), dry: true,
			plan: "would keep namespace aerolvm-workers: the install made it, but it now holds objects that are not this release's (Role shop-reader)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := unCell(t, unOwned)
			f.set(unNSList("aerolvm-workers"), tc.workers)
			f.set(unNSList("aerolvm-system"), unSystemOurs)
			// The release's Certificate helm takes: its Secret stays, and is
			// this release's.
			f.set("get crd certificates.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io")
			f.set("-n aerolvm-system get certificates.cert-manager.io -o json --ignore-not-found",
				`{"items":[{"kind":"Certificate","metadata":{"name":"aerolvm-edge","labels":{"app.kubernetes.io/instance":"aerolvm"}},"spec":{"secretName":"aerolvm-edge-tls"}}]}`)
			for k, v := range tc.set {
				f.set(k, v)
			}
			u := unOptions(f)
			u.dryRun = tc.dry
			_, un, plan, _, err := unRun(t, f, u)
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "":
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err %v, want %q", err, tc.want)
				}
				return
			}
			rec := f.record()
			if got := strings.Contains(rec, "kubectl delete namespace aerolvm-workers"); got != tc.deleted && !tc.dry {
				t.Errorf("namespace aerolvm-workers deleted: %v, want %v", got, tc.deleted)
			}
			notes := strings.Join(un.notes, "\n")
			if tc.notes != "" {
				if !strings.Contains(notes, tc.notes) {
					t.Errorf("notes %q, want %q", notes, tc.notes)
				}
				if !strings.Contains(rec, "-n aerolvm-workers delete pods,services,secrets,configmaps") {
					t.Error("AerolVM's own objects in the kept namespace were not deleted")
				}
			}
			if tc.plan != "" && (!strings.Contains(plan, tc.plan) || strings.Contains(plan, "would run: kubectl delete namespace aerolvm-workers")) {
				t.Errorf("plan:\n%s", plan)
			}
			if got := strings.Contains(rec, "kubectl delete namespace aerolvm-system"); !tc.dry && got == tc.noSystem {
				t.Errorf("namespace aerolvm-system deleted: %v, want %v\n%s", got, !tc.noSystem, notes)
			}
		})
	}
	// The node-setup namespace: its own DaemonSet is AerolVM's; another
	// DaemonSet keeps the namespace, and only the install's DaemonSet goes.
	f := unCell(t, unOwned)
	f.set(unNSList(k8sNodeSetupNS), `{"items":[{"kind":"DaemonSet","metadata":{"name":"aerolvm-node-setup"}},{"kind":"DaemonSet","metadata":{"name":"tuned"}}]}`)
	_, un, _, _, err := unRun(t, f, unOptions(f))
	rec := f.record()
	if err != nil || strings.Contains(rec, "kubectl delete namespace aerolvm-node-setup") || !strings.Contains(rec, "-n aerolvm-node-setup delete daemonset aerolvm-node-setup") ||
		!strings.Contains(strings.Join(un.notes, "\n"), "(DaemonSet tuned)") {
		t.Fatalf("%v %v", err, un.notes)
	}
	// A kept namespace's own objects go by this cell's label, never by
	// the operator's alone (another cell's), and the Secrets of this
	// release's Certificates go by name.
	f = unCell(t, unFound)
	f.set("get crd certificates.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io")
	f.set("-n aerolvm-system get certificates.cert-manager.io -o json --ignore-not-found",
		`{"items":[{"kind":"Certificate","metadata":{"name":"aerolvm-edge","labels":{"app.kubernetes.io/instance":"aerolvm"}},"spec":{"secretName":"aerolvm-edge-tls"}},
		{"kind":"Certificate","metadata":{"name":"shop","labels":{"app.kubernetes.io/instance":"shop"}},"spec":{"secretName":"shop-tls"}}]}`)
	if _, _, _, _, err := unRun(t, f, unOptions(f)); err != nil {
		t.Fatal(err)
	}
	rec = f.record()
	if !strings.Contains(rec, "-l aerolvm.io/cluster=aerolvm") || strings.Contains(rec, "-l app.kubernetes.io/managed-by=aerolvm-operator") ||
		!strings.Contains(rec, "-n aerolvm-system delete secret aerolvm-data-plane-ca-chain aerolvm-data-ring aerolvm-data-ring-wrapped aerolvm-edge-tls") || strings.Contains(rec, "shop-tls") {
		t.Fatalf("calls:\n%s", rec)
	}
}

// A team's own Lease in the release's namespace keeps the namespace: only
// the operator's leader Lease there (aerolvm-operator.aerolvm.io) is this
// release's (#2768).
func TestK8sUninstallKeepsANamespaceWithATeamsLease(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	f.set(unNSList("aerolvm-workers"), unWorkersOurs)
	f.set(unNSList("aerolvm-system"), with(unSystemOurs, `{"kind":"Lease","metadata":{"name":"team-lock"}}`))
	// The release's Certificate helm takes: its Secret is this release's.
	f.set("get crd certificates.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io")
	f.set("-n aerolvm-system get certificates.cert-manager.io -o json --ignore-not-found",
		`{"items":[{"kind":"Certificate","metadata":{"name":"aerolvm-edge","labels":{"app.kubernetes.io/instance":"aerolvm"}},"spec":{"secretName":"aerolvm-edge-tls"}}]}`)
	_, un, _, _, err := unRun(t, f, unOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	rec := f.record()
	if strings.Contains(rec, "kubectl delete namespace aerolvm-system") || !strings.Contains(rec, "kubectl delete namespace aerolvm-workers") {
		t.Fatalf("a team's Lease must keep aerolvm-system, and only it:\n%s", rec)
	}
	if notes := strings.Join(un.notes, "\n"); !strings.Contains(notes, "namespace aerolvm-system stays") || !strings.Contains(notes, "(Lease team-lock)") {
		t.Fatalf("notes %q, want aerolvm-system kept for Lease team-lock", notes)
	}
}

// kubectlRun keeps what kubectl printed on stdout when it fails, so an
// api-resources that lists kinds and fails for one API group is read as
// that (k8sPartialKinds). One that prints nothing is read as a plain
// failure.
// k8sPartialKinds reads kubectl's list of failed groups in full, or not at
// all: every entry must parse, so no failed group is skipped.
func TestK8sPartialKinds(t *testing.T) {
	const listed = "pods\nsecrets\n"
	failed := func(list string) error {
		return &kubectlError{msg: "kubectl api-resources --verbs=list --namespaced -o name: error: " + k8sDiscoveryFailed + " " + list, stdout: []byte(listed)}
	}
	apps := "the kinds of API group apps/v1 (kubectl api-resources could not read it)"
	for _, tc := range []struct {
		name   string
		err    error
		ok     bool
		unread []string
	}{
		{"metrics alone", failed("metrics.k8s.io/v1beta1: the server is currently unable to handle the request"), true, nil},
		{"metrics, stale", failed("metrics.k8s.io/v1beta1: stale GroupVersion discovery: metrics.k8s.io/v1beta1"), true, nil},
		{"a group with no dot beside metrics", failed("apps/v1: boom, metrics.k8s.io/v1beta1: down"), true, []string{apps}},
		{"metrics, then a group with no dot", failed("custom.metrics.k8s.io/v1beta2: down, apps/v1: boom"), true, []string{apps}},
		{"the core group", failed("v1: boom"), true, []string{"the kinds of the core API v1 (kubectl api-resources could not read it)"}},
		{"an entry it cannot read", failed("metrics.k8s.io/v1beta1: down, ???: boom"), false, nil},
		{"a reason with a comma in it", failed("metrics.k8s.io/v1beta1: lookup x, no such host"), false, nil},
		{"no list", failed(""), false, nil},
		{"a line after the list", failed("metrics.k8s.io/v1beta1: down\nbatch/v1: boom"), false, nil},
		{"no kinds listed", &kubectlError{msg: "error: " + k8sDiscoveryFailed + " metrics.k8s.io/v1beta1: down"}, false, nil},
		{"a group named with no marker", &kubectlError{msg: "error: couldn't get resource list for metrics.k8s.io/v1beta1: down", stdout: []byte(listed)}, false, nil},
		{"not kubectl's own error", errors.New("error: " + k8sDiscoveryFailed + " metrics.k8s.io/v1beta1: down"), false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kinds, unread, ok := k8sPartialKinds(tc.err)
			if ok != tc.ok || strings.Join(unread, "|") != strings.Join(tc.unread, "|") {
				t.Fatalf("ok %v unread %q, want %v %q", ok, unread, tc.ok, tc.unread)
			}
			if want := "pods secrets"; ok && strings.Join(kinds, " ") != want {
				t.Fatalf("kinds %q, want %q", kinds, want)
			}
			if !ok && (kinds != nil || unread != nil) {
				t.Fatalf("a list it did not read gave kinds %q, unread %q", kinds, unread)
			}
		})
	}
}

func TestKubectlRunKeepsAPartialList(t *testing.T) {
	dir := t.TempDir()
	script := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx := context.Background()
	args := []string{"api-resources", "--verbs=list", "--namespaced", "-o", "name"}

	script("printf 'pods\\nsecrets\\nleases.coordination.k8s.io\\n'\necho 'error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: the server is currently unable to handle the request' >&2\nexit 1\n")
	_, err := kubectlRun(ctx, "", nil, args)
	kinds, unread, ok := k8sPartialKinds(err)
	if !ok || strings.Join(kinds, " ") != "pods secrets leases.coordination.k8s.io" || len(unread) != 0 {
		t.Fatalf("a partial list: kinds %v, unread %v, ok %v (err %v)", kinds, unread, ok, err)
	}
	if !strings.Contains(err.Error(), "metrics.k8s.io/v1beta1") {
		t.Fatalf("the error text changed: %v", err)
	}

	script("echo 'error: unable to retrieve the complete list of server APIs: metrics.k8s.io/v1beta1: the server is currently unable to handle the request' >&2\nexit 1\n")
	_, err = kubectlRun(ctx, "", nil, args)
	if _, _, ok := k8sPartialKinds(err); ok || err == nil {
		t.Fatalf("a failure that lists nothing must read as a plain failure: ok %v, err %v", ok, err)
	}
	if _, _, ok := k8sPartialKinds(errors.New("not kubectl's")); ok {
		t.Fatal("an error that is not kubectl's read as a partial list")
	}
}

// unSystemRBAC is the install's own Roles and RoleBindings in the
// release's namespace (k8sInstallRBAC), with what Kubernetes puts in every
// namespace.
const unSystemRBAC = `{"items":[
 {"kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt"}},
 {"kind":"ServiceAccount","metadata":{"name":"default"}},
 {"kind":"Role","metadata":{"name":"aerolvm-operator-sub-ca"}},
 {"kind":"RoleBinding","metadata":{"name":"aerolvm-operator-sub-ca"}},
 {"kind":"Role","metadata":{"name":"aerolvm-edge-policy"}},
 {"kind":"RoleBinding","metadata":{"name":"aerolvm-edge-policy"}}]}`
