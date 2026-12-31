package main

import (
	"slices"
	"strings"
	"testing"
)

// unNSList is the read of what a namespace the install made holds.
func unNSList(ns string) string {
	return "-n " + ns + " get " + k8sNSKinds + " -o json --ignore-not-found"
}

// unWorkersOurs is what the worker namespace holds after the cell went:
// AerolVM's own objects, and what Kubernetes puts in every namespace.
const unWorkersOurs = `{"items":[
 {"kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt"}},
 {"kind":"ServiceAccount","metadata":{"name":"default"}},
 {"kind":"Secret","type":"kubernetes.io/service-account-token","metadata":{"name":"default-token-x","annotations":{"kubernetes.io/service-account.name":"default"}}},
 {"kind":"Pod","metadata":{"name":"worker-general-0","labels":{"app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"Deployment","metadata":{"name":"aerolvm-thing","labels":{"app.kubernetes.io/instance":"aerolvm"}}},
 {"kind":"ReplicaSet","metadata":{"name":"aerolvm-thing-1","ownerReferences":[{"kind":"Deployment","name":"aerolvm-thing"}]}},
 {"kind":"Pod","metadata":{"name":"aerolvm-thing-1-x","ownerReferences":[{"kind":"ReplicaSet","name":"aerolvm-thing-1"}]}},
 {"kind":"Pod","metadata":{"name":"aerolvm-thing-1-y","ownerReferences":[{"kind":"ReplicaSet","name":"aerolvm-thing-1"}]}},
 {"kind":"Secret","metadata":{"name":"node-identity","ownerReferences":[{"kind":"AerolNode","name":"worker-a"}]}},
 {"kind":"Secret","metadata":{"name":"aerolvm-edge-tls","annotations":{"cert-manager.io/certificate-name":"aerolvm-edge"}}},
 {"kind":"Secret","metadata":{"name":"sh.helm.release.v1.aerolvm.v1","labels":{"owner":"helm","name":"aerolvm"}}},
 {"kind":"ConfigMap","metadata":{"name":"cm","annotations":{"meta.helm.sh/release-name":"aerolvm","meta.helm.sh/release-namespace":"aerolvm-system"}}}]}`

// A namespace the install made is deleted only when nothing in it is
// someone else's: another release's or another team's objects put
// there since keep it, with a note that names them; AerolVM's own
// objects in it still go.
func TestK8sUninstallKeepsANamespaceWithOthers(t *testing.T) {
	instPinStubs(t)
	// What someone else may have put there: pods, workloads, Services,
	// ConfigMaps, Secrets and volume claims.
	for _, kind := range []string{"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "services", "configmaps", "secrets", "persistentvolumeclaims"} {
		if !slices.Contains(strings.Split(k8sNSKinds, ","), kind) {
			t.Errorf("a namespace the install made is not read for %s before it is deleted", kind)
		}
	}
	foreign := strings.TrimSuffix(unWorkersOurs, "]}") + `,
 {"kind":"Deployment","metadata":{"name":"web","labels":{"app.kubernetes.io/instance":"shop"}}},
 {"kind":"ReplicaSet","metadata":{"name":"web-1","ownerReferences":[{"kind":"Deployment","name":"web"}]}},
 {"kind":"PersistentVolumeClaim","metadata":{"name":"data","annotations":{"meta.helm.sh/release-name":"aerolvm","meta.helm.sh/release-namespace":"shop"}}},
 {"kind":"Pod","metadata":{"name":"loose"}},
 {"kind":"Pod","metadata":{"name":"owned-by-a-stranger","ownerReferences":[{"kind":"Rollout","name":"r"}]}}]}`
	for _, tc := range []struct {
		name, list string
		dry        bool
		want       string // in the error
		deleted    bool
		notes      string
		plan       string
	}{
		{name: "only AerolVM's own", list: unWorkersOurs, deleted: true},
		{name: "nothing in it", list: "", deleted: true},
		{name: "someone else's too", list: foreign,
			notes: "namespace aerolvm-workers stays: the install made it, but it now holds objects that are not this release's (Deployment web, PersistentVolumeClaim data, Pod loose and 2 more)"},
		{name: "someone else's too, dry run", list: foreign, dry: true,
			plan: "would keep namespace aerolvm-workers: it holds objects that are not this release's (Deployment web, PersistentVolumeClaim data, Pod loose and 2 more)"},
		{name: "a list that cannot be read", list: "!forbidden", want: "reading what is in namespace aerolvm-workers"},
		{name: "a list that is not JSON", list: "{", want: "reading what is in namespace aerolvm-workers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := unCell(t, unOwned)
			f.set(unNSList("aerolvm-workers"), tc.list)
			// The install's own Secrets and ring pod in the release's
			// namespace are AerolVM's.
			f.set(unNSList("aerolvm-system"), `{"items":[{"kind":"Secret","metadata":{"name":"aerolvm-enrollment-token"}},
				{"kind":"Pod","metadata":{"name":"aerolvm-ring-wrap","labels":{"app.kubernetes.io/name":"aerolvm-ring-wrap"}}}]}`)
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
				t.Errorf("namespace deleted: %v, want %v", got, tc.deleted)
			}
			if tc.notes != "" {
				if !strings.Contains(strings.Join(un.notes, "\n"), tc.notes) {
					t.Errorf("notes %q, want %q", un.notes, tc.notes)
				}
				if !strings.Contains(rec, "-n aerolvm-workers delete pods,services,secrets,configmaps") {
					t.Error("AerolVM's own objects in the kept namespace were not deleted")
				}
			}
			if tc.plan != "" && (!strings.Contains(plan, tc.plan) || strings.Contains(plan, "would run: kubectl delete namespace aerolvm-workers")) {
				t.Errorf("plan:\n%s", plan)
			}
			// The other namespaces the install made still go.
			if !tc.dry && !strings.Contains(rec, "kubectl delete namespace aerolvm-system") {
				t.Error("namespace aerolvm-system was not deleted")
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
}
