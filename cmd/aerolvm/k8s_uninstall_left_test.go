package main

import (
	"io"
	"strings"
	"testing"
)

// unRow is one object as k8sLeftColumns prints it: kind, namespace, name,
// then (optional, in order) the app.kubernetes.io/name and /instance
// labels, the aerolvm.io/cluster label, helm's release-name and
// release-namespace annotations, and the aerolvm.io/cluster-namespace
// label.
func unRow(kind, ns, name string, marks ...string) string {
	cols := append([]string{kind, ns, name}, marks...)
	for len(cols) < 9 {
		cols = append(cols, "")
	}
	return strings.Join(cols, "\t") + "\n"
}

// The issue's cluster (#2775): it also runs another team's workloads with
// aerol in their names, in a namespace aerol-system the install never
// made. None of it is AerolVM's, so the uninstall reports nothing left
// and exits 0. A real leftover in the same cluster is still named.
func TestK8sUninstallIgnoresOtherTeamsAerolNames(t *testing.T) {
	instPinStubs(t)
	others := func(f *instFake) {
		f.set(unListAPI, unRow("Namespace", "", "default")+unRow("Namespace", "", "aerol-system")+
			unRow("CustomResourceDefinition", "", "widgets.aerol.example.com")+unRow("ClusterRole", "", "aerol-system-reader"))
		f.set(unListNS, unRow("ConfigMap", "kube-system", "coredns")+
			unRow("Deployment", "aerol-system", "aerol-api")+
			unRow("Secret", "aerol-system", "aerol-db")+
			unRow("Pod", "aerol-system", "aerol-api-6d4f9b7c8-x2k9p")+
			// Another release's chart, with its own instance label.
			unRow("ConfigMap", "aerol-system", "aerol-settings", "aerol", "aerol-system"))
	}

	f := unCell(t, unOwned)
	others(f)
	left, _, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("another team's objects were reported as left: %v %v\n%s", err, left, notes)
	}

	h := newHarness(t)
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitOK || strings.TrimSpace(h.stdout.String()) != "nothing the install made is left" {
		t.Fatalf("exit %d: %q %s", code, h.stdout.String(), h.stderr.String())
	}

	// Real leftovers beside them are still named, a cluster-wide one and a
	// namespaced one, and fail the run.
	f = unCell(t, unOwned)
	others(f)
	f.set(unListAPI, unRow("Namespace", "", "aerol-system")+unRow("ClusterRole", "", "aerolvm-cert-manager-policies"))
	f.set(unListNS, unRow("Deployment", "aerol-system", "aerol-api")+unRow("Deployment", "aerolvm-system", "aerolvm-operator"))
	left, _, _, _, err = unRun(t, f, unOptions(f))
	if err != nil || strings.Join(left, "\n") != "ClusterRole aerolvm-cert-manager-policies\nDeployment aerolvm-system aerolvm-operator" {
		t.Fatalf("%v %q", err, left)
	}
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	h = newHarness(t)
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k3s"); code != exitError ||
		!strings.Contains(h.stderr.String(), "Deployment aerolvm-system aerolvm-operator") || strings.Contains(h.stderr.String(), "aerol-api") {
		t.Fatalf("exit %d: %q %s", code, h.stdout.String(), h.stderr.String())
	}
}

// What counts as this install's: each mark on its own, and the ones that
// must not count.
func TestK8sUninstallOwnLeftover(t *testing.T) {
	marked := func(appName, instance, cell, helmRelease, helmNS string) []string {
		return []string{appName, instance, cell, helmRelease, helmNS}
	}
	row := func(kind, ns, name string, marks ...string) k8sLeftObject {
		o, ok := k8sParseLeft(strings.TrimSuffix(unRow(kind, ns, name, marks...), "\n"))
		if !ok {
			t.Fatalf("row %s %s %s does not parse", kind, ns, name)
		}
		return o
	}
	made := map[string]string{"namespace-made": "created", "worker-namespace-made": "created"}
	found := map[string]string{"namespace-made": "found", "worker-namespace-made": "created"}
	for _, tc := range []struct {
		name   string
		record map[string]string
		o      k8sLeftObject
		want   bool
	}{
		{"a fixed name of the install", made, row("Secret", "aerolvm-system", "aerolvm-enrollment-token"), true},
		{"a CA it made", made, row("ClusterIssuer", "", "aerolvm-root"), true},
		{"its CRDs", made, row("CustomResourceDefinition", "", "aerolclusters.aerolvm.io"), true},
		{"the agent-sandbox CRDs", made, row("CustomResourceDefinition", "", "sandboxtemplates.k8s.aerolvm.io"), true},
		{"a CRD of someone else's group", made, row("CustomResourceDefinition", "", "widgets.aerol.example.com"), false},
		{"a CRD whose group only ends like it", made, row("CustomResourceDefinition", "", "things.notaerolvm.io"), false},
		{"the chart's labels for this release", made, row("Service", "cells", "edge", marked("aerolvm", "aerolvm", "", "", "")...), true},
		{"the chart's labels for another release", made, row("Service", "cells", "edge", marked("aerolvm", "other", "", "", "")...), false},
		{"another app named after its release", made, row("Service", "cells", "edge", marked("shop", "aerolvm", "", "", "")...), false},
		{"the operator's label for this cell", made, row("Secret", "cells", "worker-a-ca", marked("", "", "aerolvm", "", "")...), true},
		{"the operator's label for another cell", made, row("Secret", "cells", "worker-a-ca", marked("", "", "cell-b", "", "")...), false},
		{"helm's annotations for this release", made, row("Job", "cells", "hook", marked("", "", "", "aerolvm", "aerolvm-system")...), true},
		{"helm's annotations for a namesake elsewhere", made, row("Job", "cells", "hook", marked("", "", "", "aerolvm", "other-ns")...), false},
		{"helm's record of this release", made, row("Secret", "aerolvm-system", "sh.helm.release.v1.aerolvm.v3"), true},
		{"helm's record of another release", made, row("Secret", "aerolvm-system", "sh.helm.release.v1.aerolvmx.v1"), false},
		{"helm's record of this release elsewhere", made, row("Secret", "other", "sh.helm.release.v1.aerolvm.v1"), false},
		{"another team's aerol names", made, row("Deployment", "aerol-system", "aerol-api"), false},
		{"another team's aerol namespace", made, row("Namespace", "", "aerol-system"), false},
		{"a namespace it made", made, row("Namespace", "", "aerolvm-system"), true},
		{"a namespace it found stays on purpose", found, row("Namespace", "", "aerolvm-system"), false},
		{"with no record, a namespace stays, and is not counted", map[string]string{}, row("Namespace", "", "aerolvm-workers"), false},
		{"with no record, an object is counted by its name", map[string]string{}, row("Deployment", "aerolvm-system", "aerolvm-operator"), true},
		{"the node-setup namespace it made", map[string]string{"node-setup": "br_netfilter"}, row("Namespace", "", "aerolvm-node-setup"), true},
		{"a node-setup namespace it did not make", made, row("Namespace", "", "aerolvm-node-setup"), false},
		{"with no record, node setup's DaemonSet is not counted", map[string]string{}, row("DaemonSet", "aerolvm-node-setup", "aerolvm-node-setup"), false},
		{"with no node setup recorded, its pod is not counted", made, row("Pod", "aerolvm-node-setup", "aerolvm-node-setup-x7k2p"), false},
		{"node setup's DaemonSet, when the install set the nodes up", map[string]string{"node-setup": "br_netfilter"}, row("DaemonSet", "aerolvm-node-setup", "aerolvm-node-setup"), true},
		{"the install's own Role", made, row("Role", "aerolvm-system", "aerolvm-operator-sub-ca"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			un := unFor(tc.record, "aerolvm-system", "aerolvm-workers")
			if got := un.ownLeftover(tc.o); got != tc.want {
				t.Errorf("ownLeftover(%+v) = %v, want %v", tc.o, got, tc.want)
			}
		})
	}
}

// A namespace the install made under a name of your choosing is still
// its own; with no record, such a name is yours, and is not reported.
func TestK8sUninstallCustomNamespaces(t *testing.T) {
	un := unFor(map[string]string{"namespace-made": "created", "worker-namespace-made": "found"}, "cells", "cell-workers")
	for ns, want := range map[string]bool{"cells": true, "cell-workers": false, "shop": false} {
		if got := un.ownLeftover(k8sLeftObject{kind: "Namespace", name: ns}); got != want {
			t.Errorf("namespace %s: %v, want %v", ns, got, want)
		}
	}
	un.mark.data = map[string]string{}
	if un.ownLeftover(k8sLeftObject{kind: "Namespace", name: "cells"}) {
		t.Error("with no record, a namespace of your choosing was taken for the install's")
	}
}

// unFor is an uninstaller of release aerolvm and cluster aerolvm, in
// namespaces ns and workers, whose install record holds record.
func unFor(record map[string]string, ns, workers string) *k8sUninstaller {
	u := &k8sUninstallOptions{namespace: ns, workerNamespace: workers, release: "aerolvm", cluster: "aerolvm"}
	un := newK8sUninstaller(k8sEnv{}, u, func(string, ...any) {}, io.Discard)
	un.mark = k8sMarker{data: record}
	return un
}

// Lines that are not one object as k8sLeftColumns prints it are skipped.
func TestK8sParseLeft(t *testing.T) {
	for _, line := range []string{"", "Namespace\t\t", "a\tb\tc", "\tns\tname\t\t\t\t\t\t", "Pod\tns\t\t\t\t\t\t\t",
		// The eight columns from before the namespace label: not this format.
		"Pod\tns\tp\tn\ti\tc\tr\trn"} {
		if _, ok := k8sParseLeft(line); ok {
			t.Errorf("%q parsed", line)
		}
	}
	o, ok := k8sParseLeft("Pod\tns\tp\tn\ti\tc\tr\trn\tcn\r")
	if !ok || o != (k8sLeftObject{kind: "Pod", ns: "ns", name: "p", appName: "n", instance: "i", cell: "c", helmRelease: "r", helmReleaseNS: "rn", cellNS: "cn"}) {
		t.Errorf("%+v %v", o, ok)
	}
}

// The AerolVM CRDs another cell still uses stay on purpose: the note says
// so, and the leftover check does not count them (#2777 review).
func TestK8sUninstallKeptCRDsAreNotLeft(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	f.set(unAerolClusters, "cells-b/cell-b\n")
	f.set(unListAPI, unRow("CustomResourceDefinition", "", "aerolclusters.aerolvm.io")+unRow("CustomResourceDefinition", "", "aerolnodes.aerolvm.io")+
		unRow("CustomResourceDefinition", "", "sandboxtemplates.k8s.aerolvm.io", "aerolvm", "aerolvm"))
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	if !strings.Contains(strings.Join(un.notes, "\n"), "the AerolVM CRDs stay: another AerolCluster uses them (cells-b/cell-b)") {
		t.Errorf("notes %v", un.notes)
	}
	if strings.Contains(f.record(), "delete crd aerolclusters.aerolvm.io") {
		t.Error("a CRD another cell uses was deleted")
	}
	// With no other cell, a CRD still there is left over.
	f = unCell(t, unOwned)
	f.set(unListAPI, unRow("CustomResourceDefinition", "", "aerolclusters.aerolvm.io"))
	if left, _, _, _, err := unRun(t, f, unOptions(f)); err != nil || strings.Join(left, "\n") != "CustomResourceDefinition aerolclusters.aerolvm.io" {
		t.Fatalf("%v %v", err, left)
	}
}

// With no install record, the namespaces stay, each with a note that it
// may be the install's, and the leftover check does not also report them
// (#2777 review).
func TestK8sUninstallNoRecordNamespaces(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, "")
	f.set(unListAPI, unRow("Namespace", "", "aerolvm-system")+unRow("Namespace", "", "aerolvm-workers")+unRow("Namespace", "", "aerolvm-node-setup"))
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	joined := strings.Join(un.notes, "\n")
	for _, ns := range []string{"aerolvm-system", "aerolvm-workers"} {
		if !strings.Contains(joined, "namespace "+ns+" stays: there is no install record, so it may be the install's. Delete it yourself if it is") {
			t.Errorf("no note for %s: %s", ns, joined)
		}
	}
	if !strings.Contains(joined, "namespace aerolvm-node-setup stays, if it is there: there is no install record") {
		t.Errorf("no note for the node-setup namespace: %s", joined)
	}
}

// The Secrets of this release's Certificates carry no label of the
// release's: under a release name of your own, in a namespace the install
// found, they are still counted, by the Certificates' secretName read
// before the release went (#2777 review).
func TestK8sUninstallCertSecretsAreCounted(t *testing.T) {
	u := &k8sUninstallOptions{namespace: "shop", workerNamespace: "shop-workers", release: "cells-a", cluster: "cells-a"}
	un := newK8sUninstaller(k8sEnv{}, u, func(string, ...any) {}, io.Discard)
	un.mark = k8sMarker{data: map[string]string{"namespace-made": "found"}}
	un.certSecrets = map[string]map[string]bool{"shop": {"cells-a-edge-tls": true}}
	if !un.ownLeftover(k8sLeftObject{kind: "Secret", ns: "shop", name: "cells-a-edge-tls"}) {
		t.Error("the edge certificate's Secret was not counted")
	}
	if un.ownLeftover(k8sLeftObject{kind: "Secret", ns: "shop", name: "shop-tls"}) || un.ownLeftover(k8sLeftObject{kind: "Secret", ns: "other", name: "cells-a-edge-tls"}) {
		t.Error("a Secret of someone else's was counted")
	}
}
