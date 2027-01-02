package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// k8sLongRelease is a release name of helm's longest, 53 characters, with
// a "-" at the 50th: the chart's aerolvm.name cuts it to 50 and drops
// that "-".
var k8sLongRelease = strings.Repeat("a", 49) + "-bcd"

// The AWS KMS ring pod runs as the nodes' account the chart made for this
// release, which carries the KMS role. With any release name but
// "aerolvm", "aerolvm-node" was no account at all: the API refused the
// pod, and the install stopped at the data ring on every run.
func TestK8sInstallRingPodRunsAsTheReleasesNodeAccount(t *testing.T) {
	for _, tc := range []struct{ release, want string }{
		{"aerolvm", "aerolvm-node"},
		{"acme", "acme-node"},
		{k8sLongRelease, strings.Repeat("a", 49) + "-node"},
	} {
		t.Run(tc.release, func(t *testing.T) {
			if got := k8sNodeServiceAccount(tc.release); got != tc.want {
				t.Fatalf("k8sNodeServiceAccount(%q) = %q, want %q", tc.release, got, tc.want)
			}
			f := newInstFake(t)
			o := instOptions(f)
			o.release, o.dryRun = tc.release, true
			o.keyStore, o.kmsKey, o.awsRegion, o.kmsRole = "awskms", "arn:aws:kms:eu-west-1:111122223333:key/k", "eu-west-1", "arn:aws:iam::111122223333:role/ring"
			o.vaultToken = nil
			var plan, notes strings.Builder
			i := &k8sInstaller{env: f.env(), o: o, say: func(format string, args ...any) { fmt.Fprintf(&notes, format+"\n", args...) }, plan: &plan}
			if err := i.ringWrap(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(plan.String(), "namespace: aerolvm-workers") || !strings.Contains(plan.String(), "  serviceAccountName: "+tc.want+"\n") {
				t.Fatalf("the ring pod does not run as %s in aerolvm-workers:\n%s", tc.want, plan.String())
			}
			if tc.release != "aerolvm" && strings.Contains(plan.String(), "aerolvm-node") {
				t.Fatalf("the ring pod names another release's account:\n%s", plan.String())
			}
		})
	}
	// Vault: the pod reads its token from a Secret in the release's
	// namespace, and runs as no account of the chart's.
	f := newInstFake(t)
	o := instOptions(f)
	o.release, o.dryRun = "acme", true
	var plan strings.Builder
	i := &k8sInstaller{env: f.env(), o: o, say: func(string, ...any) {}, plan: &plan}
	if err := i.ringWrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.String(), "serviceAccountName") || !strings.Contains(plan.String(), "namespace: aerolvm-system") {
		t.Fatalf("the Vault ring pod:\n%s", plan.String())
	}
}

// The chart itself names the nodes' account k8sNodeServiceAccount says,
// in the release's namespace and the worker namespace, at any release
// name: the ring pod's account is the chart's, not a copy that drifted.
// It needs Helm 3.8 or later (HELM, AEROLVM_CHART_TOOLS=require).
func TestK8sNodeServiceAccountIsTheCharts(t *testing.T) {
	helm := preflightChartHelm(t)
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(pfChartValues), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, release := range []string{"aerolvm", "acme", k8sLongRelease} {
		cmd := exec.Command(helm, "template", release, filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm-system", "-f", values,
			"--kube-version", "v1.31.0", "--api-versions=apps/v1/StatefulSet,admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy",
			"--set", "audit.credentials.serviceAccount.create=true")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("helm template %s: %v: %s", release, err, stderr.String())
		}
		var nodeAccounts []string
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var obj struct {
				Kind     string
				Metadata struct{ Name, Namespace string }
			}
			if err := dec.Decode(&obj); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", release, err)
			}
			if obj.Kind == "ServiceAccount" && strings.HasSuffix(obj.Metadata.Name, "-node") {
				nodeAccounts = append(nodeAccounts, obj.Metadata.Namespace+"/"+obj.Metadata.Name)
			}
		}
		sort.Strings(nodeAccounts)
		want := k8sNodeServiceAccount(release)
		if got := strings.Join(nodeAccounts, " "); got != "aerolvm-system/"+want+" aerolvm-workers/"+want {
			t.Errorf("release %s: the chart's node accounts are %q, want %s in aerolvm-system and aerolvm-workers", release, got, want)
		}
	}
}

// A cert-manager found in another namespace, as another account (a Helm
// release "cm" names it cm-cert-manager): the approval policies are
// bound to that account. Bound to cert-manager/cert-manager, which is no
// one here, approver-policy approved none of the requests cert-manager
// made, and the cell's certificates never came.
func TestK8sInstallBindsTheFoundCertManagersAccount(t *testing.T) {
	f, o := instFoundCertManager(t, "security", "cm-cert-manager")
	_, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	for _, binding := range []string{"kind: ClusterRoleBinding\nmetadata: { name: aerolvm-cert-manager-policies }", "kind: RoleBinding\nmetadata: { name: aerolvm-edge-policy, namespace: aerolvm-system }"} {
		at := strings.Index(rec, binding)
		if at < 0 {
			t.Fatalf("no %q in the calls", binding)
		}
		subjects := rec[at:]
		if end := strings.Index(subjects, "\n---"); end >= 0 {
			subjects = subjects[:end]
		}
		if !strings.Contains(subjects, "  - { kind: ServiceAccount, name: cm-cert-manager, namespace: security }") {
			t.Errorf("%s does not bind cert-manager's account:\n%s", binding, subjects)
		}
	}
	if strings.Contains(rec, "name: cert-manager, namespace: cert-manager }") {
		t.Error("a binding names cert-manager/cert-manager, which is not where cert-manager runs")
	}
	if !strings.Contains(notes, "cert-manager v1.19.2 is there (namespace security)") {
		t.Errorf("notes %s", notes)
	}
}

// The install's new CA is approved when cert-manager's own account asked
// for it: the account it runs as, wherever it runs. A request from
// cert-manager/cert-manager, which is not that account, is not
// approved.
func TestK8sInstallApprovesTheTrialCAAsTheFoundCertManager(t *testing.T) {
	f := newInstFake(t)
	asked := instRequest("aerolvm-root-1", "aerolvm-root", func(r map[string]any) {
		r["spec"].(map[string]any)["username"] = "system:serviceaccount:security:cm-cert-manager"
	})
	other := instRequest("aerolvm-root-2", "aerolvm-root", nil)
	f.set("-n security get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "", "True")
	f.set("-n security get certificaterequests -o json", instRequests(asked, other))
	i := &k8sInstaller{env: f.env(), o: &k8sInstallOptions{}, say: func(string, ...any) {}, cmNamespace: "security", cmAccount: "cm-cert-manager"}
	if err := i.approveTrialCA(context.Background(), "security", "aerolvm-root"); err != nil {
		t.Fatal(err)
	}
	rec := f.record()
	if !strings.Contains(rec, "patch certificaterequest aerolvm-root-1 ") {
		t.Errorf("cert-manager's request was not approved:\n%s", rec)
	}
	if strings.Contains(rec, "aerolvm-root-2") {
		t.Errorf("a request from another account was approved:\n%s", rec)
	}
}

// k8sFindCertManager reads the account cert-manager's controller runs as:
// the one its pod template names, or the namespace's default.
func TestK8sFindCertManagerAccount(t *testing.T) {
	for _, tc := range []struct{ spec, want string }{
		{`"serviceAccountName":"cm-cert-manager",`, "cm-cert-manager"},
		{"", "default"},
	} {
		f := newInstFake(t)
		f.set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
			`{"items":[{"metadata":{"namespace":"security"},"spec":{"template":{"spec":{`+tc.spec+`"containers":[{"image":"quay.io/jetstack/cert-manager-controller:v1.19.2"}]}}}}]}`)
		found, err := k8sFindCertManager(context.Background(), f.env())
		if err != nil || found == nil || found.namespace != "security" || found.account != tc.want {
			t.Errorf("spec %q: found %+v, %v; want security as %s", tc.spec, found, err, tc.want)
		}
	}
}

// #2774: the install trusts one cert-manager controller's account, so two
// controller-labelled Deployments are refused, in check, before any write;
// a controller that runs as its namespace's default account is used,
// with a warning about the shared identity; and pod mode with AWS KMS,
// whose ring-wrap pod names an account the chart makes only in the
// default mode, is refused at the values check.
func TestK8sInstallCertManagerAccountRules(t *testing.T) {
	const deployments = "get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"
	const warning = "warning: cert-manager runs as the default account of namespace security"
	t.Run("two controllers", func(t *testing.T) {
		f, o := instFoundCertManager(t, "security", "cm-cert-manager")
		// Node setup approved: its privileged pods would be the first
		// thing a late refusal lets through.
		o.nodeSetup = true
		f.set(deployments, `{"items":[
			{"metadata":{"name":"cm-cert-manager","namespace":"security","labels":{"app.kubernetes.io/version":"v1.19.2"}},"spec":{"template":{"spec":{"serviceAccountName":"cm-cert-manager","containers":[{"image":"quay.io/jetstack/cert-manager-controller:v1.19.2"}]}}}},
			{"metadata":{"name":"cert-manager","namespace":"other","labels":{"app.kubernetes.io/version":"v1.19.2"}},"spec":{"template":{"spec":{"containers":[{"image":"quay.io/jetstack/cert-manager-controller:v1.19.2"}]}}}}]}`)
		_, notes, err := instRun(t, f, o)
		want := "there are 2 cert-manager controllers (Deployments labelled app.kubernetes.io/name=cert-manager, app.kubernetes.io/component=controller: security/cm-cert-manager, other/cert-manager)"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err %v, want %q\n%s", err, want, notes)
		}
		// Refused in check, before any write of any kind: no install
		// record, no namespace, no zone label, no node-setup pod, no
		// policy and no helm release (#2810 review).
		if w := regexp.MustCompile(`(?m)^(kubectl( .*)? (apply|create|replace|patch|label|annotate|delete|taint|cordon|drain|scale)( .*)?|helm (upgrade|install|uninstall|rollback)( .*)?)$`).FindAllString(f.record(), -1); len(w) > 0 {
			t.Errorf("the install wrote before it refused: %q", w)
		}
		if _, err := k8sFindCertManager(context.Background(), f.env()); err == nil {
			t.Error("k8sFindCertManager took one of two controllers")
		}
	})
	t.Run("the default account", func(t *testing.T) {
		f, o := instFoundCertManager(t, "security", "")
		_, notes, err := instRun(t, f, o)
		if err != nil {
			t.Fatalf("%v\n%s", err, notes)
		}
		if strings.Count(notes, warning) != 1 {
			t.Errorf("no one warning %q:\n%s", warning, notes)
		}
		if !strings.Contains(f.record(), "- { kind: ServiceAccount, name: default, namespace: security }") {
			t.Error("the policies are not bound to the controller's real account, security/default")
		}
	})
	t.Run("an account of its own", func(t *testing.T) {
		f, o := instFoundCertManager(t, "security", "cm-cert-manager")
		_, notes, err := instRun(t, f, o)
		if err != nil || strings.Contains(notes, "warning: cert-manager runs as the default account") {
			t.Fatalf("%v\n%s", err, notes)
		}
	})
	t.Run("pod mode with AWS KMS", func(t *testing.T) {
		f, o := instFoundCertManager(t, "security", "cm-cert-manager")
		pod := filepath.Join(f.work, "pod.yaml")
		if err := os.WriteFile(pod, []byte("install:\n  mode: pod\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.values = append(o.values, pod)
		_, notes, err := instRun(t, f, o)
		want := "your values set install.mode pod, and --key-store awskms wraps the data ring as the nodes' account"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err %v, want %q\n%s", err, want, notes)
		}
		if rec := f.record(); strings.Contains(rec, "helm upgrade --install") || strings.Contains(rec, "apply") {
			t.Errorf("the install changed something before it refused:\n%s", rec)
		}
	})
	for _, tc := range []struct {
		keyStore, values string
		refused          bool
	}{
		{"awskms", "install:\n  mode: pod\n", true},
		{"awskms", "install:\n  mode: default\n", false},
		{"awskms", "", false},
		{"vault", "install:\n  mode: pod\n", false},
		{"openbao", "install:\n  mode: pod\n", false},
	} {
		var v map[string]any
		if err := yaml.Unmarshal([]byte(tc.values), &v); err != nil {
			t.Fatal(err)
		}
		if err := k8sRefuseKeyStoreValues(v, tc.keyStore); (err != nil) != tc.refused {
			t.Errorf("%s with %q: %v, refused want %v", tc.keyStore, tc.values, err, tc.refused)
		}
	}
}
