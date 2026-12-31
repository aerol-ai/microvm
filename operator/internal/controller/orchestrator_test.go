package controller

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// remoteCluster is a customer's cell: gateways and workers here, its
// orchestrator at Aerol. It runs with the lab's no-pins switch, so its
// nodes join with tokens; pinnedRemote is the cell a customer runs.
func remoteCluster() *v1.AerolCluster {
	c := testCluster()
	c.Annotations = map[string]string{AnnotationInsecureNoRolePins: "true"}
	c.Spec.Servers = v1.ServerSpec{}
	c.Spec.Orchestrator = &v1.OrchestratorSpec{Remote: &v1.RemoteOrchestratorSpec{
		APIURL: "https://api.cell-1.example/", JoinURL: "https://join.cell-1.example:443/",
		Endpoints:        []string{"link.cell-1.example:443", " link-b.cell-1.example:443"},
		EnrollmentSecret: corev1.LocalObjectReference{Name: "enroll"},
		DataRing: &v1.DataRingSpec{
			WrappedKeySecret: corev1.LocalObjectReference{Name: "data-ring-wrapped"},
			KeyStoreSecret:   corev1.LocalObjectReference{Name: "key-store"},
		},
	}}
	return c
}

// labDataRing is c with a lab's plain data ring in place of the
// customer's.
func labDataRing(c *v1.AerolCluster) *v1.AerolCluster {
	c.Spec.Orchestrator.Remote.DataRing = nil
	annotate(AnnotationInsecureDataRing)(c)
	return c
}

// dataRingSecrets are the customer's data-ring Secrets remoteCluster
// names: the wrapped ring and the key store's settings.
func dataRingSecrets() []*corev1.Secret {
	return []*corev1.Secret{
		{ObjectMeta: metav1.ObjectMeta{Name: "data-ring-wrapped", Namespace: testNS}, Data: map[string][]byte{WrappedDataRingKey: wrappedRing(1, "awskms", "")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "key-store", Namespace: testNS}, Data: map[string][]byte{
			"SB_SECRET_PROVIDER": []byte("awskms"), "SB_SECRET_AWS_KMS_KEY_ID": []byte("alias/customer-data-ring"), "AWS_REGION": []byte("eu-west-1"),
		}},
	}
}

// wrappedRing is a wrapped data ring file whose first key's check is
// first repeated: the same first byte is the same ring, whatever the
// wrapping. tag is the key store's version tag ("vault:v2:"), or none.
func wrappedRing(first byte, provider, tag string) []byte {
	check := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{first}, 16))
	wrapped := base64.StdEncoding.EncodeToString([]byte(tag + "ciphertext"))
	return []byte(fmt.Sprintf(`{"format":1,"provider":%q,"key_ref":"alias/customer-data-ring","wrapped":%q,"check":%q}`, provider, wrapped, check))
}

// ringFingerprint is the fingerprint of wrappedRing(first, ...).
func ringFingerprint(first byte) string {
	return ringwire.Fingerprint(bytes.Repeat([]byte{first}, 16))
}

// oneKey is status.dataRing.keys of a ring of one key, key 0.
func oneKey(check []byte) []v1.DataRingKey {
	return []v1.DataRingKey{{ID: 0, State: ringwire.StateCurrent, Check: hex.EncodeToString(check)}}
}

// testKey is one key of ringFile: its id, state, and the byte its check
// repeats.
type testKey struct {
	id    uint32
	state string
	check byte
}

// ringFile is a format 2 wrapped ring of keys, wrapped under tag (a key
// store's version tag, or none): what `sandboxd key rotate` leaves.
func ringFile(tag string, keys ...testKey) []byte {
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	var entries []string
	top := ""
	for _, k := range keys {
		check := b64(bytes.Repeat([]byte{k.check}, 16))
		if k.state == ringwire.StateRetired {
			entries = append(entries, fmt.Sprintf(`{"id":%d,"state":"retired","check":%q}`, k.id, check))
			continue
		}
		w := b64([]byte(fmt.Sprintf("%sciphertext-%d", tag, k.id)))
		entries = append(entries, fmt.Sprintf(`{"id":%d,"state":%q,"wrapped":%q,"check":%q}`, k.id, k.state, w, check))
		if k.state == ringwire.StateCurrent {
			top = fmt.Sprintf(`"wrapped":%q,"check":%q`, w, check)
		}
	}
	return []byte(fmt.Sprintf(`{"format":2,"provider":"awskms","key_ref":"alias/customer-data-ring",%s,"ring":[%s]}`, top, strings.Join(entries, ",")))
}

// acceptFor is the aerolvm.io/accept-data-ring value that lets the ring
// file raw in over the record rec.
func acceptFor(t *testing.T, rec *v1.DataRingStatus, raw []byte) string {
	t.Helper()
	id, err := ringwire.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return acceptName(rec, ringStatus(ringWrapped, id), id.Wrapping)
}

// controlOnlyCluster is Aerol's side of the same cell: servers only.
func controlOnlyCluster() *v1.AerolCluster {
	c := testCluster()
	c.Spec.Gateways = v1.GatewaySpec{}
	c.Spec.WorkerPools = nil
	c.Spec.Orchestrator = &v1.OrchestratorSpec{ControlOnly: &v1.ControlOnlySpec{LinkEndpoints: []string{"link.cell-1.example:443"}, UpgradeFromMin: "v0.7.2"}}
	return c
}

// pinControlOnly gives a control-only cell role pins: an edge domain
// needs them (#2268).
func pinControlOnly(c *v1.AerolCluster) *v1.AerolCluster {
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "aerol-ca"},
		RolePins: &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData}}}
	// A started cell keeps the issuer it started with (externalca.go).
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondExternalCA, Status: metav1.ConditionTrue, Reason: "Test", Message: "test"})
	return c
}

func enrollSecret(tok string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "enroll", Namespace: testNS},
		Data: map[string][]byte{EnrollmentTokenKey: []byte(tok)}}
}

func caPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cell-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Each shape's rules, and the old rules kept for a cell with no
// orchestrator settings.
func TestRefuseOrchestrator(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    func() *v1.AerolCluster
		edit func(c *v1.AerolCluster)
		want string
	}{
		{"both shapes", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly = &v1.ControlOnlySpec{} }, "both set"},
		{"remote with servers", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 3 }, "servers.count must be 0"},
		{"remote api not a URL", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.APIURL = "api.cell-1.example" }, "not an http(s) address"},
		{"remote api ftp", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.APIURL = "ftp://api.cell-1.example" }, "not an http(s) address"},
		{"remote api in the clear", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.APIURL = "http://127.0.0.1:21212" }, "in the clear"},
		{"remote join http", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.JoinURL = "http://join.cell-1.example" }, "joinURL"},
		{"remote join empty", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.JoinURL = "" }, "joinURL"},
		{"remote no endpoints", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.Endpoints = nil }, "orchestrator.remote.endpoints is empty"},
		{"remote endpoint no port", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.Endpoints = []string{"link.cell-1.example"} }, "is not host:port"},
		{"remote endpoint port 0", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.Endpoints = []string{"link:0"} }, "is not host:port"},
		// BYOC M1 review, wiring P3: sandboxd crash-looped on these.
		{"remote endpoint twice", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.Remote.Endpoints = []string{"link.cell-1.example:443", " link.cell-1.example:443"}
		}, "is listed twice"},
		{"remote no enrollment", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollmentSecret.Name = "" }, "needs enrollmentTokenSecret (the one-time token from Aerol's console) or enrollmentSecret"},
		{"remote empty CA name", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.Remote.CABundleSecret = &corev1.LocalObjectReference{}
		}, "caBundleSecret.name is empty"},
		// Phase 4h: a remote cell is pinned, or a lab.
		{"remote with no pins", pinnedRemote, func(c *v1.AerolCluster) { c.Spec.Security.ExternalCA.RolePins = nil }, "needs security.externalCA with rolePins"},
		{"remote with no external CA", pinnedRemote, func(c *v1.AerolCluster) { c.Spec.Security.ExternalCA = nil }, "needs security.externalCA with rolePins"},
		{"remote pins and the lab's", pinnedRemote, annotate(AnnotationInsecureNoRolePins), "are both set: use one"},
		{"lab no-pins on a control-only cell", controlOnlyCluster, annotate(AnnotationInsecureNoRolePins), "orchestrator.remote only"},
		{"lab no-pins on a local cell", testCluster, annotate(AnnotationInsecureNoRolePins), "orchestrator.remote only"},
		// Phase 4a: a remote join sends no key ring, so the cell brings one.
		{"remote no data ring", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.DataRing = nil }, "dataRing is empty"},
		{"remote data ring and the lab's", remoteCluster, annotate(AnnotationInsecureDataRing), "both set"},
		{"remote no wrapped key name", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.DataRing.WrappedKeySecret.Name = "" }, "wrappedKeySecret.name is empty"},
		{"remote no key store name", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.DataRing.KeyStoreSecret.Name = "" }, "keyStoreSecret.name is empty"},
		{"remote data ring in the gossip secret", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.Remote.DataRing.KeyStoreSecret.Name = GossipSecret(c.Name)
		}, "a Secret the operator makes"},
		{"remote data ring in the lab's secret", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.Remote.DataRing.WrappedKeySecret.Name = DataRingSecret(c.Name)
		}, "a Secret the operator makes"},
		{"remote no gateways", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas = 0 }, "at least 1"},
		{"remote no pools", remoteCluster, func(c *v1.AerolCluster) { c.Spec.WorkerPools = nil }, "workerPools is empty"},
		{"control-only gateways", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas = 1 }, "runs no gateways or workers"},
		{"control-only pools", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.WorkerPools = testCluster().Spec.WorkerPools }, "runs no gateways or workers"},
		{"control-only bad endpoint", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{":443"} }, "linkEndpoints"},
		// The edge state report's settings: sandboxd refuses these at start.
		{"control-only edge domain one label", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme" }, "edgeDomain: \"acme\" is a single label"},
		{"control-only edge domain special-use", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.internal" }, "edgeDomain: \"acme.internal\" is a special-use name"},
		{"control-only edge domain with no role pins", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.aerol.cloud" }, "edgeDomain needs security.externalCA.rolePins"},
		{"control-only edge deny everything", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{"0.0.0.0/0"} }, "would deny every address"},
		{"control-only edge deny not a zone", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{"not a zone"} }, "is not a CIDR, an address or a DNS zone"},
		{"control-only edge deny with a comma", controlOnlyCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{"44.200.0.0/16,aerol.cloud"}
		}, "is not one range, address or zone"},
		{"control-only edge deny empty", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{" "} }, "is not one range, address or zone"},
		{"control-only edge host zone a top-level domain", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"com"} }, "edgeHostZones: \"com\" is a single label"},
		{"control-only edge host zone not a zone", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"10.0.0.5"} }, "edgeHostZones: \"10.0.0.5\" is not a DNS zone"},
		{"control-only edge host zones with a comma", controlOnlyCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com,elb.amazonaws.com"}
		}, "is not one DNS zone"},
		{"control-only edge host zone empty", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{""} }, "is not one DNS zone"},
		// The width rules (#2207), the same function as sandboxd's.
		{"control-only edge host zone a cloud apex", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"amazonaws.com"} },
			`edgeHostZones: "amazonaws.com" is a cloud provider's whole domain`},
		{"control-only edge host zone over a wildcard rule, the opt-in", controlOnlyCluster, func(c *v1.AerolCluster) {
			co := c.Spec.Orchestrator.ControlOnly
			co.EdgeHostZones, co.EdgeDeny, co.AllowSharedCloudZone = []string{"elb.amazonaws.com"}, []string{"aerol.elb.amazonaws.com"}, true
		}, `edgeHostZones: every name right under "elb.amazonaws.com" is a public suffix`},
		{"control-only edge host zone shared, no opt-in", controlOnlyCluster, func(c *v1.AerolCluster) {
			co := c.Spec.Orchestrator.ControlOnly
			co.EdgeHostZones, co.EdgeDeny = []string{"elb.us-east-1.amazonaws.com"}, []string{"aerol-edge-1.elb.us-east-1.amazonaws.com"}
		}, "or set orchestrator.controlOnly.allowSharedCloudZone and name each Aerol load balancer under it in orchestrator.controlOnly.edgeDeny"},
		{"control-only edge host zone shared, the opt-in, ranges only", controlOnlyCluster, func(c *v1.AerolCluster) {
			co := c.Spec.Orchestrator.ControlOnly
			co.EdgeHostZones, co.EdgeDeny, co.AllowSharedCloudZone = []string{"elb.us-east-1.amazonaws.com"}, []string{"44.200.0.0/16"}, true
		}, "orchestrator.controlOnly.allowSharedCloudZone takes the shared cloud zone elb.us-east-1.amazonaws.com only when orchestrator.controlOnly.edgeDeny names an Aerol load balancer"},
		{"control-only no servers", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 0 }, "3 or 5"},
		{"control-only no disk", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Storage = v1.StorageSpec{} }, "storage.size is empty"},
		// Each lab key switch on its own shape only.
		{"lab data ring on a control-only cell", controlOnlyCluster, annotate(AnnotationInsecureDataRing), "orchestrator.remote only"},
		{"lab data ring on a local cell", testCluster, annotate(AnnotationInsecureDataRing), "orchestrator.remote only"},
		{"lab shared ring on a remote cell", remoteCluster, annotate(AnnotationInsecureSharedRing), "orchestrator.controlOnly only"},
		{"lab shared ring on a local cell", testCluster, annotate(AnnotationInsecureSharedRing), "orchestrator.controlOnly only"},
		{"local no servers", testCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 0 }, "3 or 5"},
		{"local no gateways", testCluster, func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas = 0 }, "at least 1"},
		{"local no pools", testCluster, func(c *v1.AerolCluster) { c.Spec.WorkerPools = nil }, "workerPools is empty"},
	} {
		c := tc.c()
		tc.edit(c)
		if got := refuseSpec(c); !strings.Contains(got, tc.want) {
			t.Errorf("%s: refuseSpec = %q, want %q", tc.name, got, tc.want)
		}
	}
	for name, c := range map[string]*v1.AerolCluster{"remote": pinnedRemote(), "lab remote": remoteCluster(), "control-only": controlOnlyCluster(), "local": testCluster()} {
		if got := refuseSpec(c); got != "" {
			t.Errorf("a good %s cell is refused: %s", name, got)
		}
	}
	lab := remoteCluster()
	lab.Spec.Orchestrator.Remote.APIURL = "http://127.0.0.1:21212"
	annotate(AnnotationInsecureOrchestratorAPI)(lab)
	if got := refuseSpec(lab); got != "" {
		t.Errorf("an http:// lab API with the annotation is refused: %s", got)
	}
	if got := refuseSpec(labDataRing(remoteCluster())); got != "" {
		t.Errorf("a lab data ring with the annotation is refused: %s", got)
	}
	noLinks := controlOnlyCluster()
	noLinks.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
	if got := refuseSpec(noLinks); got != "" {
		t.Errorf("control-only with no link endpoints is refused: %s", got)
	}
	labRing := controlOnlyCluster()
	annotate(AnnotationInsecureSharedRing)(labRing)
	if got := refuseSpec(labRing); got != "" {
		t.Errorf("a lab shared ring on a control-only cell is refused: %s", got)
	}
}

// annotate sets one lab annotation to "true".
func annotate(key string) func(c *v1.AerolCluster) {
	return func(c *v1.AerolCluster) {
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[key] = "true"
	}
}

// withEnterprise is the templates ConfigMap with SB_ENTERPRISE_MODE=v on
// role's agent.
func withEnterprise(t *testing.T, cm *corev1.ConfigMap, role, v string) *corev1.ConfigMap {
	t.Helper()
	tpl, err := ParsePodTemplate(cm.Data[role])
	if err != nil {
		t.Fatal(err)
	}
	i := containerIndex(tpl.Spec.Containers, AgentContainer)
	tpl.Spec.Containers[i].Env = append(tpl.Spec.Containers[i].Env, corev1.EnvVar{Name: "SB_ENTERPRISE_MODE", Value: v})
	raw, err := yaml.Marshal(tpl)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[role] = string(raw)
	return cm
}

// TestLabRingRefusedInEnterprise (#1955 review R2-P3-1): sandboxd in
// enterprise mode refuses the lab ring switches at start, so the operator
// refuses a cell with one whose templates run enterprise mode, before any
// pod crash-loops: the shared ring by the servers' template, the lab data
// ring by the gateways' and the workers'.
func TestLabRingRefusedInEnterprise(t *testing.T) {
	ctx := context.Background()
	shared := func() *v1.AerolCluster {
		c := controlOnlyCluster()
		c.Annotations = map[string]string{AnnotationInsecureSharedRing: "true"}
		return c
	}
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
		cm   func(*corev1.ConfigMap) *corev1.ConfigMap
		tpl  string
		want string
	}{
		{"shared ring, enterprise servers", shared(), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateServer, "true") }, "aerolvm-pod-templates", "the chart's server template runs sandboxd in enterprise mode"},
		{"lab data ring, enterprise gateways", labDataRing(remoteCluster()), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateGateway, "1") }, "aerolvm-pod-templates", "every gateway pod would crash-loop"},
		{"lab data ring, enterprise workers", labDataRing(remoteCluster()), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateWorker, "TRUE") }, "aerolvm-pod-templates", AnnotationInsecureDataRing + " is a lab switch"},
		{"lab data ring, enterprise off", labDataRing(remoteCluster()), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateWorker, "false") }, "aerolvm-pod-templates", ""},
		{"lab data ring, a value sandboxd does not read", labDataRing(remoteCluster()), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateWorker, "yes") }, "aerolvm-pod-templates", ""},
		{"shared ring, enterprise workers only", shared(), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateWorker, "true") }, "aerolvm-pod-templates", ""},
		{"no lab switch, enterprise everywhere", remoteCluster(), func(cm *corev1.ConfigMap) *corev1.ConfigMap {
			return withEnterprise(t, withEnterprise(t, cm, TemplateServer, "true"), TemplateWorker, "true")
		}, "aerolvm-pod-templates", ""},
		{"no templates to read", shared(), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateServer, "true") }, "", ""},
		{"the templates are not there", shared(), func(cm *corev1.ConfigMap) *corev1.ConfigMap { return withEnterprise(t, cm, TemplateServer, "true") }, "no-such-templates", ""},
		{"a template that does not parse", shared(), func(cm *corev1.ConfigMap) *corev1.ConfigMap {
			cm.Data[TemplateServer] = "{"
			return cm
		}, "aerolvm-pod-templates", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _ := clusterRig(t, tc.c, tc.cm(templates(t)))
			r.Templates = tc.tpl
			got, err := r.refuseLabRingInEnterprise(ctx, tc.c)
			if err != nil || (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("refusal = %q, %v; want %q", got, err, tc.want)
			}
			if tc.want == "" {
				return
			}
			// The cell says so, and nothing is made.
			c := reconcileCluster(t, r)
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused); cond == nil || !strings.Contains(cond.Message, tc.want) || c.Status.Phase != "Refused" {
				t.Fatalf("condition %+v, phase %s", cond, c.Status.Phase)
			}
		})
	}
}

// TestLabRingInEnterpriseReadsTheRecord (#2247 review P3-3, P2-1): the
// enterprise check counts the shared ring when either the record or the
// annotation says so. A cell that started with the ring is refused,
// naming enterprise mode, even with the annotation taken off: its servers
// would still be made with the ring and crash-loop. A cell that has not
// started, whose record is an earlier pass's "false", is refused once the
// annotation is on: the pass would otherwise record "true", make the
// nodes, and start the cell with the ring frozen in. No row makes a node.
func TestLabRingInEnterpriseReadsTheRecord(t *testing.T) {
	ctx := context.Background()
	cell := func(start, rec bool, annotation string) *v1.AerolCluster {
		c := controlOnlyCluster()
		if start {
			c = startedControlOnly(c)
		}
		c.Status.InsecureSharedRing = &rec
		if annotation != "" {
			c.Annotations = map[string]string{AnnotationInsecureSharedRing: annotation}
		}
		return c
	}
	annotationOn := "the annotation " + AnnotationInsecureSharedRing + " is a lab switch"
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
		want string // the refusal, which the cell's message also has
		not  string // what the cell's message must not say
		rec  bool   // the record after the pass
	}{
		{"started with the ring, the annotation taken off", cell(true, true, ""), "this cell's servers started with one shared key ring (status.insecureSharedRing)", "Take the annotation off", true},
		{"started with the ring, the annotation still on", cell(true, true, "true"), annotationOn, "", true},
		// Taking the annotation off also clears the ring change's refusal.
		{"started without the ring, the annotation added", cell(true, false, "true"), annotationOn, "", false},
		// The record follows the annotation until the cell starts.
		{"not started, an earlier pass's record false, the annotation on", cell(false, false, "true"), annotationOn, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := clusterRig(t, tc.c, withEnterprise(t, templates(t), TemplateServer, "true"))
			r.Templates = "aerolvm-pod-templates"
			got, err := r.refuseLabRingInEnterprise(ctx, tc.c)
			if err != nil || !strings.Contains(got, tc.want) {
				t.Fatalf("refusal = %q, %v; want %q", got, err, tc.want)
			}
			c := reconcileCluster(t, r)
			cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
			if cond == nil || cond.Reason != "Unsupported" || c.Status.Phase != "Refused" || !strings.Contains(cond.Message, tc.want) || (tc.not != "" && strings.Contains(cond.Message, tc.not)) {
				t.Fatalf("condition %+v, phase %s; want Unsupported with %q, without %q", cond, c.Status.Phase, tc.want, tc.not)
			}
			if rec := c.Status.InsecureSharedRing; rec == nil || *rec != tc.rec {
				t.Fatalf("record = %v, want %v", rec, tc.rec)
			}
			var nodes v1.AerolNodeList
			if err := cl.List(ctx, &nodes, client.InNamespace(c.Namespace)); err != nil || len(nodes.Items) != 0 {
				t.Fatalf("AerolNodes = %d, %v; want none made for a refused cell", len(nodes.Items), err)
			}
		})
	}
}

// A started cell keeps its shape; one started before the shape existed
// was local.
func TestRefuseShapeChange(t *testing.T) {
	started := func(c *v1.AerolCluster, shape string) *v1.AerolCluster {
		bootstrapped(c)
		if shape != "" {
			meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondOrchestrator, Status: metav1.ConditionTrue, Reason: shape, Message: "x"})
		}
		return c
	}
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
		want string
	}{
		{"new remote", remoteCluster(), ""},
		{"old local stays local", started(testCluster(), ""), ""},
		{"old local to remote", started(remoteCluster(), ""), "here (no orchestrator settings) and cannot change to elsewhere (orchestrator.remote)"},
		{"remote stays remote", started(remoteCluster(), shapeRemote), ""},
		{"remote to local", started(testCluster(), shapeRemote), "elsewhere (orchestrator.remote) and cannot change to here"},
		{"control-only to local", started(testCluster(), shapeControlOnly), "only (orchestrator.controlOnly) and cannot change"},
		{"local to control-only", started(controlOnlyCluster(), shapeLocal), "cannot change to only (orchestrator.controlOnly)"},
	} {
		if got := refuseShapeChange(tc.c); !strings.Contains(got, tc.want) || (tc.want == "") != (got == "") {
			t.Errorf("%s: refuseShapeChange = %q, want %q", tc.name, got, tc.want)
		}
	}
	// Through the reconcile: refused, and nothing is made.
	r, _, cl := clusterRig(t, started(remoteCluster(), shapeLocal), enrollSecret("enroll-tok"))
	got := reconcileCluster(t, r)
	if got.Status.Phase != "Refused" {
		t.Fatalf("a shape change is not refused: %+v", got.Status)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: OrchestratorConfigMap("prod")}, &cm); !apierrors.IsNotFound(err) {
		t.Fatalf("a refused cell got its orchestrator file: %v", err)
	}
}

// A remote cell: no servers, no admin token, no bootstrap of its own. It
// starts when the remote orchestrator answers, calls it with the
// enrollment credential, and makes the gateways' orchestrator file and
// the data plane's gossip key.
func TestRemoteCellReconcile(t *testing.T) {
	c := remoteCluster()
	r, api, cl := clusterRig(t, c)
	r.WorkerNamespace = testWorkerNS
	ctx := context.Background()

	// No enrollment credential yet: said on the cell, nothing called.
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestratorReachable); cond == nil || cond.Reason != "NoEnrollmentCredential" {
		t.Fatalf("no credential: %+v", got.Status.Conditions)
	}
	if len(api.clients) != 0 {
		t.Fatalf("the API was called with no credential: %+v", api.clients)
	}
	var admin corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: AdminSecret("prod")}, &admin); !apierrors.IsNotFound(err) {
		t.Fatalf("a remote cell made an admin token: %v", err)
	}
	for _, name := range []string{ServersService("prod"), APIService("prod"), LinkService("prod")} {
		var svc corev1.Service
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &svc); !apierrors.IsNotFound(err) {
			t.Fatalf("a remote cell has service %s: %v", name, err)
		}
	}
	for _, name := range []string{GatewaysService("prod"), "prod-gateway"} {
		var svc corev1.Service
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &svc); err != nil {
			t.Fatalf("service %s: %v", name, err)
		}
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: OrchestratorConfigMap("prod")}, &cm); err != nil {
		t.Fatal(err)
	}
	if want := "{\n  \"endpoints\": [\n    \"link.cell-1.example:443\",\n    \"link-b.cell-1.example:443\"\n  ]\n}\n"; cm.Data[OrchestratorFileKey] != want {
		t.Fatalf("orchestrator file = %q", cm.Data[OrchestratorFileKey])
	}
	key := gossipKeyIn(t, cl, testNS)
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 32 {
		t.Fatalf("gossip key %q: %v", key, err)
	}
	if k := gossipKeyIn(t, cl, testWorkerNS); k != key {
		t.Fatal("the worker namespace has another gossip key")
	}

	// The credential lands, but the customer's data ring is not there: no
	// node is made, the cell says why, and nothing is called.
	if err := cl.Create(ctx, enrollSecret(" enroll-tok\n")); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing); cond == nil || cond.Reason != "NoDataRing" || !strings.Contains(cond.Message, "data-ring-wrapped") {
		t.Fatalf("no data ring: %+v", got.Status.Conditions)
	}
	if meta.FindStatusCondition(got.Status.Conditions, CondOrchestratorReachable) != nil || len(api.clients) != 0 || len(nodesByRole(t, cl)) != 0 {
		t.Fatalf("a cell with no data ring went on: %+v, %d calls", got.Status.Conditions, len(api.clients))
	}
	for _, s := range dataRingSecrets() {
		if err := cl.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	// The remote cell does not answer yet.
	api.ready = false
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing); cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "Wrapped" {
		t.Fatalf("data ring: %+v", cond)
	}
	// The nodes get the ring and the settings from the operator's own
	// Secrets, in the cell's namespace (gateways) and the worker
	// namespace; the customer's Secrets are not copied as they are.
	want := dataRingSecrets()
	for _, ns := range []string{testNS, testWorkerNS} {
		for name, data := range map[string]map[string][]byte{NodeDataRingSecret("prod"): want[0].Data, NodeKeyStoreSecret("prod"): want[1].Data} {
			var s corev1.Secret
			if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &s); err != nil || !reflect.DeepEqual(s.Data, data) {
				t.Fatalf("%s/%s = %v, %v", ns, name, s.Data, err)
			}
		}
		for _, src := range want {
			if ns == testWorkerNS {
				var s corev1.Secret
				if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: src.Name}, &s); !apierrors.IsNotFound(err) {
					t.Fatalf("the customer's %s was copied to the worker namespace: %v", src.Name, err)
				}
			}
		}
	}
	if want := (v1.DataRingStatus{Kind: "Wrapped", Fingerprint: ringFingerprint(1), WrappingKey: "awskms alias/customer-data-ring", Keys: oneKey(bytes.Repeat([]byte{1}, 16))}); got.Status.DataRing == nil || !reflect.DeepEqual(*got.Status.DataRing, want) {
		t.Fatalf("status.dataRing = %+v", got.Status.DataRing)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestratorReachable); cond == nil || cond.Reason != "Unreachable" {
		t.Fatalf("unreachable: %+v", got.Status.Conditions)
	}
	if meta.IsStatusConditionTrue(got.Status.Conditions, CondBootstrapped) || len(nodesByRole(t, cl)) != 0 {
		t.Fatal("a cell started before its orchestrator answered")
	}

	api.ready = true
	got = reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondBootstrapped) || api.adopted != 0 {
		t.Fatalf("bootstrapped %v, adopted %d", got.Status.Conditions, api.adopted)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestrator); cond == nil || cond.Reason != shapeRemote {
		t.Fatalf("shape not recorded: %+v", cond)
	}
	last := api.clients[len(api.clients)-1]
	if last.base != "https://api.cell-1.example" || last.cred != (Credentials{Token: "enroll-tok"}) {
		t.Fatalf("API client = %+v", last)
	}
	got = reconcileCluster(t, r)
	nodes := nodesByRole(t, cl)
	if len(nodes[v1.RoleServer]) != 0 || len(nodes[v1.RoleGateway]) != 3 || len(nodes[v1.RoleWorker]) != 3 {
		t.Fatalf("nodes = %v", nodes)
	}
	if got.Status.Servers.Desired != 0 {
		t.Fatalf("server tier = %+v", got.Status.Servers)
	}
	if gossipKeyIn(t, cl, testNS) != key {
		t.Fatal("the gossip key changed")
	}
	// The members read says whether it still answers.
	api.membersErr = errors.New("link down")
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestratorReachable); cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "link down") {
		t.Fatalf("members fail: %+v", cond)
	}
	api.membersErr = nil
	got = reconcileCluster(t, r)
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondOrchestratorReachable) {
		t.Fatalf("members answer: %+v", got.Status.Conditions)
	}

	// No Aerol name: no edge state report. With one, each pass writes it
	// for the gateways (edge_state_report.go).
	if _, _, ok := edgeFile(t, cl, got); ok {
		t.Fatal("an edge state report with no Aerol name")
	}
	got.Spec.Edge.Domain = "acme.aerol.cloud"
	got.Spec.Edge.Records = v1.EdgeRecordsAerol
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if rep, _, ok := edgeFile(t, cl, got); !ok || rep.Domain != "acme.aerol.cloud" {
		t.Fatalf("edge state report = %+v %v, want one for acme.aerol.cloud", rep, ok)
	}

	// New endpoints reach the file; a deleted key is not made again under
	// a cell whose secret lost it.
	got.Spec.Orchestrator.Remote.Endpoints = []string{"link-c.cell-1.example:443"}
	if err := cl.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: OrchestratorConfigMap("prod")}, &cm); err != nil || !strings.Contains(cm.Data[OrchestratorFileKey], "link-c.cell-1.example:443") || strings.Contains(cm.Data[OrchestratorFileKey], "link-b") {
		t.Fatalf("orchestrator file after the change = %q %v", cm.Data[OrchestratorFileKey], err)
	}
	var s corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: GossipSecret("prod")}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data = map[string][]byte{"other": []byte("x")}
	if err := cl.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, reconcileReq()); err == nil || !strings.Contains(err.Error(), `has no "key"`) {
		t.Fatalf("a gossip Secret with no key: %v", err)
	}
}

func reconcileReq() ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
}

func gossipKeyIn(t *testing.T, cl client.Client, ns string) string {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: GossipSecret("prod")}, &s); err != nil {
		t.Fatalf("gossip secret in %s: %v", ns, err)
	}
	return string(s.Data[GossipKeyKey])
}

// A control-only cell: servers, the API and the link Service; no
// gateways, no workers.
func TestControlOnlyCellReconcile(t *testing.T) {
	c := controlOnlyCluster()
	c.Spec.Orchestrator.ControlOnly.LinkService = v1.GatewayServiceSpec{Type: corev1.ServiceTypeNodePort, Annotations: map[string]string{"a": "b"}}
	r, _, cl := clusterRig(t, c)
	ctx := context.Background()
	got := reconcileCluster(t, r)
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondOrchestrator); cond == nil || cond.Reason != shapeControlOnly {
		t.Fatalf("shape not recorded: %+v", got.Status.Conditions)
	}
	reconcileCluster(t, r)
	nodes := nodesByRole(t, cl)
	if len(nodes[v1.RoleServer]) != 3 || len(nodes[v1.RoleGateway]) != 0 || len(nodes[v1.RoleWorker]) != 0 {
		t.Fatalf("nodes = %v", nodes)
	}
	var link corev1.Service
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: LinkService("prod")}, &link); err != nil {
		t.Fatal(err)
	}
	if link.Spec.Type != corev1.ServiceTypeNodePort || link.Annotations["a"] != "b" || link.Spec.Selector[LabelComponent] != v1.RoleServer ||
		len(link.Spec.Ports) != 1 || link.Spec.Ports[0].Port != 443 || link.Spec.Ports[0].TargetPort.IntValue() != LinkPort {
		t.Fatalf("link service = %+v", link.Spec)
	}
	for _, name := range []string{ServersService("prod"), APIService("prod")} {
		var svc corev1.Service
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &svc); err != nil {
			t.Fatalf("service %s: %v", name, err)
		}
	}
	for _, name := range []string{GatewaysService("prod"), "prod-gateway", GossipSecret("prod"), OrchestratorConfigMap("prod")} {
		var svc corev1.Service
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &svc); !apierrors.IsNotFound(err) {
			t.Fatalf("a control-only cell has %s: %v", name, err)
		}
	}
	// The link Service is a load balancer when not told otherwise.
	// A new cell's first pass stores its shared-ring record and makes
	// nothing else (#2256); the second makes its objects.
	def := controlOnlyCluster()
	r, _, cl = clusterRig(t, def)
	reconcileCluster(t, r)
	reconcileCluster(t, r)
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: LinkService("prod")}, &link); err != nil || link.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatalf("default link service = %+v %v", link.Spec, err)
	}
}

// The enrollment credential and the CA bundle, each way they can be
// wrong; apiCredentials gives them for a remote cell and never an admin
// token.
func TestRemoteCredentials(t *testing.T) {
	ctx := context.Background()
	ca := caPEM(t)
	withCA := func() *v1.AerolCluster {
		c := remoteCluster()
		c.Spec.Orchestrator.Remote.CABundleSecret = &corev1.LocalObjectReference{Name: "cell-ca"}
		return c
	}
	caSecret := func(data []byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cell-ca", Namespace: testNS}, Data: map[string][]byte{CABundleKey: data}}
	}
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
		objs []client.Object
		want string
	}{
		{"no secret", remoteCluster(), nil, "the enrollment credential"},
		{"empty token", remoteCluster(), []client.Object{enrollSecret("  ")}, `has no "token"`},
		{"no CA secret", withCA(), []client.Object{enrollSecret("t")}, "the orchestrator's CA bundle"},
		{"CA not PEM", withCA(), []client.Object{enrollSecret("t"), caSecret([]byte("nope"))}, "holds no PEM certificate"},
	} {
		cl := newFakeClient(t, append(tc.objs, adminSecret())...)
		if _, err := apiCredentials(ctx, cl, tc.c, time.Now()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	cl := newFakeClient(t, enrollSecret("t"), caSecret(ca), adminSecret())
	cred, err := apiCredentials(ctx, cl, withCA(), time.Now())
	if err != nil || cred != (Credentials{Token: "t", CABundle: string(ca)}) {
		t.Fatalf("cred = %+v %v", cred, err)
	}
	// The real client trusts only that bundle.
	api, ok := DefaultAPIFactory(apiURL(withCA()), cred).(*aerolapi.Client)
	plain := DefaultAPIFactory("https://x", Credentials{Token: "t"}).(*aerolapi.Client)
	if !ok || api.BaseURL != "https://api.cell-1.example" || api.HTTP.Transport == nil || api.HTTP.Transport == plain.HTTP.Transport {
		t.Fatalf("client = %+v", api)
	}
	// Clients with no bundle share one transport (it takes the proxy,
	// #2128), so a client made per reconcile reuses its connections.
	if again := DefaultAPIFactory("https://y", Credentials{Token: "t"}).(*aerolapi.Client); again.HTTP.Transport != plain.HTTP.Transport {
		t.Fatal("a client with no bundle got a transport of its own")
	}
}

// A remote cell's pods join the remote cell at its join address as this
// cluster reaches it, with a token minted there with the enrollment
// credential.
func TestJoinIssuerRemoteCell(t *testing.T) {
	c := bootstrapped(remoteCluster())
	gw := joiningPod("prod-gateway-0", testNS, "m1")
	g := newIssuerRig(t, c, gw, enrollSecret("enroll-tok"), node("prod-gateway-0", v1.RoleGateway, "", "z-a"))
	g.rev.tokens["gw"] = podToken(gw, "m1")
	code, out := g.ask("gw", `{"node":"prod-gateway-0"}`)
	if code != 200 || out["join_url"] != "https://join.cell-1.example:443" {
		t.Fatalf("gateway: %d %v", code, out)
	}
	last := g.api.clients[len(g.api.clients)-1]
	if last.base != "https://api.cell-1.example" || last.cred.Token != "enroll-tok" {
		t.Fatalf("minted through %+v", last)
	}
	if got := joinURL(testCluster(), aerolapi.JoinToken{JoinURLs: []string{"https://s1:7003"}}); got != "https://s1:7003" {
		t.Fatalf("a local cell's join URL = %q", got)
	}
}

// Each shape's pod settings: a control-only server listens for links and
// serves no sandbox route; a remote gateway reads its orchestrator file
// from the ConfigMap, setup included; a remote worker gossips with the
// gateways under the data plane's key.
func TestOrchestratorPodSettings(t *testing.T) {
	tpls := templates(t)
	stamp := func(c *v1.AerolCluster, n *v1.AerolNode, tmpl string) *corev1.Pod {
		t.Helper()
		tm, err := ParsePodTemplate(tpls.Data[tmpl])
		if err != nil {
			t.Fatal(err)
		}
		in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: testNS, Version: "v0.7.2", PVC: "data-x"}
		if tmpl == TemplateWorker {
			in.Pool, in.Namespace = &c.Spec.WorkerPools[0], testWorkerNS
		}
		pod, err := Stamp(tm, in)
		if err != nil {
			t.Fatal(err)
		}
		return pod
	}
	env := func(p *corev1.Pod, container, name string) (corev1.EnvVar, bool) {
		for _, e := range p.Spec.Containers[containerIndex(p.Spec.Containers, container)].Env {
			if e.Name == name {
				return e, true
			}
		}
		return corev1.EnvVar{}, false
	}
	has := func(p *corev1.Pod, name, want string) bool {
		e, ok := env(p, AgentContainer, name)
		return ok && e.Value == want
	}

	srv := stamp(controlOnlyCluster(), node("prod-server-1", v1.RoleServer, "", "z-b"), TemplateServer)
	if !has(srv, "SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443") || !has(srv, "SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false") ||
		!has(srv, "SB_CLUSTER_LINK_ENDPOINTS", "link.cell-1.example:443") {
		t.Fatalf("control-only server env = %+v", srv.Spec.Containers[containerIndex(srv.Spec.Containers, AgentContainer)].Env)
	}
	bare := controlOnlyCluster()
	bare.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
	if _, ok := env(stamp(bare, node("prod-server-1", v1.RoleServer, "", "z-b"), TemplateServer), AgentContainer, "SB_CLUSTER_LINK_ENDPOINTS"); ok {
		t.Fatal("link endpoints set with none given")
	}
	// The edge state settings: set only for an Aerol name, so a cell
	// without one renders as before.
	for _, name := range []string{"SB_CLUSTER_EDGE_DOMAIN", "SB_CLUSTER_EDGE_DENY", "SB_CLUSTER_EDGE_HOST_ZONES", "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE"} {
		if _, ok := env(srv, AgentContainer, name); ok {
			t.Fatalf("%s set with no edge domain", name)
		}
	}
	aerolName := pinControlOnly(controlOnlyCluster())
	aerolName.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.aerol.cloud"
	aerolName.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{"44.200.0.0/16", "aerol.cloud", "aerol-edge-1.elb.us-east-1.amazonaws.com"}
	aerolName.Spec.Orchestrator.ControlOnly.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com", "lb.bank.example.com"}
	aerolName.Spec.Orchestrator.ControlOnly.AllowSharedCloudZone = true
	edgeSrv := stamp(aerolName, node("prod-server-1", v1.RoleServer, "", "z-b"), TemplateServer)
	if !has(edgeSrv, "SB_CLUSTER_EDGE_DOMAIN", "acme.aerol.cloud") || !has(edgeSrv, "SB_CLUSTER_EDGE_DENY", "44.200.0.0/16,aerol.cloud,aerol-edge-1.elb.us-east-1.amazonaws.com") ||
		!has(edgeSrv, "SB_CLUSTER_EDGE_HOST_ZONES", "elb.us-east-1.amazonaws.com,lb.bank.example.com") || !has(edgeSrv, "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE", "true") {
		t.Fatalf("control-only server env with an Aerol name = %+v", edgeSrv.Spec.Containers[containerIndex(edgeSrv.Spec.Containers, AgentContainer)].Env)
	}
	if why := refuseSpec(aerolName); why != "" {
		t.Fatalf("an Aerol name refused: %s", why)
	}
	// A control-only server holds the control ring alone unless the lab
	// annotation asks for one shared ring.
	if _, ok := env(srv, AgentContainer, "SB_CLUSTER_INSECURE_SHARED_RING"); ok {
		t.Fatal("a control-only server keeps a shared ring without the lab annotation")
	}
	labCell := controlOnlyCluster()
	annotate(AnnotationInsecureSharedRing)(labCell)
	if lab := stamp(labCell, node("prod-server-1", v1.RoleServer, "", "z-b"), TemplateServer); !has(lab, "SB_CLUSTER_INSECURE_SHARED_RING", "true") {
		t.Fatalf("lab control-only server env = %+v", lab.Spec.Containers[containerIndex(lab.Spec.Containers, AgentContainer)].Env)
	}

	gw := stamp(remoteCluster(), node("prod-gateway-0", v1.RoleGateway, "", "z-a"), TemplateGateway)
	file := orchestratorDir + "/" + OrchestratorFileKey
	if !has(gw, "SB_CLUSTER_ORCHESTRATOR", "remote") || !has(gw, "SB_CLUSTER_ORCHESTRATOR_FILE", file) ||
		!has(gw, "SB_BOOTSTRAP_PEERS", "prod-gateways."+testNS+".svc:7001") {
		t.Fatalf("remote gateway env = %+v", gw.Spec.Containers[containerIndex(gw.Spec.Containers, AgentContainer)].Env)
	}
	if e, _ := env(gw, AgentContainer, "SB_GOSSIP_SECRET_KEY"); e.ValueFrom == nil || e.ValueFrom.SecretKeyRef.Name != GossipSecret("prod") || e.ValueFrom.SecretKeyRef.Key != GossipKeyKey {
		t.Fatalf("gossip key = %+v", e)
	}
	if v := volumeNamed(gw.Spec.Volumes, OrchestratorVolume); v == nil || v.ConfigMap == nil || v.ConfigMap.Name != OrchestratorConfigMap("prod") {
		t.Fatalf("orchestrator volume = %+v", v)
	}
	for name, list := range map[string][]corev1.Container{AgentContainer: gw.Spec.Containers, SetupContainer: gw.Spec.InitContainers} {
		var mount *corev1.VolumeMount
		for _, m := range list[containerIndex(list, name)].VolumeMounts {
			if m.Name == OrchestratorVolume {
				mount = &m
			}
		}
		// A whole-directory mount: the kubelet updates no subPath file.
		if mount == nil || mount.MountPath != orchestratorDir || mount.SubPath != "" || !mount.ReadOnly {
			t.Fatalf("%s mount = %+v", name, mount)
		}
	}
	// Setup writes sandboxd.env from its own SB_ settings: the join
	// reads remote, the key and the file from it.
	if setup := gw.Spec.InitContainers[containerIndex(gw.Spec.InitContainers, SetupContainer)]; !hasEnv(setup.Env, "SB_GOSSIP_SECRET_KEY") {
		t.Fatal("setup lacks the gossip key")
	}

	wk := stamp(remoteCluster(), node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), TemplateWorker)
	if !has(wk, "SB_CLUSTER_ORCHESTRATOR", "remote") || !has(wk, "SB_BOOTSTRAP_PEERS", "prod-gateways."+testNS+".svc:7001") {
		t.Fatalf("remote worker env = %+v", wk.Spec.Containers[containerIndex(wk.Spec.Containers, AgentContainer)].Env)
	}
	if _, ok := env(wk, AgentContainer, "SB_CLUSTER_ORCHESTRATOR_FILE"); ok || volumeNamed(wk.Spec.Volumes, OrchestratorVolume) != nil {
		t.Fatal("a worker got the gateways' orchestrator file")
	}
	// sandboxd starts a remote node only with pins or its lab switch
	// (config.checkRemoteRolePins): the lab cell gives both roles the
	// switch, and setup writes it to sandboxd.env for the join's own
	// check. A pinned cell gives it to neither: sandboxd refuses the two
	// together.
	for _, pod := range []*corev1.Pod{gw, wk} {
		setup := pod.Spec.InitContainers[containerIndex(pod.Spec.InitContainers, SetupContainer)]
		if !has(pod, envInsecureNoRolePins, "true") || !hasEnv(setup.Env, envInsecureNoRolePins) {
			t.Fatalf("lab remote %s env = %+v", pod.Name, pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)].Env)
		}
	}
	for tmpl, n := range map[string]*v1.AerolNode{
		TemplateGateway: node("prod-gateway-0", v1.RoleGateway, "", "z-a"),
		TemplateWorker:  node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"),
	} {
		if _, ok := env(stamp(pinnedRemote(), n, tmpl), AgentContainer, envInsecureNoRolePins); ok {
			t.Fatalf("a pinned remote %s got the lab switch", n.Spec.Role)
		}
	}
	local := stamp(testCluster(), node("prod-gateway-0", v1.RoleGateway, "", "z-a"), TemplateGateway)
	if _, ok := env(local, AgentContainer, "SB_CLUSTER_ORCHESTRATOR"); ok {
		t.Fatal("a local cell's gateway is remote")
	}

	// Phase 4a: both remote roles hold the data ring, wrapped by the
	// customer's key store; a local cell's nodes are as before.
	mounts := func(p *corev1.Pod, list []corev1.Container, name string) *corev1.VolumeMount {
		for _, m := range list[containerIndex(list, name)].VolumeMounts {
			if m.Name == DataRingVolume {
				return &m
			}
		}
		return nil
	}
	for what, p := range map[string]*corev1.Pod{"gateway": gw, "worker": wk} {
		if !has(p, "SB_CREDENTIAL_KEY_CUSTODY", "wrapped") || !has(p, "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", dataRingFile) {
			t.Fatalf("remote %s data ring env = %+v", what, p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Env)
		}
		for _, insecure := range []string{"SB_CLUSTER_INSECURE_CREDENTIALS", "SB_CREDENTIAL_ENCRYPTION_KEY"} {
			if _, ok := env(p, AgentContainer, insecure); ok {
				t.Fatalf("remote %s with a wrapped ring sets %s", what, insecure)
			}
		}
		agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
		setup := p.Spec.InitContainers[containerIndex(p.Spec.InitContainers, SetupContainer)]
		for name, from := range map[string][]corev1.EnvFromSource{AgentContainer: agent.EnvFrom, SetupContainer: setup.EnvFrom} {
			found := false
			for _, f := range from {
				found = found || (f.SecretRef != nil && f.SecretRef.Name == NodeKeyStoreSecret("prod"))
				if f.SecretRef != nil && f.SecretRef.Name == "key-store" {
					t.Fatalf("remote %s %s reads the customer's key store Secret", what, name)
				}
			}
			if !found {
				t.Fatalf("remote %s %s lacks the key store settings: %+v", what, name, from)
			}
		}
		v := volumeNamed(p.Spec.Volumes, DataRingVolume)
		if v == nil || v.Secret == nil || v.Secret.SecretName != NodeDataRingSecret("prod") || len(v.Secret.Items) != 1 || v.Secret.Items[0].Key != WrappedDataRingKey ||
			v.Secret.DefaultMode == nil || *v.Secret.DefaultMode&0o007 != 0 {
			t.Fatalf("remote %s data ring volume = %+v", what, v)
		}
		// Only setup reads the Secret's file; sandboxd reads setup's copy.
		if m := mounts(p, p.Spec.InitContainers, SetupContainer); m == nil || m.MountPath != dataRingDir || !m.ReadOnly {
			t.Fatalf("remote %s setup data ring mount = %+v", what, m)
		}
		if m := mounts(p, p.Spec.Containers, AgentContainer); m != nil {
			t.Fatalf("remote %s agent mounts the data ring Secret: %+v", what, m)
		}
		if !hasEnv(setup.Env, "SB_CREDENTIAL_KEY_CUSTODY") || !hasEnv(setup.Env, "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH") {
			t.Fatalf("remote %s setup lacks the data ring settings", what)
		}
		// Phase 4a.1: sandboxd's live view holds the ring's two ciphertext
		// files, never the Vault token, and only sandboxd mounts it.
		live := volumeNamed(p.Spec.Volumes, LiveRingVolume)
		if live == nil || live.Secret == nil || live.Secret.SecretName != NodeDataRingSecret("prod") || live.Secret.Optional == nil || !*live.Secret.Optional ||
			len(live.Secret.Items) != 2 || live.Secret.Items[0].Key != WrappedDataRingKey || live.Secret.Items[1].Key != WrappedDataRingPrevKey {
			t.Fatalf("remote %s live ring volume = %+v", what, live)
		}
		var liveMount *corev1.VolumeMount
		for i, m := range agent.VolumeMounts {
			if m.Name == LiveRingVolume {
				liveMount = &agent.VolumeMounts[i]
			}
		}
		if liveMount == nil || !liveMount.ReadOnly || !has(p, "SB_CREDENTIAL_KEY_WRAPPED_SOURCE", liveRingDir+"/"+WrappedDataRingKey) {
			t.Fatalf("remote %s agent live ring mount = %+v", what, liveMount)
		}
		for _, m := range setup.VolumeMounts {
			if m.Name == LiveRingVolume {
				t.Fatalf("remote %s setup mounts the live ring", what)
			}
		}
	}
	for _, p := range []*corev1.Pod{local, srv} {
		if _, ok := env(p, AgentContainer, "SB_CREDENTIAL_KEY_CUSTODY"); ok || volumeNamed(p.Spec.Volumes, DataRingVolume) != nil {
			t.Fatal("a local or control-only node got a data ring")
		}
	}

	// A lab's plain ring: a file setup copies from the operator's Secret,
	// with the opt-out. Never environment (review P3-4): neither the pod
	// spec nor sandboxd.env holds the key.
	lab := stamp(labDataRing(remoteCluster()), node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), TemplateWorker)
	if !has(lab, "SB_CLUSTER_INSECURE_CREDENTIALS", "true") || !has(lab, "SB_CREDENTIAL_ENCRYPTION_KEY_PATH", labRingFile) {
		t.Fatal("a lab worker lacks the opt-out or its ring file")
	}
	if _, ok := env(lab, AgentContainer, "SB_CREDENTIAL_ENCRYPTION_KEY"); ok {
		t.Fatal("a lab worker has its ring in its environment")
	}
	if v := volumeNamed(lab.Spec.Volumes, DataRingVolume); v == nil || v.Secret.SecretName != NodeDataRingSecret("prod") || len(v.Secret.Items) != 1 || v.Secret.Items[0].Key != DataRingKey {
		t.Fatalf("lab data ring volume = %+v", v)
	}
	if volumeNamed(lab.Spec.Volumes, LiveRingVolume) != nil {
		t.Fatal("a lab worker got the live wrapped ring view")
	}
	if m := mounts(lab, lab.Spec.Containers, AgentContainer); m != nil {
		t.Fatal("a lab worker's sandboxd container mounts the ring")
	}
	if _, ok := env(lab, AgentContainer, "SB_CREDENTIAL_KEY_CUSTODY"); ok {
		t.Fatal("a lab worker got the wrapped ring's settings")
	}

	// Vault with a token Secret: the token is in the setup-only volume,
	// and sandboxd is told the file (review P2-3).
	vc := remoteCluster()
	vc.Spec.Orchestrator.Remote.DataRing.Provider = "vault"
	vc.Spec.Orchestrator.Remote.DataRing.VaultTokenSecret = &corev1.LocalObjectReference{Name: "vault-token"}
	vw := stamp(vc, node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), TemplateWorker)
	if !has(vw, "SB_SECRET_VAULT_TOKEN_FILE", vaultTokenFile) {
		t.Fatal("a vault worker is not told its token file")
	}
	if v := volumeNamed(vw.Spec.Volumes, DataRingVolume); v == nil || len(v.Secret.Items) != 2 || v.Secret.Items[1].Key != nodeVaultTokenKey {
		t.Fatalf("vault data ring volume = %+v", v)
	}
	if m := mounts(vw, vw.Spec.Containers, AgentContainer); m != nil {
		t.Fatal("a vault worker's sandboxd container mounts the token")
	}
	if has(vw, "SB_SECRET_VAULT_CACERT", vaultCAFile) {
		t.Fatal("a vault worker with no CA Secret is told a CA file")
	}
	// And a CA Secret: its bundle in the same setup-only volume, and
	// sandboxd told the file setup copies it to.
	vc.Spec.Orchestrator.Remote.DataRing.VaultCASecret = &corev1.LocalObjectReference{Name: "vault-ca"}
	vca := stamp(vc, node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), TemplateWorker)
	if !has(vca, "SB_SECRET_VAULT_CACERT", vaultCAFile) || !has(vca, "SB_SECRET_VAULT_TOKEN_FILE", vaultTokenFile) {
		t.Fatal("a vault worker with a CA Secret is not told its CA file")
	}
	if v := volumeNamed(vca.Spec.Volumes, DataRingVolume); v == nil || len(v.Secret.Items) != 3 || v.Secret.Items[2].Key != nodeVaultCAKey || v.Secret.Items[2].Path != nodeVaultCAKey {
		t.Fatalf("vault data ring volume with a CA = %+v", v)
	}
	// Route-wall review round 2 P3: a remote cell's gateway and worker take
	// the admin token on a loopback listener of their own, never the API
	// port (a mesh sidecar delivers outside callers there from loopback);
	// a local cell's pod is as it was.
	for name, p := range map[string]*corev1.Pod{"gateway": gw, "worker": wk} {
		socket := publicAPISocketDir + "/api/api.sock"
		if !has(p, "SB_PAT_SCOPE", "host") || !has(p, "SB_PAT_LOCAL_LISTEN", RemotePATLocalListen) ||
			!has(p, "SB_PUBLIC_API_SOCKET", socket) || !has(p, "SB_PUBLIC_API_SOCKET_GROUP", "65532") {
			t.Fatalf("remote %s PAT env = %+v", name, p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Env)
		}
		if v := volumeNamed(p.Spec.Volumes, PublicAPIVolume); v == nil || v.EmptyDir == nil {
			t.Fatalf("remote %s public socket volume = %+v", name, v)
		}
		mounted := false
		for _, m := range p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].VolumeMounts {
			mounted = mounted || (m.Name == PublicAPIVolume && m.MountPath == publicAPISocketDir)
		}
		if !mounted {
			t.Fatalf("remote %s: the public socket's folder is not mounted", name)
		}
	}
	for _, key := range []string{"SB_PAT_SCOPE", "SB_PAT_LOCAL_LISTEN", "SB_PUBLIC_API_SOCKET"} {
		if _, ok := env(local, AgentContainer, key); ok {
			t.Fatalf("a local cell's gateway got %s", key)
		}
	}
	if volumeNamed(local.Spec.Volumes, PublicAPIVolume) != nil {
		t.Fatal("a local cell's gateway got the public socket volume")
	}
}

// A lab remote cell's plain data ring is made once, kept, and copied to
// the worker namespace; the cell names it Insecure.
func TestRemoteCellLabDataRing(t *testing.T) {
	ctx := context.Background()
	r, _, cl := clusterRig(t, labDataRing(remoteCluster()))
	r.WorkerNamespace = testWorkerNS
	if err := cl.Create(ctx, enrollSecret("enroll-tok")); err != nil {
		t.Fatal(err)
	}
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondDataRing); cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "Insecure" {
		t.Fatalf("data ring: %+v", got.Status.Conditions)
	}
	ring := func(ns, name string) []byte {
		t.Helper()
		var s corev1.Secret
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &s); err != nil {
			t.Fatal(err)
		}
		return s.Data[DataRingKey]
	}
	first := ring(testNS, DataRingSecret("prod"))
	raw, err := base64.StdEncoding.DecodeString(string(first))
	if err != nil || len(raw) != 32 {
		t.Fatalf("lab data ring = %q, %v", first, err)
	}
	for _, ns := range []string{testNS, testWorkerNS} {
		if string(ring(ns, NodeDataRingSecret("prod"))) != string(first) {
			t.Fatalf("the nodes in %s get another data ring", ns)
		}
	}
	if want := (v1.DataRingStatus{Kind: "Insecure", Fingerprint: ringwire.PlainFingerprint(raw), Keys: oneKey(ringwire.KeyCheck(raw))}); got.Status.DataRing == nil || !reflect.DeepEqual(*got.Status.DataRing, want) {
		t.Fatalf("status.dataRing = %+v", got.Status.DataRing)
	}
	reconcileCluster(t, r)
	if string(ring(testNS, DataRingSecret("prod"))) != string(first) {
		t.Fatal("the lab data ring changed: what it sealed would not open")
	}
	// The gossip key and the data ring are two keys.
	var g corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: GossipSecret("prod")}, &g); err != nil || string(g.Data[GossipKeyKey]) == string(first) {
		t.Fatalf("gossip key = data ring: %v", err)
	}
}

// readDataRing names what the customer's data ring lacks, and refuses a
// key store Secret that holds more than settings (review P2-3, P3-4).
func TestReadDataRing(t *testing.T) {
	ctx := context.Background()
	vault := func(c *v1.AerolCluster) {
		c.Spec.Orchestrator.Remote.DataRing.Provider = "vault"
		c.Spec.Orchestrator.Remote.DataRing.VaultTokenSecret = &corev1.LocalObjectReference{Name: "vault-token"}
	}
	vaultSecrets := func(s []*corev1.Secret) []*corev1.Secret {
		s[0].Data[WrappedDataRingKey] = wrappedRing(1, "vault", "vault:v2:")
		s[1].Data = map[string][]byte{"SB_SECRET_PROVIDER": []byte("vault"), "SB_SECRET_VAULT_ADDR": []byte("https://vault.bank.example:8200"), "SB_SECRET_VAULT_KEY_NAME": []byte("data-ring")}
		return append(s, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "vault-token", Namespace: testNS}, Data: map[string][]byte{VaultTokenKey: []byte("hvs.token")}})
	}
	// A Vault with a private CA (#2743 item 9): its bundle in a Secret of
	// its own, the third after the ring's and the token's.
	ca := caPEM(t)
	vaultCA := func(c *v1.AerolCluster) {
		vault(c)
		c.Spec.Orchestrator.Remote.DataRing.VaultCASecret = &corev1.LocalObjectReference{Name: "vault-ca"}
	}
	vaultCASecrets := func(bundle []byte) func([]*corev1.Secret) []*corev1.Secret {
		return func(s []*corev1.Secret) []*corev1.Secret {
			data := map[string][]byte{}
			if bundle != nil {
				data[VaultCAKey] = bundle
			}
			return append(vaultSecrets(s), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "vault-ca", Namespace: testNS}, Data: data})
		}
	}
	for _, tc := range []struct {
		name    string
		cluster func(*v1.AerolCluster)
		edit    func([]*corev1.Secret) []*corev1.Secret
		want    string
		check   func(t *testing.T, src dataRingSource)
	}{
		{name: "all there", check: func(t *testing.T, src dataRingSource) {
			if src.id.Fingerprint != ringFingerprint(1) || src.keyStore["AWS_REGION"] == nil || len(src.ring) != 1 {
				t.Fatalf("source = %+v", src)
			}
		}},
		{name: "no wrapped ring", edit: func(s []*corev1.Secret) []*corev1.Secret {
			s[0].Data = map[string][]byte{"other": []byte("x")}
			return s
		}, want: `has no "wrapped"`},
		{name: "not a ring", edit: func(s []*corev1.Secret) []*corev1.Secret {
			s[0].Data[WrappedDataRingKey] = []byte(`{"format":2}`)
			return s
		}, want: "is not a wrapped data ring"},
		{name: "no provider", edit: func(s []*corev1.Secret) []*corev1.Secret { delete(s[1].Data, "SB_SECRET_PROVIDER"); return s }, want: "has no SB_SECRET_PROVIDER"},
		{name: "another provider", edit: func(s []*corev1.Secret) []*corev1.Secret { s[1].Data["SB_SECRET_PROVIDER"] = []byte("vault"); return s }, want: "make them the same"},
		{name: "ring wrapped by another provider", edit: func(s []*corev1.Secret) []*corev1.Secret {
			s[0].Data[WrappedDataRingKey] = wrappedRing(1, "vault", "")
			return s
		}, want: "is wrapped by vault"},
		{name: "a Vault token in the settings", edit: func(s []*corev1.Secret) []*corev1.Secret { s[1].Data["VAULT_TOKEN"] = []byte("x"); return s }, want: "has VAULT_TOKEN: it holds only the key store's settings"},
		{name: "an AWS secret key in the settings", edit: func(s []*corev1.Secret) []*corev1.Secret { s[1].Data["AWS_SECRET_ACCESS_KEY"] = []byte("x"); return s }, want: "has AWS_SECRET_ACCESS_KEY"},
		{name: "another sandboxd setting", edit: func(s []*corev1.Secret) []*corev1.Secret {
			s[1].Data["SB_CREDENTIAL_ENCRYPTION_KEY"] = []byte("x")
			return s
		}, want: "has SB_CREDENTIAL_ENCRYPTION_KEY"},
		{name: "pkcs11 settings", edit: func(s []*corev1.Secret) []*corev1.Secret {
			s[1].Data["SB_SECRET_PKCS11_MODULE"] = []byte("/x.so")
			return s
		}, want: "pkcs11 is not supported"},
		{name: "no secrets", edit: func([]*corev1.Secret) []*corev1.Secret { return nil }, want: `"data-ring-wrapped" not found`},
		{name: "vault with its token", cluster: vault, edit: vaultSecrets, check: func(t *testing.T, src dataRingSource) {
			if string(src.ring[nodeVaultTokenKey]) != "hvs.token" || src.id.WrappingKey != "vault alias/customer-data-ring [vault:v2]" {
				t.Fatalf("source = %+v", src)
			}
			if _, ok := src.keyStore["SB_SECRET_VAULT_TOKEN_FILE"]; ok || len(src.keyStore) != 3 {
				t.Fatalf("settings = %v", src.keyStore)
			}
		}},
		{name: "vault token file set twice", cluster: vault, edit: func(s []*corev1.Secret) []*corev1.Secret {
			s = vaultSecrets(s)
			s[1].Data["SB_SECRET_VAULT_TOKEN_FILE"] = []byte("/x")
			return s
		}, want: "set one or the other"},
		{name: "vault token Secret empty", cluster: vault, edit: func(s []*corev1.Secret) []*corev1.Secret {
			s = vaultSecrets(s)
			s[2].Data = map[string][]byte{}
			return s
		}, want: `vault-token has no "token"`},
		{name: "vault token Secret missing", cluster: vault, edit: func(s []*corev1.Secret) []*corev1.Secret { return vaultSecrets(s)[:2] }, want: `"vault-token" not found`},
		{name: "vault with its CA", cluster: vaultCA, edit: vaultCASecrets(ca), check: func(t *testing.T, src dataRingSource) {
			if !bytes.Equal(src.ring[nodeVaultCAKey], ca) || string(src.ring[nodeVaultTokenKey]) != "hvs.token" {
				t.Fatalf("ring = %v", src.ring)
			}
			if _, ok := src.keyStore["SB_SECRET_VAULT_CACERT"]; ok || len(src.keyStore) != 3 {
				t.Fatalf("settings = %v", src.keyStore)
			}
		}},
		{name: "vault CA file set twice", cluster: vaultCA, edit: func(s []*corev1.Secret) []*corev1.Secret {
			s = vaultCASecrets(ca)(s)
			s[1].Data["SB_SECRET_VAULT_CACERT"] = []byte("/x")
			return s
		}, want: "the operator sets it for dataRing.vaultCASecret; set one or the other"},
		{name: "vault CA Secret with no ca.crt", cluster: vaultCA, edit: vaultCASecrets(nil), want: `vault-ca's "ca.crt" holds no PEM certificate`},
		{name: "vault CA that is not PEM", cluster: vaultCA, edit: vaultCASecrets([]byte("not a certificate")), want: "holds no PEM certificate"},
		{name: "vault CA that is a key", cluster: vaultCA, edit: vaultCASecrets(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})), want: `"ca.crt" holds a PRIVATE KEY, not only certificates`},
		// A key beside the certificate is refused too: it would reach
		// every node with the CA.
		{name: "vault CA with a key after it", cluster: vaultCA, edit: vaultCASecrets(append(append([]byte{}, ca...), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}})...)),
			want: `holds a EC PRIVATE KEY, not only certificates`},
		{name: "vault CA with a broken certificate", cluster: vaultCA, edit: vaultCASecrets(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})),
			want: "holds a certificate that does not parse"},
		// Text around the certificate does not reach the nodes: they get
		// the certificate alone.
		{name: "vault CA with text around it", cluster: vaultCA, edit: vaultCASecrets(append(append([]byte("Bank Vault CA, 2026\n"), ca...), []byte("end\n")...)), check: func(t *testing.T, src dataRingSource) {
			if !bytes.Equal(src.ring[nodeVaultCAKey], ca) {
				t.Fatalf("the nodes get %q, want the certificate alone", src.ring[nodeVaultCAKey])
			}
		}},
		{name: "vault CA Secret missing", cluster: vaultCA, edit: func(s []*corev1.Secret) []*corev1.Secret { return vaultCASecrets(ca)(s)[:3] }, want: `"vault-ca" not found`},
		{name: "vault settings may name a CA file of their own", cluster: vault, edit: func(s []*corev1.Secret) []*corev1.Secret {
			s = vaultSecrets(s)
			s[1].Data["SB_SECRET_VAULT_CACERT"] = []byte("/etc/ssl/vault.pem")
			return s
		}, check: func(t *testing.T, src dataRingSource) {
			if string(src.keyStore["SB_SECRET_VAULT_CACERT"]) != "/etc/ssl/vault.pem" || src.ring[nodeVaultCAKey] != nil {
				t.Fatalf("source = %+v", src)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := remoteCluster()
			if tc.cluster != nil {
				tc.cluster(c)
			}
			secrets := dataRingSecrets()
			if tc.edit != nil {
				secrets = tc.edit(secrets)
			}
			var objs []client.Object
			for _, s := range secrets {
				objs = append(objs, s)
			}
			r, _, _ := clusterRig(t, c, objs...)
			src, err := r.readDataRing(ctx, c)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				tc.check(t, src)
				return
			}
			if _, ok := isRefusal(err); !ok || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal with %q", err, tc.want)
			}
		})
	}
}

// A template with a listener of its own (enterprise mode) keeps it, and one
// that names its own public socket keeps that; neither gets a second volume.
func TestRemotePATListenerKeepsTheTemplates(t *testing.T) {
	spec := func(env ...corev1.EnvVar) *corev1.PodSpec {
		return &corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer, Env: env}}}
	}
	enterprise := spec(corev1.EnvVar{Name: "SB_PAT_SCOPE", Value: "host"}, corev1.EnvVar{Name: "SB_PAT_LOCAL_LISTEN", Value: "127.0.0.1:21300"})
	if got := remotePATListener(enterprise); got != nil || len(enterprise.Volumes) != 0 {
		t.Fatalf("enterprise template: env %+v, volumes %+v", got, enterprise.Volumes)
	}
	own := spec(corev1.EnvVar{Name: "SB_PUBLIC_API_SOCKET", Value: "/srv/edge/api.sock"})
	got := remotePATListener(own)
	if len(got) != 2 || got[0].Name != "SB_PAT_SCOPE" || got[1].Value != RemotePATLocalListen || len(own.Volumes) != 0 {
		t.Fatalf("own socket: env %+v, volumes %+v", got, own.Volumes)
	}
}

// A remote cell follows the cell's rollouts and never starts or rolls one
// back, whatever its spec.version says (plan "one rollout driver").
func TestRemoteCellFollowsTheRollout(t *testing.T) {
	ctx := context.Background()
	c := bootstrapped(remoteCluster())
	c.Spec.Version = "v0.7.1"
	c.Status.Version = "v0.7.1"
	gw := node("prod-gateway-0", v1.RoleGateway, "", "z-a")
	r, api, cl := clusterRig(t, c, gw)
	rec := record.NewFakeRecorder(10)
	r.Recorder = rec
	nodes := []v1.AerolNode{*gw}
	// Aerol upgrades the cell from this side's spec.version: a local cell
	// would roll it back; this one carries out its node's turn.
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		PreviousVersion: "v0.7.1", TargetVersion: "v0.7.2",
		Nodes: []upgradewire.RolloutNode{{NodeID: "prod-gateway-0", Operator: true, State: upgradewire.NodeUpgrading}}}
	if err := r.reconcileUpgrade(ctx, c, api, nodes); err != nil {
		t.Fatal(err)
	}
	if api.rolledBack != 0 || len(api.applied) != 0 {
		t.Fatalf("rolled back %d, applied %v", api.rolledBack, api.applied)
	}
	var n v1.AerolNode
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: gw.Name}, &n); err != nil || n.Annotations[AnnotationAgentVersion] != "v0.7.2" {
		t.Fatalf("node not moved: %v %v", n.Annotations, err)
	}
	// Done, a node still on its turn: carried out too.
	api.rollout.State = upgradewire.StateDone
	c.Spec.Version = "v0.7.0"
	n.Annotations = nil
	if err := cl.Update(ctx, &n); err != nil {
		t.Fatal(err)
	}
	if err := r.reconcileUpgrade(ctx, c, api, []v1.AerolNode{n}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: gw.Name}, &n); err != nil || n.Annotations[AnnotationAgentVersion] != "v0.7.2" {
		t.Fatalf("node not moved after done: %v %v", n.Annotations, err)
	}
	// Aerol rolls it back: followed too, to the previous version, and
	// never answered with a rollback of this side's own.
	api.rollout.State, api.rollout.Direction = upgradewire.StateRollingBack, upgradewire.DirectionRollback
	if err := r.reconcileUpgrade(ctx, c, api, []v1.AerolNode{n}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: gw.Name}, &n); err != nil || n.Annotations[AnnotationAgentVersion] != "v0.7.1" {
		t.Fatalf("node not rolled back: %v %v", n.Annotations, err)
	}
	if api.rolledBack != 0 || len(api.applied) != 0 || c.Status.Rollout.Target != "v0.7.1" {
		t.Fatalf("rolled back %d, applied %v, status %+v", api.rolledBack, api.applied, c.Status.Rollout)
	}
	// Aerol moves its servers only (a servers-only rollout): this side
	// has no node in it, and its target must not become the version a
	// new node here takes. Read as no rollout.
	api.rollout = &upgradewire.Rollout{ID: "r2", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		PreviousVersion: "v0.7.1", TargetVersion: "v0.8.0", Scope: upgradewire.ScopeServers,
		Nodes: []upgradewire.RolloutNode{{NodeID: "prod-server-0", Operator: true, State: upgradewire.NodeUpgrading}}}
	if err := r.reconcileUpgrade(ctx, c, api, []v1.AerolNode{n}); err != nil {
		t.Fatal(err)
	}
	if c.Status.Rollout.ID != "r1" || newNodeVersion(c) != "v0.7.1" || api.rolledBack != 0 || len(api.applied) != 0 {
		t.Fatalf("servers-only rollout read: status %+v, new node version %s, rolled back %d, applied %v",
			c.Status.Rollout, newNodeVersion(c), api.rolledBack, api.applied)
	}
	// No rollout, spec.version ahead: nothing started, said once.
	api.rollout = nil
	c.Spec.Version = "v0.7.3"
	for range 3 {
		if err := r.reconcileUpgrade(ctx, c, api, nodes); err != nil {
			t.Fatal(err)
		}
	}
	if len(api.applied) != 0 {
		t.Fatalf("a remote cell started an upgrade: %v", api.applied)
	}
	if len(rec.Events) != 5 {
		t.Fatalf("events = %d, want the node's three turns and two warnings", len(rec.Events))
	}
	for range 3 {
		<-rec.Events
	}
	if ev := <-rec.Events; !strings.Contains(ev, "UpgradeIsRemote") || !strings.Contains(ev, "v0.7.0") {
		t.Fatalf("warning during the servers-only rollout = %q", ev)
	}
	if ev := <-rec.Events; !strings.Contains(ev, "UpgradeIsRemote") || !strings.Contains(ev, "v0.7.3") {
		t.Fatalf("warning = %q", ev)
	}
}

// Aerol's side of a managed cell (control-only) moves its servers only:
// the customer's data plane moves in its own window (plan Phase 7 item 1,
// R1). It reads the cell's cluster version first, and below the one with
// scopes it starts nothing and never falls back to a rollout of every
// node, which would move the data plane outside its window: a leader with
// scopes refuses the scope there, and one from before scopes drops it and
// moves every node. The condition and a Warning say why and the way out;
// a read that fails is retried. The servers-only apply carries the cell's
// floor (spec.orchestrator.controlOnly.upgradeFromMin), the only one the
// leader has for an images rollout; with none set nothing starts (the
// leader would refuse it) and the Warning names the field.
func TestControlOnlyCellUpgradesServersOnly(t *testing.T) {
	ctx := context.Background()
	servers, floor := []string{upgradewire.ScopeServers}, []string{"v0.7.2"}
	for _, tc := range []struct {
		name      string
		local     bool
		trial     bool
		noFloor   bool
		fv        int // the cell's active version; 0 is the scope version
		fvErr     error
		applyErr  error
		wantScope []string
		wantFloor []string
		wantDown  []bool // each apply's allow_downtime; nil: false on each
		wantEvent string
		wantCond  string // status/reason of CondServersOnlyUpgrade; empty: not set
		wantErr   bool
	}{
		{name: "a cell with scopes: servers only", wantScope: servers, wantFloor: floor, wantEvent: "Normal Upgrade", wantCond: "True/Supported"},
		{name: "no floor set: nothing starts", noFloor: true, wantEvent: "waits for spec.orchestrator.controlOnly.upgradeFromMin"},
		{name: "below the version: nothing starts", fv: upgradewire.ScopeFSMOpsVersion - 1,
			wantEvent: "too old for a servers-only rollout: the cell's cluster version is 31 and it needs 32", wantCond: "False/ClusterVersionTooOld"},
		{name: "a leader from before scopes: nothing starts", fv: 28,
			wantEvent: "Start one rollout of every node first, in the customer's window", wantCond: "False/ClusterVersionTooOld"},
		{name: "the version unread: nothing starts, retried", fvErr: &aerolapi.Error{Status: http.StatusNotFound},
			wantEvent: "reading the cell's cluster version failed", wantCond: "False/ClusterVersionUnread", wantErr: true},
		{name: "another refusal is not retried", applyErr: &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeSkew, Reason: "too far ahead"},
			wantScope: servers, wantFloor: floor, wantEvent: "UpgradeNotStarted", wantCond: "True/Supported", wantErr: true},
		{name: "a cell of its own moves every node, as before", local: true, wantScope: []string{upgradewire.ScopeAll}, wantFloor: []string{""}, wantEvent: "Normal Upgrade"},
		{name: "a trial: its one server restarts with allow_downtime", trial: true, wantScope: servers, wantFloor: floor, wantDown: []bool{true},
			wantEvent: "Normal Upgrade", wantCond: "True/Supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(controlOnlyCluster())
			if tc.local {
				c = bootstrapped(testCluster())
			}
			if tc.noFloor {
				c.Spec.Orchestrator.ControlOnly.UpgradeFromMin = ""
			}
			if tc.trial {
				c.Spec.Servers.Count, c.Spec.Orchestrator.ControlOnly.Trial = 1, &v1.TrialSpec{MaxSandboxes: 5, MaxWorkers: 1}
			}
			c.Spec.Version, c.Status.Version = "v0.8.0", "v0.7.2"
			r, api, _ := clusterRig(t, c)
			rec := record.NewFakeRecorder(10)
			r.Recorder = rec
			api.activeFVErr, api.applyErr = tc.fvErr, tc.applyErr
			if tc.fv != 0 {
				api.activeFV = tc.fv
			}
			err := r.reconcileUpgrade(ctx, c, api, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			if !reflect.DeepEqual(api.scopes, tc.wantScope) || !reflect.DeepEqual(api.floors, tc.wantFloor) {
				t.Fatalf("applied scopes %q floors %q, want %q %q", api.scopes, api.floors, tc.wantScope, tc.wantFloor)
			}
			wantDown := tc.wantDown
			if wantDown == nil {
				wantDown = make([]bool, len(tc.wantScope))
			}
			if len(api.downtimes) != len(wantDown) || (len(wantDown) > 0 && !reflect.DeepEqual(api.downtimes, wantDown)) {
				t.Fatalf("allow_downtime %v, want %v: only a trial restarts its only server", api.downtimes, wantDown)
			}
			if ev := <-rec.Events; !strings.Contains(ev, tc.wantEvent) || !strings.Contains(ev, "v0.8.0") {
				t.Fatalf("first event = %q, want %s", ev, tc.wantEvent)
			}
			got := ""
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondServersOnlyUpgrade); cond != nil {
				got = string(cond.Status) + "/" + cond.Reason
			}
			if got != tc.wantCond {
				t.Fatalf("condition %s = %q, want %q", CondServersOnlyUpgrade, got, tc.wantCond)
			}
		})
	}
}

// Once the fleet manager's first rollout of every node is finalized, the
// rollout read already carries the new cluster version: the condition
// turns True then, not at the next upgrade. A read below the version
// leaves it as it was, and a cell of its own never gets it.
func TestControlOnlyCellConditionFollowsTheRolloutRead(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		local    bool
		fv       int
		wantCond string
	}{
		{name: "the first full wave finalized", fv: upgradewire.ScopeFSMOpsVersion, wantCond: "True/Supported"},
		{name: "still below the version", fv: upgradewire.ScopeFSMOpsVersion - 1, wantCond: "False/ClusterVersionTooOld"},
		{name: "a cell of its own", local: true, fv: upgradewire.ScopeFSMOpsVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(controlOnlyCluster())
			if tc.local {
				c = bootstrapped(testCluster())
			} else {
				meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondServersOnlyUpgrade, Status: metav1.ConditionFalse, Reason: "ClusterVersionTooOld", Message: "x"})
			}
			c.Spec.Version, c.Status.Version = "v0.8.0", "v0.8.0"
			r, api, _ := clusterRig(t, c)
			api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, Direction: upgradewire.DirectionUpgrade,
				TargetVersion: "v0.8.0", ActiveFSMOpsVersion: tc.fv}
			if err := r.reconcileUpgrade(ctx, c, api, nil); err != nil {
				t.Fatal(err)
			}
			got := ""
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondServersOnlyUpgrade); cond != nil {
				got = string(cond.Status) + "/" + cond.Reason
			}
			if got != tc.wantCond || len(api.applied) != 0 {
				t.Fatalf("condition %q, applies %v; want %q and none", got, api.applied, tc.wantCond)
			}
		})
	}
}

// Aerol's side never rolls back the data plane's rollout. The fleet
// manager starts it in the customer's window, and its previous version is
// the data plane's release: spec.version set back to that release while
// it runs (to undo a servers-only upgrade) must not undo the customer's
// upgrade. A servers rollout in the same state is still rolled back.
func TestControlOnlyCellLeavesTheDataPlaneRollout(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		scope        string
		wantRollback int
		wantEvent    string
	}{
		{name: "data plane", scope: upgradewire.ScopeDataPlane, wantEvent: "VersionWaits"},
		{name: "servers only", scope: upgradewire.ScopeServers, wantRollback: 1, wantEvent: "Rollback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(controlOnlyCluster())
			c.Spec.Version, c.Status.Version = "v0.8.0", "v0.9.0"
			r, api, _ := clusterRig(t, c)
			rec := record.NewFakeRecorder(10)
			r.Recorder = rec
			api.rollout = &upgradewire.Rollout{ID: "r9", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
				TargetVersion: "v0.9.0", PreviousVersion: "v0.8.0", Scope: tc.scope}
			if err := r.reconcileUpgrade(ctx, c, api, nil); err != nil {
				t.Fatal(err)
			}
			if api.rolledBack != tc.wantRollback || len(api.applied) != 0 {
				t.Fatalf("rollbacks %d, applies %v", api.rolledBack, api.applied)
			}
			if ev := <-rec.Events; !strings.Contains(ev, tc.wantEvent) {
				t.Fatalf("event = %q, want %s", ev, tc.wantEvent)
			}
		})
	}
}

// TestNewNodeVersion: a node with no rollout turn takes spec.version in a
// cell of its own, and the cell's own version in a remote cell (BYOC M1
// review P1-W1).
func TestNewNodeVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		remote  bool
		rollout *v1.RolloutStatus
		status  string
		want    string
	}{
		{"local cell", false, &v1.RolloutStatus{Target: "v0.7.2"}, "v0.7.2", "v0.7.1"},
		{"remote, rollout target", true, &v1.RolloutStatus{State: upgradewire.StateFinalized, Target: "v0.7.2"}, "v0.7.1", "v0.7.2"},
		{"remote, rolled back", true, &v1.RolloutStatus{State: upgradewire.StateRollingBack, Target: "v0.7.0"}, "v0.7.2", "v0.7.0"},
		{"remote, no rollout: what the nodes run", true, nil, "v0.7.3", "v0.7.3"},
		{"remote, nothing known yet", true, &v1.RolloutStatus{}, "", "v0.7.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			if tc.remote {
				c = remoteCluster()
			}
			c.Spec.Version = "v0.7.1"
			c.Status.Rollout, c.Status.Version = tc.rollout, tc.status
			if got := newNodeVersion(c); got != tc.want {
				t.Fatalf("newNodeVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRemoteCellNewNodeTakesTheCellVersion: Aerol upgraded the cell to
// v0.7.2 while this side's spec.version still says v0.7.1. A worker made
// now (autoscaled, or a replaced pod) runs v0.7.2, not the older version
// the cell's join would refuse once the op set moved.
func TestRemoteCellNewNodeTakesTheCellVersion(t *testing.T) {
	c := bootstrapped(remoteCluster())
	c.Spec.Version = "v0.7.1"
	c.Status.Version = "v0.7.2"
	c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateFinalized, Target: "v0.7.2"}
	fresh := node("prod-general-hhhhh", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, fresh, machine("m1"), enrollSecret("avm_enroll"))
	g.reconcile(fresh.Name)
	p := g.pod(testWorkerNS, fresh.Name)
	if p == nil {
		t.Fatalf("no pod for the new worker: %+v", g.node(fresh.Name).Status)
	}
	if got := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image; got != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatalf("a new worker in the remote cell runs %s, want the cell's v0.7.2", got)
	}
}

func hasEnv(env []corev1.EnvVar, name string) bool {
	for _, e := range env {
		if e.Name == name {
			return true
		}
	}
	return false
}

// The chart renders each BYOC shape as an AerolCluster the operator
// takes: CI renders them, and a trial control-only cell (test.yml), and
// this runs the operator's checks on them. The remote shape twice: with a
// credential, and with an enrollment token from Aerol's console.
func TestChartRendersBothShapes(t *testing.T) {
	for env, want := range map[string]string{"AEROLVM_CHART_CLUSTER_REMOTE": shapeRemote, "AEROLVM_CHART_CLUSTER_REMOTE_TOKEN": shapeRemote,
		"AEROLVM_CHART_CLUSTER_CONTROLONLY": shapeControlOnly, "AEROLVM_CHART_CLUSTER_TRIAL": shapeControlOnly} {
		path := os.Getenv(env)
		if path == "" {
			t.Logf("%s not set: no rendered chart to check", env)
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var c *v1.AerolCluster
		for _, doc := range strings.Split(string(raw), "\n---") {
			if !strings.Contains(doc, "kind: AerolCluster") {
				continue
			}
			c = &v1.AerolCluster{}
			if err := yaml.Unmarshal([]byte(doc), c); err != nil {
				t.Fatalf("%s: %v", env, err)
			}
		}
		if c == nil {
			t.Fatalf("%s: no AerolCluster rendered", env)
		}
		if got := orchestratorShape(c); got != want {
			t.Fatalf("%s: shape %s, want %s", env, got, want)
		}
		if why := refuseSpec(c); why != "" {
			t.Fatalf("%s: the operator refuses the chart's cell: %s", env, why)
		}
		// CI renders the trial with caps 50 and 2; the paid cell has none.
		if tr := trialOf(c); (env == "AEROLVM_CHART_CLUSTER_TRIAL") != (tr != nil) || (tr != nil && (*tr != v1.TrialSpec{MaxSandboxes: 50, MaxWorkers: 2} || c.Spec.Servers.Count != 1)) {
			t.Fatalf("%s: trial %+v with %d servers", env, tr, c.Spec.Servers.Count)
		}
		if want == shapeRemote {
			// CI sets the sub-CA issuer on the remote shape, with no kind.
			if ref := c.Spec.Orchestrator.Remote.SubCAIssuerRef; ref == nil || *ref != (v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-root"}) {
				t.Fatalf("%s: subCAIssuerRef = %+v", env, ref)
			}
			remoteGatewayKeepsItsToken(t, string(raw), c)
			ro := c.Spec.Orchestrator.Remote
			if token := env == "AEROLVM_CHART_CLUSTER_REMOTE_TOKEN"; token != enrollmentMode(c) ||
				token && (ro.EnrollURL != "https://enroll.aerol.example" || ro.DataPlaneCASecret == nil || len(rolePins(c).Orchestrator) != 0) {
				t.Fatalf("%s: enrollment = %v, %+v, pins %+v", env, enrollmentMode(c), ro, rolePins(c))
			}
		}
	}
}

// remoteGatewayKeepsItsToken stamps the chart's remote gateway template
// (Phase 4b): the gateway runs as <cluster>-gateway with no automounted
// token, the one API token reaches the agent alone (never setup or the
// edge), the agent knows its signer Secret, and the operator's zone pin
// keeps the template's rule against workers' machines.
func remoteGatewayKeepsItsToken(t *testing.T, rendered string, c *v1.AerolCluster) {
	t.Helper()
	var cm corev1.ConfigMap
	for _, doc := range strings.Split(rendered, "\n---") {
		if strings.Contains(doc, "kind: ConfigMap") && strings.Contains(doc, "-pod-templates") {
			if err := yaml.Unmarshal([]byte(doc), &cm); err != nil {
				t.Fatal(err)
			}
		}
	}
	tm, err := ParsePodTemplate(cm.Data[TemplateGateway])
	if err != nil {
		t.Fatalf("the remote gateway template: %v", err)
	}
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: node(c.Name+"-gateway-0", v1.RoleGateway, "", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"})
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ServiceAccountName != c.Name+"-gateway" || pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatalf("gateway account %q, automount %v", pod.Spec.ServiceAccountName, pod.Spec.AutomountServiceAccountToken)
	}
	var holders []string
	for _, ctr := range append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...) {
		for _, m := range ctr.VolumeMounts {
			if m.Name == "gateway-api-token" {
				holders = append(holders, ctr.Name)
			}
		}
	}
	if !reflect.DeepEqual(holders, []string{AgentContainer}) {
		t.Fatalf("the gateway's API token is in %v, want the agent alone", holders)
	}
	agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	if !hasEnv(agent.Env, "SB_CLUSTER_GATEWAY_SIGNER_SECRET") || !hasEnv(agent.Env, "SB_CLUSTER_ORCHESTRATOR") {
		t.Fatal("the stamped gateway lacks its signer Secret or remote setting")
	}
	a := pod.Spec.Affinity
	if a == nil || a.PodAntiAffinity == nil || len(a.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution) != 1 || a.NodeAffinity == nil {
		t.Fatalf("stamped affinity %+v", a)
	}
}

// An orchestrator-only cell is Ready with its servers serving and no
// gateway; any other cell with no gateway serving is Degraded.
func TestControlOnlyCellIsReadyWithoutGateways(t *testing.T) {
	servers := func() []v1.AerolNode {
		var out []v1.AerolNode
		for i := range 3 {
			n := node(ServerName("prod", i), v1.RoleServer, "", "z-a")
			n.Status.State = v1.StateServing
			out = append(out, *n)
		}
		return out
	}
	r, _, _ := clusterRig(t, controlOnlyCluster())
	c := bootstrapped(controlOnlyCluster())
	r.updateStatus(context.Background(), c, servers())
	if c.Status.Phase != "Ready" {
		t.Fatalf("control-only phase = %s", c.Status.Phase)
	}
	local := bootstrapped(testCluster())
	r.updateStatus(context.Background(), local, servers())
	if local.Status.Phase != "Degraded" {
		t.Fatalf("a local cell with no gateway: phase = %s", local.Status.Phase)
	}
}

// The link Service and the gateways' Service keep the node ports the API
// server gave them: a pass that changes nothing sends nothing. Before, the
// ports each pass built had none, so every pass wrote the Service again,
// about 30 writes a second for 1,000 trial cells under one operator.
func TestServicesKeepTheirNodePorts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		c    *v1.AerolCluster
		svc  string
	}{
		{"the link Service", controlOnlyCluster(), LinkService("prod")},
		{"the gateways' Service", testCluster(), GatewayService("prod")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := clusterRig(t, tc.c)
			key := types.NamespacedName{Namespace: testNS, Name: tc.svc}
			var svc corev1.Service
			for pass := 0; ; pass++ {
				if pass == 6 {
					t.Fatalf("no %s after %d passes", tc.svc, pass)
				}
				reconcileCluster(t, r)
				if cl.Get(ctx, key, &svc) == nil {
					break
				}
			}
			if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
				t.Fatalf("type %s", svc.Spec.Type)
			}
			// What the API server does on create: a node port per port,
			// and a health-check port for a Local traffic policy.
			for i := range svc.Spec.Ports {
				svc.Spec.Ports[i].NodePort = int32(31000 + i)
			}
			if svc.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal {
				svc.Spec.HealthCheckNodePort = 32000
			}
			if err := cl.Update(ctx, &svc); err != nil {
				t.Fatal(err)
			}
			given := svc.DeepCopy()
			reconcileCluster(t, r)
			if err := cl.Get(ctx, key, &svc); err != nil {
				t.Fatal(err)
			}
			if svc.ResourceVersion != given.ResourceVersion {
				t.Errorf("a pass that changed nothing wrote %s again: ports %+v", tc.svc, svc.Spec.Ports)
			}
			if !reflect.DeepEqual(svc.Spec, given.Spec) {
				t.Errorf("%s spec\n got %+v\nwant %+v", tc.svc, svc.Spec, given.Spec)
			}
		})
	}
}

func TestKeepNodePorts(t *testing.T) {
	have := []corev1.ServicePort{{Name: "api", Port: APIPort, Protocol: corev1.ProtocolTCP, NodePort: 31000}, {Name: "ssh", Port: 2220, Protocol: corev1.ProtocolTCP, NodePort: 31001}}
	for _, tc := range []struct {
		name  string
		typ   corev1.ServiceType
		alloc *bool
		want  []corev1.ServicePort
		got   []int32
	}{
		{"load balancer", corev1.ServiceTypeLoadBalancer, nil, []corev1.ServicePort{port("api", APIPort), port("ssh", 2220)}, []int32{31000, 31001}},
		{"node port", corev1.ServiceTypeNodePort, nil, []corev1.ServicePort{port("api", APIPort)}, []int32{31000}},
		{"now ClusterIP: none", corev1.ServiceTypeClusterIP, nil, []corev1.ServicePort{port("api", APIPort), port("ssh", 2220)}, []int32{0, 0}},
		{"a new port: none", corev1.ServiceTypeLoadBalancer, nil, []corev1.ServicePort{port("https", 443), port("ssh", 2220)}, []int32{0, 31001}},
		{"same name, new number: none", corev1.ServiceTypeLoadBalancer, nil, []corev1.ServicePort{port("api", 443)}, []int32{0}},
		// allocateLoadBalancerNodePorts (#2684): false on a LoadBalancer
		// keeps none, so the update frees them; true keeps them; a
		// NodePort Service needs its ports whatever the field says.
		{"load balancer, allocate false: none", corev1.ServiceTypeLoadBalancer, ptr(false), []corev1.ServicePort{port("api", APIPort), port("ssh", 2220)}, []int32{0, 0}},
		{"load balancer, allocate true", corev1.ServiceTypeLoadBalancer, ptr(true), []corev1.ServicePort{port("api", APIPort), port("ssh", 2220)}, []int32{31000, 31001}},
		{"node port, allocate false: kept", corev1.ServiceTypeNodePort, ptr(false), []corev1.ServicePort{port("api", APIPort)}, []int32{31000}},
	} {
		var got []int32
		for _, p := range keepNodePorts(have, tc.want, tc.typ, tc.alloc) {
			got = append(got, p.NodePort)
		}
		if !reflect.DeepEqual(got, tc.got) {
			t.Errorf("%s: node ports %v, want %v", tc.name, got, tc.got)
		}
	}
}
