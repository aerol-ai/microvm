package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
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
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// remoteCluster is a customer's cell: gateways and workers here, its
// orchestrator at Aerol.
func remoteCluster() *v1.AerolCluster {
	c := testCluster()
	c.Spec.Servers = v1.ServerSpec{}
	c.Spec.Orchestrator = &v1.OrchestratorSpec{Remote: &v1.RemoteOrchestratorSpec{
		APIURL: "https://api.cell-1.example/", JoinURL: "https://join.cell-1.example:443/",
		Endpoints:        []string{"link.cell-1.example:443", " link-b.cell-1.example:443"},
		EnrollmentSecret: corev1.LocalObjectReference{Name: "enroll"},
	}}
	return c
}

// controlOnlyCluster is Aerol's side of the same cell: servers only.
func controlOnlyCluster() *v1.AerolCluster {
	c := testCluster()
	c.Spec.Gateways = v1.GatewaySpec{}
	c.Spec.WorkerPools = nil
	c.Spec.Orchestrator = &v1.OrchestratorSpec{ControlOnly: &v1.ControlOnlySpec{LinkEndpoints: []string{"link.cell-1.example:443"}}}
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
		{"remote no enrollment", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollmentSecret.Name = "" }, "enrollmentSecret.name is empty"},
		{"remote empty CA name", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Orchestrator.Remote.CABundleSecret = &corev1.LocalObjectReference{}
		}, "caBundleSecret.name is empty"},
		{"remote external CA", remoteCluster, func(c *v1.AerolCluster) {
			c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Name: "bank"}}
		}, "not supported with orchestrator.remote"},
		{"remote no gateways", remoteCluster, func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas = 0 }, "at least 1"},
		{"remote no pools", remoteCluster, func(c *v1.AerolCluster) { c.Spec.WorkerPools = nil }, "workerPools is empty"},
		{"control-only gateways", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Gateways.MinReplicas = 1 }, "runs no gateways or workers"},
		{"control-only pools", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.WorkerPools = testCluster().Spec.WorkerPools }, "runs no gateways or workers"},
		{"control-only bad endpoint", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{":443"} }, "linkEndpoints"},
		{"control-only no servers", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Count = 0 }, "3 or 5"},
		{"control-only no disk", controlOnlyCluster, func(c *v1.AerolCluster) { c.Spec.Servers.Storage = v1.StorageSpec{} }, "storage.size is empty"},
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
	for name, c := range map[string]*v1.AerolCluster{"remote": remoteCluster(), "control-only": controlOnlyCluster(), "local": testCluster()} {
		if got := refuseSpec(c); got != "" {
			t.Errorf("a good %s cell is refused: %s", name, got)
		}
	}
	lab := remoteCluster()
	lab.Spec.Orchestrator.Remote.APIURL = "http://127.0.0.1:21212"
	lab.Annotations = map[string]string{AnnotationInsecureOrchestratorAPI: "true"}
	if got := refuseSpec(lab); got != "" {
		t.Errorf("an http:// lab API with the annotation is refused: %s", got)
	}
	noLinks := controlOnlyCluster()
	noLinks.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
	if got := refuseSpec(noLinks); got != "" {
		t.Errorf("control-only with no link endpoints is refused: %s", got)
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

	// The credential lands; the remote cell does not answer yet.
	if err := cl.Create(ctx, enrollSecret(" enroll-tok\n")); err != nil {
		t.Fatal(err)
	}
	api.ready = false
	got = reconcileCluster(t, r)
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
	def := controlOnlyCluster()
	r, _, cl = clusterRig(t, def)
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
	if !ok || api.BaseURL != "https://api.cell-1.example" || api.HTTP.Transport == nil {
		t.Fatalf("client = %+v", api)
	}
	if plain := DefaultAPIFactory("https://x", Credentials{Token: "t"}).(*aerolapi.Client); plain.HTTP.Transport != nil {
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
	local := stamp(testCluster(), node("prod-gateway-0", v1.RoleGateway, "", "z-a"), TemplateGateway)
	if _, ok := env(local, AgentContainer, "SB_CLUSTER_ORCHESTRATOR"); ok {
		t.Fatal("a local cell's gateway is remote")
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
	if len(rec.Events) != 3 {
		t.Fatalf("events = %d, want the node's two turns and one warning", len(rec.Events))
	}
	<-rec.Events
	<-rec.Events
	if ev := <-rec.Events; !strings.Contains(ev, "UpgradeIsRemote") || !strings.Contains(ev, "v0.7.3") {
		t.Fatalf("warning = %q", ev)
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
// takes: CI renders both (test.yml) and this runs the operator's checks
// on them.
func TestChartRendersBothShapes(t *testing.T) {
	for env, want := range map[string]string{"AEROLVM_CHART_CLUSTER_REMOTE": shapeRemote, "AEROLVM_CHART_CLUSTER_CONTROLONLY": shapeControlOnly} {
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
