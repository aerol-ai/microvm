package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	ctrl "sigs.k8s.io/controller-runtime"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

const testSandboxNS = "aerolvm-sandboxes"

// podModeWorkerTemplate is the chart's pod-mode worker in cluster mode, as
// far as the operator reads it: sandboxd with SB_CONTAINER_ENGINE=kubepod
// and the egress gateway beside it, small, and no runtime container.
func podModeWorkerTemplate(t *testing.T) corev1.PodTemplateSpec {
	t.Helper()
	small := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m"), corev1.ResourceMemory: resource.MustParse("512Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("1Gi")},
	}
	spec := corev1.PodSpec{Containers: []corev1.Container{
		{Name: AgentContainer, Image: "ghcr.io/aerol-ai/aerolvm:v0.7.1", Resources: small,
			Env:          []corev1.EnvVar{{Name: "SB_CONTAINER_ENGINE", Value: "kubepod"}, {Name: "SB_API_PORT", Value: "21212"}},
			VolumeMounts: []corev1.VolumeMount{{Name: EtcVolume, MountPath: "/etc/sandboxd"}, {Name: StateVolume, MountPath: "/var/lib/sandboxd"}}},
		{Name: EgressContainer, Image: "ghcr.io/aerol-ai/aerolvm:v0.7.1", Resources: small},
	}, Volumes: []corev1.Volume{
		{Name: EtcVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: StateVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}}
	raw, err := yaml.Marshal(corev1.PodTemplateSpec{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	tm, err := ParsePodTemplate(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

// A pod-mode worker keeps its template's small size (no runtime container
// to give the machine to) and reports its pool's quota, or one machine's
// worth with none; the default worker is sized as before.
func TestStampPodModeWorker(t *testing.T) {
	c := testCluster()
	pool := c.Spec.WorkerPools[0]
	for _, tc := range []struct {
		name     string
		quota    *v1.QuotaSpec
		cpu, mem string
	}{
		{"the pool's quota", &v1.QuotaSpec{CPU: 24, MemoryGiB: 96}, "24", "98304"},
		{"no quota: one machine's worth", nil, "32", "131072"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pool
			p.Quota = tc.quota
			pod, err := Stamp(podModeWorkerTemplate(t), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
				Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &p})
			if err != nil {
				t.Fatalf("Stamp: %v", err)
			}
			if !PodModeWorker(&pod.Spec) {
				t.Fatal("not seen as a pod-mode worker")
			}
			agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			if env(agent, "SB_KUBEPOD_QUOTA_CPU") != tc.cpu || env(agent, "SB_KUBEPOD_QUOTA_MEMORY_MB") != tc.mem {
				t.Fatalf("quota env %s / %s, want %s / %s", env(agent, "SB_KUBEPOD_QUOTA_CPU"), env(agent, "SB_KUBEPOD_QUOTA_MEMORY_MB"), tc.cpu, tc.mem)
			}
			if cpu := agent.Resources.Limits[corev1.ResourceCPU]; cpu.String() != "1" {
				t.Fatalf("the worker pod was sized to the machine: cpu limit %s", cpu.String())
			}
			if env(agent, "SB_NODE_ZONE") != "z-a" || pod.Annotations["karpenter.sh/do-not-disrupt"] != "true" {
				t.Fatalf("zone %q, do-not-disrupt %q", env(agent, "SB_NODE_ZONE"), pod.Annotations["karpenter.sh/do-not-disrupt"])
			}
			for _, ct := range pod.Spec.Containers {
				if ct.Image != "registry.example/aerol/aerolvm:v0.7.2" {
					t.Fatalf("container %s image %s", ct.Name, ct.Image)
				}
			}
		})
	}
	// The default worker template is no pod-mode worker, and gets no quota.
	def, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: node("prod-general-fghij", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
	if err != nil || PodModeWorker(&def.Spec) || env(def.Spec.Containers[1], "SB_KUBEPOD_QUOTA_CPU") != "<unset>" {
		t.Fatalf("default worker: %v, pod mode %v", err, def != nil && PodModeWorker(&def.Spec))
	}
	if PodModeWorker(&corev1.PodSpec{}) {
		t.Fatal("a spec with no agent is a pod-mode worker")
	}
}

// An upgrade swaps the egress gateway with the agent: it is sandboxd's own
// image. Before, a worker's gateway kept the version it was made with.
func TestSwapAgentSwapsTheEgressGateway(t *testing.T) {
	c := testCluster()
	n := node("prod-general-abcde", v1.RoleWorker, "general", "z-a")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: n.Name, Namespace: testWorkerNS}, Spec: corev1.PodSpec{Containers: []corev1.Container{
		{Name: AgentContainer, Image: "registry.example/aerol/aerolvm:v0.7.2"},
		{Name: EgressContainer, Image: "registry.example/aerol/aerolvm:v0.7.2"},
		{Name: "edge", Image: "registry.example/aerol/aerolvm-edge:v0.7.2"},
		{Name: RuntimeContainer, Image: "registry.example/aerol/aerolvm-runtime:v0.7.2"},
	}}}
	g := newNodeRig(t, c, n, pod)
	if err := g.r.swapAgent(context.Background(), c, n, pod, "v0.7.3"); err != nil {
		t.Fatal(err)
	}
	got := g.pod(testWorkerNS, n.Name)
	want := map[string]string{
		AgentContainer:   "registry.example/aerol/aerolvm:v0.7.3",
		EgressContainer:  "registry.example/aerol/aerolvm:v0.7.3",
		"edge":           "registry.example/aerol/aerolvm-edge:v0.7.3",
		RuntimeContainer: "registry.example/aerol/aerolvm-runtime:v0.7.2", // swapped only with the pod
	}
	for _, ct := range got.Spec.Containers {
		if ct.Image != want[ct.Name] {
			t.Errorf("%s image %s, want %s", ct.Name, ct.Image, want[ct.Name])
		}
	}
}

// testCA is a self-signed CA certificate, PEM, with its join-token hash.
func testCA(t *testing.T) ([]byte, string) {
	t.Helper()
	_, _, pemCA, hash := testCAWithKey(t)
	return pemCA, hash
}

// testCAWithKey is testCA with the certificate and its key, to sign with.
func testCAWithKey(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cell CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caHash(cert)
}

// nodeServerCert is a cell node's certificate signed by ca, naming name.
func nodeServerCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node"}, DNSNames: []string{name, "node:aerolvm-server-0"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestFirstCertPEM(t *testing.T) {
	ca, hash := testCA(t)
	got, h, err := firstCertPEM(append([]byte("-----BEGIN JUNK-----\nAAAA\n-----END JUNK-----\n"), ca...))
	if err != nil || h != hash || string(got) != string(ca) || !strings.HasPrefix(h, "sha256:") {
		t.Fatalf("firstCertPEM = %q, %v", h, err)
	}
	if _, _, err := firstCertPEM([]byte("not pem")); err == nil {
		t.Fatal("no certificate accepted")
	}
	if _, _, err := firstCertPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")})); err == nil {
		t.Fatal("a broken certificate accepted")
	}
	leafDER := func() []byte {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		return der
	}()
	if _, _, err := firstCertPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})); err == nil {
		t.Fatal("a certificate that is no CA accepted")
	}
}

// The cell's CA is read from the join service and kept only if its hash is
// the admin API's, and only from a server whose certificate is a cell
// node's under that CA: a join port that serves another CA, or that is no
// node of the cell, is never trusted.
func TestFetchClusterCA(t *testing.T) {
	caCert, caKey, ca, hash := testCAWithKey(t)
	other, _ := testCA(t)
	var serve []byte
	status := http.StatusOK
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != clusterInfoPath || r.URL.Query().Get("token_id") != "tid-1" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		if serve != nil {
			_ = json.NewEncoder(w).Encode(map[string]string{"ca_cert": string(serve)})
		}
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{nodeServerCert(t, caCert, caKey, clusterNodeName)}}
	srv.StartTLS()
	defer srv.Close()
	ctx := context.Background()

	// A server that answers with the right CA but is no node of the cell
	// (httptest's own certificate), or a cell-signed one under another name.
	for name, cert := range map[string]*tls.Certificate{"no cell certificate": nil, "another name": ptr(nodeServerCert(t, caCert, caKey, "example.com"))} {
		stranger := httptest.NewUnstartedServer(handler)
		if cert != nil {
			stranger.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		}
		stranger.StartTLS()
		serve = ca
		if _, err := FetchClusterCA(ctx, stranger.URL, "tid-1", hash); err == nil || !strings.Contains(err.Error(), "not a cell node's") {
			t.Errorf("%s: %v, want it refused", name, err)
		}
		stranger.Close()
	}
	if err := servedByCellNode(nil, ca); err == nil {
		t.Fatal("no TLS state: no error")
	}
	if err := servedByCellNode(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{caCert}}, []byte("no pem")); err == nil {
		t.Fatal("no CA: no error")
	}

	serve = ca
	if got, err := FetchClusterCA(ctx, srv.URL+"/", "tid-1", strings.ToUpper(hash[:7])+hash[7:]); err != nil || string(got) != string(ca) {
		t.Fatalf("the right CA: %v", err)
	}
	serve = other
	if _, err := FetchClusterCA(ctx, srv.URL, "tid-1", hash); err == nil || !strings.Contains(err.Error(), "not used") {
		t.Fatalf("another CA = %v, want it refused", err)
	}
	serve = []byte("no pem")
	if _, err := FetchClusterCA(ctx, srv.URL, "tid-1", hash); err == nil {
		t.Fatal("no CA accepted")
	}
	serve, status = nil, http.StatusForbidden
	if _, err := FetchClusterCA(ctx, srv.URL, "tid-1", hash); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a refusal = %v", err)
	}
	status = http.StatusOK
	if _, err := FetchClusterCA(ctx, srv.URL, "tid-1", hash); err == nil {
		t.Fatal("an empty answer accepted")
	}
	if _, err := FetchClusterCA(ctx, "https://127.0.0.1:1", "tid-1", hash); err == nil {
		t.Fatal("a join port that does not answer: no error")
	}
	if _, err := FetchClusterCA(ctx, "://bad", "tid-1", hash); err == nil {
		t.Fatal("a bad URL: no error")
	}
}

func TestPublishWorkerCA(t *testing.T) {
	ctx := context.Background()
	ca, hash := testCA(t)
	cl := newFakeClient(t)
	if workerCAPublished(ctx, cl, testSandboxNS, "prod", hash) {
		t.Fatal("published before anything was written")
	}
	if err := publishWorkerCA(ctx, cl, cl, testSandboxNS, "prod", ca, hash); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["ca.crt"] != string(ca) || cm.Annotations[AnnotationCAHash] != hash || cm.Labels[LabelCluster] != "prod" {
		t.Fatalf("ConfigMap = %+v", cm)
	}
	if !workerCAPublished(ctx, cl, testSandboxNS, "prod", hash) || workerCAPublished(ctx, cl, testSandboxNS, "prod", "sha256:other") {
		t.Fatal("workerCAPublished does not follow the hash")
	}
	rv := cm.ResourceVersion
	if err := publishWorkerCA(ctx, cl, cl, testSandboxNS, "prod", ca, hash); err != nil {
		t.Fatal(err)
	}
	_ = cl.Get(ctx, types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm)
	if cm.ResourceVersion != rv {
		t.Fatal("the same CA was written again")
	}
	other, otherHash := testCA(t)
	if err := publishWorkerCA(ctx, cl, cl, testSandboxNS, "prod", other, otherHash); err != nil {
		t.Fatal(err)
	}
	_ = cl.Get(ctx, types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm)
	if cm.Data["ca.crt"] != string(other) || cm.Annotations[AnnotationCAHash] != otherHash {
		t.Fatal("a changed CA was not written")
	}
	broken := newFakeClientWith(t, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("API down")
	}})
	if err := publishWorkerCA(ctx, broken, broken, testSandboxNS, "prod", ca, hash); err == nil {
		t.Fatal("a failed read: no error")
	}
}

// sandboxPod is a worker's sandbox pod as the kubepod driver labels it.
func sandboxPod(name, worker string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testSandboxNS, UID: types.UID("uid-" + name),
		Labels: map[string]string{"aerolvm.io/node": worker, LabelComponent: "sandbox"}}}
}

// M4 PR 10: a pod-mode worker that left the cluster for good (Removed)
// leaves its sandbox pods behind; they are deleted with it, and nobody
// else's. Not on a blip: a Suspect or Dead worker's pods stay.
func TestRemovedPodModeWorkerSweepsItsSandboxPods(t *testing.T) {
	c := testCluster()
	gone := node("prod-general-gone1", v1.RoleWorker, "general", "z-a")
	gone.Status.State = v1.StateRemoved
	alive := node("prod-general-live1", v1.RoleWorker, "general", "z-a")
	alive.Status.State = v1.StateDead
	wrongNS := sandboxPod("sb-x", gone.Name)
	wrongNS.Namespace = testWorkerNS
	notSandbox := sandboxPod("not-a-sandbox", gone.Name)
	notSandbox.Labels[LabelComponent] = "worker"
	g := newNodeRig(t, c, gone, alive, sandboxPod("sb-a", gone.Name), sandboxPod("sb-b", gone.Name), sandboxPod("sb-c", alive.Name), wrongNS, notSandbox)
	g.r.SandboxNamespace = testSandboxNS
	before := testutilCounter(sandboxPodsSwept)

	g.reconcile(alive.Name) // Dead: the failover runs; its pods stay
	if g.pod(testSandboxNS, "sb-c") == nil {
		t.Fatal("a Dead worker's sandbox pod was removed: it may still be a blip")
	}
	g.reconcile(gone.Name)
	for _, p := range []string{"sb-a", "sb-b"} {
		if g.pod(testSandboxNS, p) != nil {
			t.Fatalf("%s of the removed worker is still there", p)
		}
	}
	if g.pod(testSandboxNS, "sb-c") == nil || g.pod(testWorkerNS, "sb-x") == nil || g.pod(testSandboxNS, "not-a-sandbox") == nil {
		t.Fatal("a pod not the removed worker's sandbox was deleted")
	}
	if g.node(gone.Name) != nil {
		t.Fatal("the AerolNode was kept after the sweep")
	}
	if got := testutilCounter(sandboxPodsSwept) - before; got != 2 {
		t.Fatalf("swept %v, want 2", got)
	}
}

// Without a sandbox namespace (no pod mode) nothing is listed or deleted;
// a list that fails keeps the AerolNode for the next pass.
func TestSweepSandboxPodsEdges(t *testing.T) {
	ctx := context.Background()
	r := &NodeReconciler{Client: newFakeClient(t, sandboxPod("sb-a", "w1"))}
	if n, err := r.sweepSandboxPods(ctx, "w1"); n != 0 || err != nil {
		t.Fatalf("no pod mode: %d, %v", n, err)
	}
	r.SandboxNamespace = testSandboxNS
	if n, err := r.sweepSandboxPods(ctx, ""); n != 0 || err != nil {
		t.Fatalf("no node: %d, %v", n, err)
	}
	failing := newFakeClientWith(t, interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
		return errors.New("API down")
	}})
	r = &NodeReconciler{Client: failing, SandboxNamespace: testSandboxNS}
	if _, err := r.sweepSandboxPods(ctx, "w1"); err == nil {
		t.Fatal("a failed list: no error")
	}
	delFails := newFakeClientWith(t, interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
		return errors.New("API down")
	}}, sandboxPod("sb-a", "w1"))
	r = &NodeReconciler{Client: delFails, SandboxNamespace: testSandboxNS}
	if _, err := r.sweepSandboxPods(ctx, "w1"); err == nil {
		t.Fatal("a failed delete: no error")
	}
}

// An AerolNode deleted while the operator was down: its sandbox pods go
// when its pod's event comes back, but only once the API server, not the
// cache, says the node is gone.
func TestSweepGoneRemovesSandboxPods(t *testing.T) {
	g := newNodeRig(t, testCluster(), sandboxPod("sb-a", "prod-general-old1"))
	g.r.SandboxNamespace = testSandboxNS
	if _, err := g.r.Reconcile(context.Background(), ctrlRequest("prod-general-old1")); err != nil {
		t.Fatal(err)
	}
	if g.pod(testSandboxNS, "sb-a") != nil {
		t.Fatal("a deleted node's sandbox pod was kept")
	}
	// A node that exists (the cache was behind): nothing goes.
	live := node("prod-general-live2", v1.RoleWorker, "general", "z-a")
	g2 := newNodeRig(t, testCluster(), live, sandboxPod("sb-b", live.Name))
	g2.r.SandboxNamespace = testSandboxNS
	if err := g2.r.sweepGone(context.Background(), live.Name); err != nil {
		t.Fatal(err)
	}
	if g2.pod(testSandboxNS, "sb-b") == nil {
		t.Fatal("a live node's sandbox pod was removed")
	}
}

// Token mode: a pod-mode worker's join publishes the cell's CA (the one the
// token's hash names) before the worker gets its token; a second join with
// the same hash fetches nothing; a failed fetch tells the pod to ask again.
func TestJoinPublishesTheCellCAForPodModeWorkers(t *testing.T) {
	c := bootstrapped(testCluster())
	ca, _ := testCA(t)
	wrk := joiningPod("prod-general-aaaaa", testWorkerNS, "m1")
	wrk.Spec.Containers = []corev1.Container{{Name: AgentContainer, Env: []corev1.EnvVar{{Name: "SB_CONTAINER_ENGINE", Value: "kubepod"}}}}
	g := newIssuerRig(t, c, wrk, node(wrk.Name, v1.RoleWorker, "general", "z-a"))
	g.rev.tokens["wrk"] = podToken(wrk, "m1")
	g.h.SandboxNamespace = testSandboxNS
	var fetches []string
	fail := true
	g.h.FetchCA = func(_ context.Context, joinURL, tokenID, want string) ([]byte, error) {
		fetches = append(fetches, joinURL+" "+want)
		if fail {
			return nil, errors.New("join port down")
		}
		return ca, nil
	}
	code, out := g.ask("wrk", "")
	if code != http.StatusServiceUnavailable || !strings.Contains(out["error"].(string), "cell's CA") {
		t.Fatalf("a failed CA fetch: %d %v; want ask again", code, out)
	}
	if g.pod(testWorkerNS, wrk.Name).Annotations[AnnotationJoinIssued] != "" {
		t.Fatal("the pod stayed marked: its next request would be refused")
	}
	fail = false
	g.now = g.now.Add(time.Minute)
	if code, out := g.ask("wrk", ""); code != http.StatusOK || out["token"] != "tok-worker" {
		t.Fatalf("join: %d %v", code, out)
	}
	if len(fetches) != 2 || fetches[1] != "https://s0:7003 sha256:abc" {
		t.Fatalf("fetches %v", fetches)
	}
	var cm corev1.ConfigMap
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm); err != nil || cm.Data["ca.crt"] != string(ca) {
		t.Fatalf("ConfigMap: %v %+v", err, cm.Data)
	}

	// Another pod-mode worker with the same hash: no fetch.
	w2 := joiningPod("prod-general-bbbbb", testWorkerNS, "m2")
	w2.Spec.Containers = wrk.Spec.Containers
	if err := g.cl.Create(context.Background(), w2); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(context.Background(), node(w2.Name, v1.RoleWorker, "general", "z-b")); err != nil {
		t.Fatal(err)
	}
	g.rev.tokens["w2"] = podToken(w2, "m2")
	if code, _ := g.ask("w2", ""); code != http.StatusOK || len(fetches) != 2 {
		t.Fatalf("second worker: %d, fetches %v", code, fetches)
	}
	// A default worker never publishes anything.
	g.h.SandboxNamespace = ""
	w3 := joiningPod("prod-general-ccccc", testWorkerNS, "m3")
	if err := g.cl.Create(context.Background(), w3); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(context.Background(), node(w3.Name, v1.RoleWorker, "general", "z-c")); err != nil {
		t.Fatal(err)
	}
	g.rev.tokens["w3"] = podToken(w3, "m3")
	if code, _ := g.ask("w3", ""); code != http.StatusOK || len(fetches) != 2 {
		t.Fatalf("default worker: %d, fetches %v", code, fetches)
	}
}

// External-CA mode: the issuer's CA, from the node certificate's Secret,
// is published before a pod-mode worker's pod is made.
func TestExternalCAPodModeWorkerPublishesTheIssuersCA(t *testing.T) {
	c := testCluster()
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank"}}
	n := node("prod-general-ext01", v1.RoleWorker, "general", "z-a")
	ca, hash := testCA(t)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: NodeCert(n.Name), Namespace: testWorkerNS},
		Data: map[string][]byte{"tls.crt": []byte("c"), "tls.key": []byte("k"), "ca.crt": ca}}
	g := newNodeRig(t, c, n, secret)
	g.r.SandboxNamespace = testSandboxNS
	if err := g.r.publishExternalWorkerCA(context.Background(), c.Name, testWorkerNS, n.Name); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm); err != nil ||
		cm.Data["ca.crt"] != string(ca) || cm.Annotations[AnnotationCAHash] != hash {
		t.Fatalf("ConfigMap: %v %+v", err, cm)
	}
	secret.Data["ca.crt"] = []byte("not pem")
	if err := g.cl.Update(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if err := g.r.publishExternalWorkerCA(context.Background(), c.Name, testWorkerNS, n.Name); err == nil {
		t.Fatal("a broken ca.crt published")
	}
	if err := g.r.publishExternalWorkerCA(context.Background(), c.Name, testWorkerNS, "no-such-node"); err == nil {
		t.Fatal("a missing Secret: no error")
	}
}

func ctrlRequest(name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: name}}
}

// usePodModeWorkerTemplate makes the rig's worker template the pod-mode one.
func (g *nodeRig) usePodModeWorkerTemplate() {
	g.t.Helper()
	var cm corev1.ConfigMap
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "aerolvm-pod-templates"}, &cm); err != nil {
		g.t.Fatal(err)
	}
	raw, err := yaml.Marshal(podModeWorkerTemplate(g.t))
	if err != nil {
		g.t.Fatal(err)
	}
	cm.Data[TemplateWorker] = string(raw)
	if err := g.cl.Update(context.Background(), &cm); err != nil {
		g.t.Fatal(err)
	}
}

// External-CA mode end to end through the node controller: a pod-mode
// worker's pod is made only once the issuer's CA is in the sandbox
// namespace; a ca.crt that is no CA holds it back, saying why.
func TestExternalCAPodModeWorkerPodWaitsForTheCA(t *testing.T) {
	ctx := context.Background()
	const name = "prod-general-ext02"
	g := newNodeRig(t, bootstrapped(externalCACluster()), node(name, v1.RoleWorker, "general", "z-a"))
	g.r.SandboxNamespace = testSandboxNS
	g.usePodModeWorkerTemplate()
	g.reconcile(name) // the Certificate is asked for
	g.issue(testWorkerNS, name, "tls.crt", "tls.key", "ca.crt")
	g.reconcile(name)
	if g.pod(testWorkerNS, name) != nil || !strings.Contains(g.node(name).Status.Reason, "cell's CA") {
		t.Fatalf("a ca.crt that is no certificate: pod made %v, reason %q", g.pod(testWorkerNS, name) != nil, g.node(name).Status.Reason)
	}
	ca, hash := testCA(t)
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testWorkerNS, Name: NodeCert(name)}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data["ca.crt"] = ca
	if err := g.cl.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	g.reconcile(name)
	p := g.pod(testWorkerNS, name)
	if p == nil || !PodModeWorker(&p.Spec) {
		t.Fatal("no pod-mode worker pod once its CA is published")
	}
	var cm corev1.ConfigMap
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testSandboxNS, Name: "prod-worker-ca"}, &cm); err != nil || cm.Annotations[AnnotationCAHash] != hash {
		t.Fatalf("ConfigMap: %v %+v", err, cm.Annotations)
	}
	agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
	if env(agent, "SB_KUBEPOD_QUOTA_CPU") != "32" {
		t.Fatalf("quota env %q", env(agent, "SB_KUBEPOD_QUOTA_CPU"))
	}
}
