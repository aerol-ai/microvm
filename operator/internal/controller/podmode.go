package controller

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// Pod-mode workers in a cluster (install mode pod, plans/security-gaps-m1-m4.md
// M4 PR 10). A pod-mode worker is an AerolNode like any other, made by this
// operator, but its sandboxes are pods of their own in the sandbox namespace
// (internal/runtime/kubepod). Three things there are the operator's:
//
//   - The cell's CA, which every sandbox pod checks its worker's
//     certificate against (plan D8): the ConfigMap WorkerCAConfigMap, public
//     data only. In token mode it is read from the join service's
//     cluster-info with the checks a joining node makes (FetchClusterCA);
//     in external-CA mode it is the issuer's ca.crt. The operator keeps a
//     copy in the cluster's namespace and puts it back if the sandbox
//     namespace's is deleted (ClusterReconciler.syncWorkerCA).
//   - One NetworkPolicy per worker (GatewayPolicy): a worker's sandbox pods
//     reach that worker's egress gateway and no other worker's. The chart's
//     sandbox policy lets them reach no worker at all in cluster mode.
//   - The sandbox pods of a worker that is gone for good. A worker that is
//     lost leaves its pods behind: the fenced ones end themselves when their
//     lease runs out, the rest run on with no worker, no egress gateway and
//     no way in. Once the worker leaves the cluster (its AerolNode reaches
//     Removed, after the failover moved what it could; or the AerolNode is
//     gone), its pods are deleted by its label.

// WorkerCAConfigMap is the sandbox namespace's ConfigMap holding the cell's
// CA under ca.crt. The chart names the same one in each pod-mode worker's
// SB_KUBEPOD_WORKER_CA_CONFIGMAP.
func WorkerCAConfigMap(cluster string) string { return cluster + "-worker-ca" }

const (
	// AnnotationCAHash records the CA's hash on the ConfigMap, in the join
	// token's form (sha256:<hex of the public key info>), so a join that
	// brings the same hash needs no fetch.
	AnnotationCAHash = "aerolvm.io/ca-cert-hash"
	// workerCAKey is podtrust.WorkerCAFile.
	workerCAKey = "ca.crt"
	// sandboxPodWorkerLabel and sandboxComponent are kubepod's LabelWorker
	// and componentSandbox: the labels of a worker's sandbox pods.
	sandboxPodWorkerLabel = "aerolvm.io/node"
	sandboxComponent      = "sandbox"
	// clusterInfoPath is the join service's cluster-info route.
	clusterInfoPath = "/v1/join/cluster-info"
	// fetchCATimeout bounds one cluster-info read.
	fetchCATimeout = 10 * time.Second
	// clusterNodeName is the name every cell node certificate carries
	// (internal/cluster clusterServerName), the join server's included.
	clusterNodeName = "aerolvm-cluster-node"
)

// caHash is the CA hash the admin API gives with a join token: sha256 of the
// certificate's public key info, "sha256:<hex>".
func caHash(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// firstCertPEM parses the first certificate of raw and returns it, PEM
// encoded alone, with its hash.
func firstCertPEM(raw []byte) ([]byte, string, error) {
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return nil, "", errors.New("no PEM certificate")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, "", err
		}
		if !cert.IsCA {
			return nil, "", errors.New("the certificate is not a CA")
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes}), caHash(cert), nil
	}
}

// CAFetcher reads the cell's CA from the join service at joinURL for the
// join token token, and returns it only if its hash is want, the hash that
// came with the token.
type CAFetcher func(ctx context.Context, joinURL, token, want string) ([]byte, error)

// clusterInfo is the join service's cluster-info answer
// (internal/cluster.ClusterInfo).
type clusterInfo struct {
	CACert    string   `json:"ca_cert"`
	MAC       string   `json:"mac"`
	InfoMAC   string   `json:"info_mac"`
	ClusterID string   `json:"cluster_id"`
	Version   string   `json:"version"`
	JoinURLs  []string `json:"join_urls"`
}

// verifyClusterInfo is internal/cluster.VerifyClusterInfo, the check a
// joining node makes of the same answer, here because the operator imports
// nothing in internal/: both MACs must come from the token's discovery key,
// which only the token and the servers hold. TestClusterInfoVector in both
// modules pins the two to one answer.
func verifyClusterInfo(token string, info clusterInfo) bool {
	id, secret, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || id == "" || secret == "" {
		return false
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), []byte("aerolvm-join:"+id), "aerolvm join discovery v1", 32)
	if err != nil {
		return false
	}
	mac, err1 := base64.StdEncoding.DecodeString(info.MAC)
	infoMAC, err2 := base64.StdEncoding.DecodeString(info.InfoMAC)
	if err1 != nil || err2 != nil {
		return false
	}
	signed := strings.Join([]string{"aerolvm-cluster-info-v1", info.CACert, info.ClusterID, info.Version, strings.Join(info.JoinURLs, ",")}, "\n")
	return hmac.Equal(discoveryMAC(key, info.CACert), mac) && hmac.Equal(discoveryMAC(key, signed), infoMAC)
}

func discoveryMAC(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// caFetchProxy is the proxy the CA fetch takes (#2128), as the operator's
// API calls take aerolapi's apiProxy: a remote cell's operator reaches the
// join service through the HTTP CONNECT proxy HTTPS_PROXY names, honoring
// NO_PROXY, as many networks let traffic out only through one. The chart
// sets HTTPS_PROXY only on a remote cell's operator. TLS runs end to end
// inside the tunnel, so the answer's TLS state is still the join server's
// own, and servedByCellNode checks it as on a direct dial. A join URL on
// loopback is never proxied. Tests swap it.
var caFetchProxy = http.ProxyFromEnvironment

// caFetchDial dials the join service, or the proxy on the way to it. Tests
// swap it.
var caFetchDial = (&net.Dialer{Timeout: 3 * time.Second}).DialContext

// FetchClusterCA is the CAFetcher the operator runs. The join port's
// certificate is signed by the CA it is fetching, which the operator does
// not trust yet, so the chain cannot be checked during the handshake.
// Nothing secret is sent: the request carries the token's id, never its
// secret. The checks a joining node makes stand in for the chain check:
// the answer's MACs must come from the token (verifyClusterInfo); the CA
// is used only if its hash is the one that came with the join token, the
// same pin every joining node uses (--ca-cert-hash); and the join server's
// own certificate must verify against that CA as a cell node certificate
// (servedByCellNode).
func FetchClusterCA(ctx context.Context, joinURL, token, want string) ([]byte, error) {
	id, _, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || id == "" {
		return nil, errors.New("the join token is not <id>.<secret>")
	}
	ctx, cancel := context.WithTimeout(ctx, fetchCATimeout)
	defer cancel()
	// One read per call, on a transport of its own: no keep-alive, so the
	// connection closes with the answer instead of idling in a pool that
	// nothing reuses (one per pod-mode worker's join).
	c := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		Proxy:             func(r *http.Request) (*url.URL, error) { return caFetchProxy(r) },
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return caFetchDial(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- checked after the handshake: the token's MACs, the CA hash pin and servedByCellNode
	}}
	u := strings.TrimRight(joinURL, "/") + clusterInfoPath + "?token_id=" + url.QueryEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the cell's CA from %s: %w", joinURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the cell's CA from %s: %w", joinURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read the cell's CA from %s: %d %s", joinURL, resp.StatusCode, bytes.TrimSpace(raw))
	}
	var info clusterInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("read the cell's CA from %s: %w", joinURL, err)
	}
	if !verifyClusterInfo(token, info) {
		return nil, fmt.Errorf("the cluster info from %s does not carry the join token's MACs: not used", joinURL)
	}
	ca, got, err := firstCertPEM([]byte(info.CACert))
	if err != nil {
		return nil, fmt.Errorf("the cell's CA from %s: %w", joinURL, err)
	}
	if !strings.EqualFold(strings.TrimSpace(want), got) {
		return nil, fmt.Errorf("the CA %s served is %s, not %s, the join token's: not used", joinURL, got, want)
	}
	if err := servedByCellNode(resp.TLS, ca); err != nil {
		return nil, fmt.Errorf("the CA from %s: %w: not used", joinURL, err)
	}
	return ca, nil
}

// servedByCellNode checks that the server of state presented a certificate
// of a cell node: one that chains to caPEM and names clusterNodeName.
func servedByCellNode(state *tls.ConnectionState, caPEM []byte) error {
	if state == nil || len(state.PeerCertificates) == 0 {
		return errors.New("the join server presented no certificate")
	}
	b, _ := pem.Decode(caPEM)
	if b == nil {
		return errors.New("no CA certificate")
	}
	ca, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return err
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: clusterNodeName}); err != nil {
		return fmt.Errorf("the join server's certificate is not a cell node's: %w", err)
	}
	return nil
}

// publishWorkerCA makes the sandbox namespace's worker CA ConfigMap hold ca
// (hash its hash), creating or replacing it, then the operator's copy in
// home, the cluster's namespace, which syncWorkerCA puts back from. Read
// past the cache: the operator caches no sandbox namespace (it would hold
// every sandbox pod).
func publishWorkerCA(ctx context.Context, w client.Client, r client.Reader, ns, home, cluster string, ca []byte, hash string) error {
	changed, err := putWorkerCA(ctx, w, r, ns, cluster, ca, hash)
	if err != nil {
		return err
	}
	if changed {
		log.FromContext(ctx).Info("the cell's CA in the sandbox namespace changed", "configmap", ns+"/"+WorkerCAConfigMap(cluster), "ca", hash)
	}
	if home == "" || home == ns {
		return nil
	}
	_, err = putWorkerCA(ctx, w, r, home, cluster, ca, hash)
	return err
}

// putWorkerCA makes ConfigMap WorkerCAConfigMap(cluster) in ns hold ca. It
// reports whether it replaced one that held something else.
func putWorkerCA(ctx context.Context, w client.Client, r client.Reader, ns, cluster string, ca []byte, hash string) (bool, error) {
	name := WorkerCAConfigMap(cluster)
	var cm corev1.ConfigMap
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cm)
	switch {
	case apierrors.IsNotFound(err):
		cm = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns,
				Labels:      map[string]string{LabelName: "aerolvm", LabelManagedBy: "aerolvm-operator", LabelCluster: cluster},
				Annotations: map[string]string{AnnotationCAHash: hash}},
			Data: map[string]string{workerCAKey: string(ca)},
		}
		if err := w.Create(ctx, &cm); err != nil && !apierrors.IsAlreadyExists(err) {
			return false, fmt.Errorf("make ConfigMap %s/%s: %w", ns, name, err)
		}
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read ConfigMap %s/%s: %w", ns, name, err)
	}
	if cm.Annotations[AnnotationCAHash] == hash && cm.Data[workerCAKey] == string(ca) {
		return false, nil
	}
	if heldNewerCopy(cm.Data[workerCAKey], ca) {
		return false, nil
	}
	if cm.Annotations == nil {
		cm.Annotations = map[string]string{}
	}
	cm.Annotations[AnnotationCAHash] = hash
	cm.Data = map[string]string{workerCAKey: string(ca)}
	if err := w.Update(ctx, &cm); err != nil {
		return false, fmt.Errorf("update ConfigMap %s/%s: %w", ns, name, err)
	}
	return true, nil
}

// heldNewerCopy says whether held, the CA a ConfigMap holds, is a newer
// copy of ca: the same name and key, running later (#2797). While the
// node certificates are issued again under a root renewed on its key,
// each worker publishes its own Secret's copy; one not issued again yet
// must not take every sandbox pod back to the copy that runs out first.
func heldNewerCopy(held string, ca []byte) bool {
	h, err := subcawire.ParseChain(held)
	if err != nil {
		return false
	}
	n, err := subcawire.ParseChain(string(ca))
	if err != nil {
		return false
	}
	return carriesOlderCopy(n[:1], h[0])
}

// workerCAPublished reports whether the sandbox namespace already holds the
// CA whose hash is hash, so a join needs no fetch.
func workerCAPublished(ctx context.Context, r client.Reader, ns, cluster, hash string) bool {
	var cm corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: WorkerCAConfigMap(cluster)}, &cm); err != nil {
		return false
	}
	return cm.Annotations[AnnotationCAHash] == hash && cm.Data[workerCAKey] != ""
}

// publishExternalWorkerCA publishes, in external-CA mode, the CA the issuer
// returned with node's certificate (its Secret's ca.crt, which
// ensureNodeCert has checked is there).
func (r *NodeReconciler) publishExternalWorkerCA(ctx context.Context, c *v1.AerolCluster, ns, node string) error {
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeCert(node)}, &s); err != nil {
		return err
	}
	ca, hash, err := firstCertPEM(s.Data[workerCAKey])
	if err != nil {
		return fmt.Errorf("Secret %s's ca.crt: %w", NodeCert(node), err)
	}
	return publishWorkerCA(ctx, r.Client, r.apiReader(), r.SandboxNamespace, c.Namespace, c.Name, ca, hash)
}

// sweepSandboxPods deletes the sandbox pods of worker node, which is gone
// for good, by their label and each by its UID. It returns how many it
// deleted. A no-op without a sandbox namespace (no pod mode).
func (r *NodeReconciler) sweepSandboxPods(ctx context.Context, node string) (int, error) {
	if r.SandboxNamespace == "" || node == "" {
		return 0, nil
	}
	var pods corev1.PodList
	if err := r.apiReader().List(ctx, &pods, client.InNamespace(r.SandboxNamespace),
		client.MatchingLabels{sandboxPodWorkerLabel: node, LabelComponent: sandboxComponent}); err != nil {
		return 0, fmt.Errorf("list worker %s's sandbox pods: %w", node, err)
	}
	n := 0
	for i := range pods.Items {
		p := &pods.Items[i]
		uid := p.UID
		if err := r.Delete(ctx, p, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return n, fmt.Errorf("delete sandbox pod %s of worker %s: %w", p.Name, node, err)
		}
		n++
	}
	if n > 0 {
		sandboxPodsSwept.Add(float64(n))
		log.FromContext(ctx).Info("removed the sandbox pods of a worker that left the cluster", "worker", node, "pods", n)
	}
	return n, nil
}

// gatewayPolicyComponent labels the gateway policies, so one list finds a
// cluster's.
const gatewayPolicyComponent = "gateway-policy"

// GatewayPolicy names worker node's NetworkPolicy in the sandbox namespace.
func GatewayPolicy(node string) string { return node + "-gateway" }

// workerGatewayPolicy lets worker node's sandbox pods reach node's egress
// gateway and no other worker's, on the ports spec's egress container
// serves (the proxy and the DNS). A gateway holds the rules of its own
// worker's sandboxes only, so each sandbox pod talks to that one gateway.
// The chart's sandbox policy reaches no worker in cluster mode;
// NetworkPolicies add up, so this is the only way to one. A sandbox pod's
// worker label is set by its worker, and nothing in the sandbox can change
// it.
func workerGatewayPolicy(sandboxNS, workerNS, cluster, node string, spec *corev1.PodSpec) (*networkingv1.NetworkPolicy, error) {
	i := containerIndex(spec.Containers, EgressContainer)
	if i < 0 || len(spec.Containers[i].Ports) == 0 {
		return nil, errors.New("the worker template's egress container lists no ports, so no policy can let its sandbox pods reach it")
	}
	var ports []networkingv1.NetworkPolicyPort
	for _, p := range spec.Containers[i].Ports {
		proto := p.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		port := intstr.FromInt32(p.ContainerPort)
		ports = append(ports, networkingv1.NetworkPolicyPort{Protocol: &proto, Port: &port})
	}
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: GatewayPolicy(node), Namespace: sandboxNS,
			Labels: map[string]string{LabelName: "aerolvm", LabelManagedBy: "aerolvm-operator", LabelCluster: cluster,
				LabelNode: node, LabelComponent: gatewayPolicyComponent}},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{sandboxPodWorkerLabel: node, LabelComponent: sandboxComponent}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: workerNS}},
					PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{LabelNode: node, LabelComponent: v1.RoleWorker}},
				}},
				Ports: ports,
			}},
		},
	}, nil
}

// ensureGatewayPolicy makes want, or brings the one there to it. Read past
// the cache, which holds no sandbox namespace.
func ensureGatewayPolicy(ctx context.Context, w client.Client, r client.Reader, want *networkingv1.NetworkPolicy) error {
	var have networkingv1.NetworkPolicy
	err := r.Get(ctx, client.ObjectKeyFromObject(want), &have)
	switch {
	case apierrors.IsNotFound(err):
		if err := w.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("make NetworkPolicy %s/%s: %w", want.Namespace, want.Name, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read NetworkPolicy %s/%s: %w", want.Namespace, want.Name, err)
	}
	return updateGatewayPolicy(ctx, w, &have, want)
}

func updateGatewayPolicy(ctx context.Context, w client.Client, have, want *networkingv1.NetworkPolicy) error {
	if equality.Semantic.DeepEqual(have.Spec, want.Spec) && equality.Semantic.DeepEqual(have.Labels, want.Labels) {
		return nil
	}
	have.Labels, have.Spec = want.Labels, want.Spec
	if err := w.Update(ctx, have); err != nil {
		return fmt.Errorf("update NetworkPolicy %s/%s: %w", have.Namespace, have.Name, err)
	}
	return nil
}

// syncSandboxNamespace repairs what the operator keeps in the sandbox
// namespace, once a pass (30 seconds) for the whole cluster: one read for
// the CA, one list for the policies, whatever the cell's size. A failure is
// logged, not returned: the cluster's other work must not wait on it.
func (r *ClusterReconciler) syncSandboxNamespace(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) {
	if r.SandboxNamespace == "" {
		return
	}
	logger := log.FromContext(ctx)
	if err := r.syncWorkerCA(ctx, c); err != nil {
		logger.Info("cannot put the cell's CA back in the sandbox namespace; retrying", "err", err.Error())
	}
	if err := r.syncGatewayPolicies(ctx, c, nodes); err != nil {
		logger.Info("cannot bring the sandbox pods' gateway policies up to date; retrying", "err", err.Error())
	}
}

func (r *ClusterReconciler) reader() client.Reader {
	if r.Reader == nil {
		return r.Client
	}
	return r.Reader
}

// syncWorkerCA puts the cell's CA back in the sandbox namespace, from the
// operator's copy, if it was deleted there: no sandbox pod starts without
// it. Nothing before the first publish (no copy yet), and a CA that is
// there is left alone: a join or a node certificate replaces it.
func (r *ClusterReconciler) syncWorkerCA(ctx context.Context, c *v1.AerolCluster) error {
	var kept corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: WorkerCAConfigMap(c.Name)}, &kept); err != nil {
		return client.IgnoreNotFound(err)
	}
	ca, hash, err := firstCertPEM([]byte(kept.Data[workerCAKey]))
	if err != nil || hash != kept.Annotations[AnnotationCAHash] {
		return fmt.Errorf("the operator's copy of the cell's CA, ConfigMap %s/%s, does not hold the CA its hash names", c.Namespace, kept.Name)
	}
	err = r.reader().Get(ctx, types.NamespacedName{Namespace: r.SandboxNamespace, Name: WorkerCAConfigMap(c.Name)}, &corev1.ConfigMap{})
	if !apierrors.IsNotFound(err) {
		return err
	}
	if _, err := putWorkerCA(ctx, r.Client, r.reader(), r.SandboxNamespace, c.Name, ca, hash); err != nil {
		return err
	}
	workerCARestored.Inc()
	log.FromContext(ctx).Info("put the cell's CA back in the sandbox namespace", "configmap", r.SandboxNamespace+"/"+WorkerCAConfigMap(c.Name), "ca", hash)
	return nil
}

// syncGatewayPolicies makes the policy of each worker that lacks one (one
// deleted by hand) and deletes those of workers that are gone. The node
// controller makes a worker's before its pod; this pass is the repair.
func (r *ClusterReconciler) syncGatewayPolicies(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	if !r.GatewayPolicies {
		return nil
	}
	tcm, _, err := r.podTemplates(ctx, c.Namespace)
	if err != nil || tcm == nil {
		return ignoreNoTemplates(err)
	}
	tpl, err := ParsePodTemplate(tcm.Data[TemplateWorker])
	if err != nil || !PodModeWorker(&tpl.Spec) {
		return nil
	}
	workerNS := r.WorkerNamespace
	if workerNS == "" {
		workerNS = c.Namespace
	}
	var have networkingv1.NetworkPolicyList
	if err := r.reader().List(ctx, &have, client.InNamespace(r.SandboxNamespace),
		client.MatchingLabels{LabelManagedBy: "aerolvm-operator", LabelCluster: c.Name, LabelComponent: gatewayPolicyComponent}); err != nil {
		return fmt.Errorf("list the gateway policies: %w", err)
	}
	held := make(map[string]*networkingv1.NetworkPolicy, len(have.Items))
	for i := range have.Items {
		held[have.Items[i].Name] = &have.Items[i]
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Spec.Role != v1.RoleWorker {
			continue
		}
		want, err := workerGatewayPolicy(r.SandboxNamespace, workerNS, c.Name, n.Name, &tpl.Spec)
		if err != nil {
			return err
		}
		if p, ok := held[want.Name]; ok {
			delete(held, want.Name)
			if err := updateGatewayPolicy(ctx, r.Client, p, want); err != nil {
				return err
			}
			continue
		}
		if err := r.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("make NetworkPolicy %s/%s: %w", want.Namespace, want.Name, err)
		}
		gatewayPoliciesRestored.Inc()
	}
	for _, p := range held {
		// The cache can be behind, both ways: a worker just made is not
		// in nodes yet. Only the API server may say its node is gone.
		node := p.Labels[LabelNode]
		err := r.reader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: node}, &v1.AerolNode{})
		if !apierrors.IsNotFound(err) {
			if err != nil {
				return err
			}
			continue
		}
		uid := p.UID
		if err := r.Delete(ctx, p, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return fmt.Errorf("delete NetworkPolicy %s/%s: %w", p.Namespace, p.Name, err)
		}
	}
	return nil
}
