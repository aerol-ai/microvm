package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// Pod-mode workers in a cluster (install mode pod, plans/security-gaps-m1-m4.md
// M4 PR 10). A pod-mode worker is an AerolNode like any other, made by this
// operator, but its sandboxes are pods of their own in the sandbox namespace
// (internal/runtime/kubepod). Two things there are the operator's:
//
//   - The cell's CA, which every sandbox pod checks its worker's
//     certificate against (plan D8): the ConfigMap WorkerCAConfigMap, public
//     data only. In token mode it is read from the join service's
//     cluster-info and kept only if its hash is the one the admin API gave
//     with the join token; in external-CA mode it is the issuer's ca.crt.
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

// CAFetcher reads the cell's CA from the join service at joinURL with the
// token id, and returns it only if its hash is want.
type CAFetcher func(ctx context.Context, joinURL, tokenID, want string) ([]byte, error)

// FetchClusterCA is the CAFetcher the operator runs. The join port's
// certificate is signed by the CA it is fetching, which the operator does
// not trust yet, so the chain cannot be checked during the handshake, and
// nothing secret is sent (the token's id is not its secret). Two checks
// after it stand in for the chain check, as a joining node pins
// --ca-cert-hash: the CA read is used only if its hash is the one the admin
// API, over a verified and authenticated connection, gave with the token;
// and the join server's own certificate must chain to that CA as a cell
// node's (the name every node certificate carries), so the answer came from
// a node of the cell.
func FetchClusterCA(ctx context.Context, joinURL, tokenID, want string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchCATimeout)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- trust comes from the CA hash the admin API gave, not the chain
	}}
	u := strings.TrimRight(joinURL, "/") + clusterInfoPath + "?token_id=" + url.QueryEscape(tokenID)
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
	var info struct {
		CACert string `json:"ca_cert"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("read the cell's CA from %s: %w", joinURL, err)
	}
	ca, got, err := firstCertPEM([]byte(info.CACert))
	if err != nil {
		return nil, fmt.Errorf("the cell's CA from %s: %w", joinURL, err)
	}
	if !strings.EqualFold(strings.TrimSpace(want), got) {
		return nil, fmt.Errorf("the CA %s served is %s, not %s, the admin API's: not used", joinURL, got, want)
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
// (hash its hash), creating or replacing it. Read past the cache: the
// operator caches no sandbox namespace (it would hold every sandbox pod).
func publishWorkerCA(ctx context.Context, w client.Client, r client.Reader, ns, cluster string, ca []byte, hash string) error {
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
			return fmt.Errorf("make ConfigMap %s/%s: %w", ns, name, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read ConfigMap %s/%s: %w", ns, name, err)
	}
	if cm.Annotations[AnnotationCAHash] == hash && cm.Data[workerCAKey] == string(ca) {
		return nil
	}
	if cm.Annotations == nil {
		cm.Annotations = map[string]string{}
	}
	cm.Annotations[AnnotationCAHash] = hash
	cm.Data = map[string]string{workerCAKey: string(ca)}
	if err := w.Update(ctx, &cm); err != nil {
		return fmt.Errorf("update ConfigMap %s/%s: %w", ns, name, err)
	}
	log.FromContext(ctx).Info("the cell's CA in the sandbox namespace changed", "configmap", ns+"/"+name, "ca", hash)
	return nil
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
func (r *NodeReconciler) publishExternalWorkerCA(ctx context.Context, cluster, ns, node string) error {
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeCert(node)}, &s); err != nil {
		return err
	}
	ca, hash, err := firstCertPEM(s.Data[workerCAKey])
	if err != nil {
		return fmt.Errorf("Secret %s's ca.crt: %w", NodeCert(node), err)
	}
	return publishWorkerCA(ctx, r.Client, r.apiReader(), r.SandboxNamespace, cluster, ca, hash)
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
