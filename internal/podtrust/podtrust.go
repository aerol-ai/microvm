// Package podtrust is how a pod-mode sandbox's toolboxd knows a caller is
// its own worker (plans/security-gaps-m1-m4.md §6.2, eng review D8).
//
// In pod mode a sandbox is a Kubernetes pod, and anything in a pod spec is
// stored in etcd, readable by anyone who may read pods in the namespace. So
// the spec carries no secret: no toolbox token, no env. toolboxd starts with
// none and trusts two public facts its spec does carry: the cell's worker
// CA (a public certificate, mounted from a ConfigMap) and the node ID of the
// one worker that made the pod. It serves one mTLS listener; only a client
// certificate that CA signed, naming that node, gets through. Over it the
// worker hands toolboxd the token and env (the adopt call). Read access to
// pods reveals no credential.
//
// Worker certificates are the cluster's node certificates
// (internal/cluster SignNodeCert): a DNS (or URI) SAN "node:<id>" names the
// node. This package reads that SAN the same way internal/cluster's
// ExtractPeerNodeID does (a test holds the two to the same answers) without
// importing it: toolboxd runs inside every sandbox and stays small.
package podtrust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"
)

// randReader is the entropy for the toolbox's ephemeral certificate. Tests
// point it at a reader that fails: the key, the serial and the signature
// are otherwise well formed, so those errors never happen on a healthy
// host. The default is crypto/rand.Reader.
var randReader io.Reader = rand.Reader

const (
	// AdoptPath is the adopt call: POST a readyproto.AdoptFrame, get a
	// readyproto.ReadySignal back.
	AdoptPath = "/v1/pod/adopt"
	// IdentityPath is the pod's proof of who it is: GET it, get an
	// Identity back. The worker calls it first on every new connection
	// and sends nothing secret until it has checked the answer.
	IdentityPath = "/v1/pod/identity"
	// DefaultAdoptPort is the mTLS listener's port, next to the toolbox
	// API's 2280.
	DefaultAdoptPort = 2281
	// LeasePath is the lease fence's renewal (eng review D17): POST a
	// LeaseGrant, get a LeaseState back. Only on the mTLS listener, after
	// the pod has proved who it is.
	LeasePath = "/v1/pod/lease"
	// LeaseEnv is the pod spec's setting that turns the fence on: the most
	// one renewal may give, in milliseconds. A pod without it has no lease.
	LeaseEnv = "SB_POD_LEASE_MS"
	// EgressProxyEnv is the pod spec's egress gateway proxy (pod mode's
	// egress, plans/security-gaps-m1-m4.md §6.3), as http://<ip>:<port>:
	// toolboxd sets the standard proxy env from it for every process it
	// starts. An address, never a secret.
	EgressProxyEnv = "SB_POD_EGRESS_PROXY"
	// MaxLease bounds LeaseEnv: a lease is seconds long (the cluster's
	// ownership lease); anything past this is a mistake, refused on both
	// sides.
	MaxLease = time.Hour
	// LeaseEndExitCode is toolboxd's exit code when its lease runs out
	// (EX_TEMPFAIL), and LeaseEndMessage the termination message it writes
	// then. The worker reads both off the ended pod to tell a lease end from
	// the sandbox's own exit: it starts a lease end again once the leader
	// proves it still owns the sandbox (internal/service
	// ownership_lease_restart.go), never a crash.
	LeaseEndExitCode = 75
	LeaseEndReason   = "the worker's lease ran out"
	LeaseEndMessage  = "aerolvm: " + LeaseEndReason

	// TokenAudience is the audience of the service-account token the pod
	// proves itself with: a token for any other audience is refused.
	TokenAudience = "aerolvm-adopt"
	// TokenDir and TokenFile are where the pod spec projects that token
	// (the kubelet refreshes it there); WorkerCADir and WorkerCAFile,
	// where it mounts the worker CA. Fixed paths, read nowhere else:
	// nothing in the image's own env chooses them.
	TokenDir     = "/aerolvm/adopt-token"
	TokenFile    = "token"
	WorkerCADir  = "/aerolvm/worker-ca"
	WorkerCAFile = "ca.crt"

	nodeIDPrefix = "node:"
	// clusterServerName is the name every node certificate also carries
	// (internal/cluster tls.go): shared by all nodes, never a node ID.
	clusterServerName = "aerolvm-cluster-node"
)

// ErrNotThisWorker is a client certificate the CA signed for another node,
// or for none.
var ErrNotThisWorker = errors.New("podtrust: the client certificate does not name this sandbox's worker")

// Identity is the answer at IdentityPath: the pod's projected
// service-account token, as the kubelet wrote it.
type Identity struct {
	Token string `json:"token"`
}

// LeaseGrant is one renewal of a pod's lease. Times are on the pod's own
// clock (toolboxd's, in milliseconds), never the worker's: the worker maps
// its own lease end onto it through a reading the pod sent earlier
// (LeaseState). So a renewal that arrives late, or twice, never runs past
// the end the worker meant. Boot names the toolboxd process the reading
// came from; a grant for another one is not applied. A grant with no Boot
// asks for a reading only.
type LeaseGrant struct {
	Boot    string `json:"boot,omitempty"`
	UntilMs int64  `json:"until_ms,omitempty"`
}

// LeaseState is the pod's answer to a LeaseGrant: which toolboxd process
// it is, its clock when it answered, and the end of its lease on that
// clock (0: no grant yet).
type LeaseState struct {
	Boot    string `json:"boot"`
	NowMs   int64  `json:"now_ms"`
	UntilMs int64  `json:"until_ms"`
}

// KeyHash is the SHA-256 of a certificate's public key (its
// SubjectPublicKeyInfo). The worker pins a pod's key by it once the pod
// has proved who it is (PinnedClientConfig).
func KeyHash(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

// ErrKeyNotPinned is a server whose key is not the one the worker pinned
// for the pod at that address.
var ErrKeyNotPinned = errors.New("podtrust: the server's key is not the key pinned for this pod")

// PinnedClientConfig is the worker's TLS config for every call to a pod
// after it has proved who it is: the worker's own certificate (cert is
// asked on every handshake, so a renewed one is used), and the server must
// hold exactly the pinned key. No CA could sign for the pod's key; the pin
// is the check.
func PinnedClientConfig(cert func() (*tls.Certificate, error), pinned [32]byte) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert()
		},
		// The pin below replaces the chain check: the pod's certificate
		// is made in the pod and signed by no one.
		InsecureSkipVerify: true, // #nosec G402 -- trust is the pinned key, checked in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || KeyHash(cs.PeerCertificates[0]) != pinned {
				return ErrKeyNotPinned
			}
			return nil
		},
	}
}

// NodeIDOf returns the node a certificate names: its first DNS or URI SAN
// of the form node:<id>. "" when it names none. Common names are never
// read.
func NodeIDOf(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, name := range cert.DNSNames {
		if id := parseNodeID(name); id != "" {
			return id
		}
	}
	for _, uri := range cert.URIs {
		if uri == nil {
			continue
		}
		for _, s := range []string{uri.String(), uri.Opaque, strings.TrimPrefix(uri.Path, "/")} {
			if id := parseNodeID(s); id != "" {
				return id
			}
		}
	}
	return ""
}

func parseNodeID(s string) string {
	id, ok := strings.CutPrefix(strings.TrimSpace(s), nodeIDPrefix)
	if !ok {
		return ""
	}
	id = strings.TrimSpace(id)
	if id == clusterServerName {
		return ""
	}
	return id
}

// LoadCAs reads PEM certificates into a pool; it refuses PEM with none.
func LoadCAs(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("podtrust: the worker CA file holds no certificate")
	}
	return pool, nil
}

// ServerConfig is the TLS config of toolboxd's adopt listener: a client
// must present a certificate cas signed for client use (Go checks the
// chain and the key usage) whose node is worker; any other is refused in
// the handshake, before a byte of the call is read.
//
// toolboxd's own certificate is made here, in memory, and signed by no
// one: nothing can sign for a pod's toolbox before the pod exists. So this
// listener proves who the client is, not who the server is; how the worker
// knows it reached its own pod is the worker side's question (M4 PR 4).
func ServerConfig(cas *x509.CertPool, worker string) (*tls.Config, error) {
	worker = strings.TrimSpace(worker)
	if cas == nil || worker == "" {
		return nil, errors.New("podtrust: a worker CA and a worker node ID are required")
	}
	cert, err := ephemeralCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    cas,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkWorker(cs.VerifiedChains, worker)
		},
	}, nil
}

// checkWorker accepts only a verified chain whose leaf names worker.
func checkWorker(chains [][]*x509.Certificate, worker string) error {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return ErrNotThisWorker
	}
	if got := NodeIDOf(chains[0][0]); got != worker {
		return fmt.Errorf("%w (it names %q)", ErrNotThisWorker, got)
	}
	return nil
}

// ephemeralCertLife covers the longest a sandbox pod runs: the certificate
// lives as long as the toolboxd process that made it.
const ephemeralCertLife = 10 * 365 * 24 * time.Hour

func ephemeralCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), randReader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("podtrust: key: %w", err)
	}
	serial, err := rand.Int(randReader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("podtrust: serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "aerolvm-toolbox"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(ephemeralCertLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(randReader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("podtrust: certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
