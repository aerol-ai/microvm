package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PeerNodeIDHeader is set by production peer callers so the receiver can bind
// the mTLS leaf to the claimed gossip node id.
const PeerNodeIDHeader = "X-Cluster-Peer-Node-ID"

var clusterTLSReloadFailures = expvar.NewInt("aerolvm_cluster_mtls_reload_failures_total")

// SetPeerNodeIDHeader attaches this node's id for inbound withInternalMTLS checks.
func SetPeerNodeIDHeader(req *http.Request, selfNodeID string) {
	if req == nil {
		return
	}
	selfNodeID = strings.TrimSpace(selfNodeID)
	if selfNodeID == "" {
		return
	}
	req.Header.Set(PeerNodeIDHeader, selfNodeID)
}

// AuthenticatedPeerNodeID returns the node identity authenticated by the
// request's verified mTLS leaf. Cluster-control headers are not credentials:
// callers must first prove possession of a CA-signed node certificate, and an
// optional explicit node claim must match that certificate.
func AuthenticatedPeerNodeID(r *http.Request) (string, error) {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return "", errors.New("cluster internal endpoint requires mTLS")
	}
	peerID := ExtractPeerNodeID(r.TLS.PeerCertificates[0])
	if peerID == "" {
		return "", errors.New("cluster peer requires node identity SAN")
	}
	if claimed := strings.TrimSpace(r.Header.Get(PeerNodeIDHeader)); claimed != "" && claimed != peerID {
		return "", errors.New("cluster peer node id mismatch")
	}
	return peerID, nil
}

// IsLivePeer reports whether nodeID is present and alive in the caller's
// current gossip view. It deliberately uses the local view: authenticating a
// forwarded request must not recurse through another cluster HTTP request.
// On a remote cell's server, a node behind the link is alive when the
// dead-owner loop's verdict says so (Cluster.livePeer): the worker's lease
// reads pass this check, so the check and the loop give one answer.
func IsLivePeer(c Client, nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if c == nil || nodeID == "" {
		return false
	}
	if judge, ok := c.(interface {
		livePeer(string) (bool, bool)
	}); ok {
		if alive, judged := judge.livePeer(nodeID); judged {
			return alive
		}
	}
	if lookup, ok := c.(interface {
		LookupMember(string) (Member, bool)
	}); ok {
		member, found := lookup.LookupMember(nodeID)
		return found && member.Alive
	}
	for _, member := range c.LocalMembers() {
		if member.NodeID == nodeID {
			return member.Alive
		}
	}
	return false
}

// TLS material lives on disk under SB_CLUSTER_TLS_DIR with these names.
// cluster-init.sh produces the CA + this node's cert; cluster-join.sh signs a
// fresh node cert from the bundled CA. The daemon never writes these files —
// it loads them at boot and keeps them in memory.
const (
	tlsCAFile       = "ca.crt"
	tlsNodeCertFile = "node.crt"
	tlsNodeKeyFile  = "node.key"
)

// clusterServerName is the fixed SAN every node cert carries, and the
// name a dial checks the peer against. A dial to an IP also sends it as
// SNI; a dial to a host name sends that name (EndpointSNI). Decoupling cert identity
// from the network address lets cluster-init/join generate one cert per node
// without knowing the operator's eventual hostname/IP, while still letting
// Go's stdlib hostname verification pass. The cluster CA is the actual trust
// anchor — this string just satisfies stdlib's "the cert has to claim it
// serves the name you dialed" rule.
const clusterServerName = "aerolvm-cluster-node"

// nodeIDSANprefix is the DNS/URI SAN form minted by cluster-init/join
// (DNS:node:${NODE_ID}) so peers can bind mTLS identity to a gossip node id.
const nodeIDSANprefix = "node:"

// ClusterTLS is the loaded TLS material the daemon uses for cluster-internal
// channels (raft transport + leader-forwarded HTTP applies). Built once at
// boot from the on-disk files and shared by the raft StreamLayer and the
// internal HTTPS listener / client.
type ClusterTLS struct {
	caPool *x509.CertPool
	// caPEM is ca.crt as read at boot: the join service hands it out and
	// MACs it (join.go).
	caPEM    []byte
	nodeCert tls.Certificate
	certPath string
	keyPath  string
	certMu   sync.RWMutex
	certMark string
	current  atomic.Pointer[tls.Certificate]
	// caPath is ca.crt's path when loaded from files: then ca.crt is read
	// again with node.crt (tls_reload.go). "" otherwise.
	caPath string
	// live is the last good pass: ca.crt and this node's certificate,
	// swapped as one. nil until the first.
	live     atomic.Pointer[liveTLS]
	reloadMu sync.Mutex
	// badMark is the files' mark a pass refused something at, under
	// certMu: only a new mark, or the timer, reads them again
	// (tls_reload.go reloadPass).
	badMark string
	// readFile reads the TLS files in tests (to count the reads); nil in
	// production: os.ReadFile.
	readFile func(string) ([]byte, error)
	// ourPools are the CA pools this node trusted, so withRoots swaps only
	// those for the current one.
	ourPools sync.Map
	// anchorAudit writes the audit record of each CA certificate ca.crt
	// moved to a renewed copy (setAnchorAudit). Its owner sets it while
	// handshakes may already run, so it is atomic.
	anchorAudit atomic.Pointer[func(AnchorReload)]
	// nodeID is extracted from the local node cert's required DNS/URI SAN of
	// the form node:<id>.
	nodeID string
	// cellIDs is CellIDs, worked out once: caPEM never changes.
	cellOnce sync.Once
	cellIDs  []string

	// Role pins (ca_pins.go), all unset without SB_CLUSTER_CA_PINS_FILE.
	// pinsPath is the file; pinsMark the stat of the one in use and
	// pinsBadMark of the last refused one; pins what is in force; conns
	// the live connections a change re-checks.
	pinsPath    string
	pinsMu      sync.RWMutex
	pinsMark    string
	pinsBadMark string
	pins        atomic.Pointer[caPins]
	conns       *pinnedConns
	logger      *slog.Logger
}

// SelfRole is the role this node's own certificate names
// (ExtractPeerRole), "" when it names none or cannot be read.
func (t *ClusterTLS) SelfRole() string {
	return ExtractPeerRole(t.selfLeaf())
}

// selfLeaf is this node's own certificate as the next handshake shows it;
// nil when it cannot be read.
func (t *ClusterTLS) selfLeaf() *x509.Certificate {
	if t == nil {
		return nil
	}
	cert, err := t.certificateForHandshake()
	if err != nil {
		return nil
	}
	leaf, err := leafCertificate(cert)
	if err != nil {
		return nil
	}
	return leaf
}

// NodeID returns the node-bound identity extracted from the local node cert.
func (t *ClusterTLS) NodeID() string {
	if t == nil {
		return ""
	}
	return t.nodeID
}

// CellIDs are the ids a split cell's signed token records and approvals
// may name for this node's cell (plans/managed-sandbox-plane.md Phase 4i):
// CACertHash of every CA certificate in this node's own ca.crt, in file
// order, so the first is the id the cluster goes by (clusterID). During a
// CA rotation ca.crt holds both CAs, and a record signed under either id
// checks. Read from the node's own pin, never from the cell: the cell is
// Aerol's, and the binding exists to tell two cells apart. nil before TLS
// is loaded.
func (t *ClusterTLS) CellIDs() []string {
	if t == nil {
		return nil
	}
	t.cellOnce.Do(func() {
		for raw := t.caPEM; len(raw) > 0; {
			var block *pem.Block
			if block, raw = pem.Decode(raw); block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			if id := CACertHash(cert); !slices.Contains(t.cellIDs, id) {
				t.cellIDs = append(t.cellIDs, id)
			}
		}
	})
	return slices.Clone(t.cellIDs)
}

// CellIDs is this node's ClusterTLS.CellIDs.
func (a *Agent) CellIDs() []string { return a.tls.CellIDs() }

// loadClusterTLS reads ca.crt + node.crt/node.key from dir. Returns
// (nil, nil) when dir is empty. Cluster configuration validation rejects an
// empty directory; single-node callers can leave it unset.
func loadClusterTLS(dir string) (*ClusterTLS, error) {
	if dir == "" {
		return nil, nil
	}
	// Stat before the read: the boot pass's mark (tls_reload.go).
	bootMark, markErr := (&ClusterTLS{certPath: filepath.Join(dir, tlsNodeCertFile), keyPath: filepath.Join(dir, tlsNodeKeyFile),
		caPath: filepath.Join(dir, tlsCAFile)}).filesMark()
	caBytes, err := os.ReadFile(filepath.Join(dir, tlsCAFile))
	if err != nil {
		return nil, fmt.Errorf("cluster tls: read ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("cluster tls: ca.crt did not contain any PEM certificates")
	}
	certPath := filepath.Join(dir, tlsNodeCertFile)
	keyPath := filepath.Join(dir, tlsNodeKeyFile)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("cluster tls: load node keypair: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("cluster tls: load node keypair: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("cluster tls: load node keypair: %w", err)
	}
	nodeID, leafExpiry, err := validateClusterNodeCertificate(&cert, pool)
	if err != nil {
		return nil, err
	}
	caExpiry, err := earliestPEMCertificateExpiry(caBytes)
	if err != nil {
		return nil, fmt.Errorf("cluster tls: parse CA certificate: %w", err)
	}
	recordClusterTLSExpiry(leafExpiry, caExpiry)
	loaded := &ClusterTLS{
		caPool: pool, caPEM: caBytes, nodeCert: cert, nodeID: nodeID,
		certPath: certPath, keyPath: keyPath, caPath: filepath.Join(dir, tlsCAFile),
	}
	loaded.current.Store(&loaded.nodeCert)
	loaded.ourPools.Store(pool, struct{}{})
	// The boot read is the first pass: the next handshake reads the files
	// again only if they changed since the stat taken before the read
	// (bootMark), so a change during the read is never missed. ca.crt's
	// CAs are parsed now so a later pass can compare; one that does not
	// parse as CAs only stops reloads of ca.crt (the boot pool stays), as
	// before this.
	if markErr == nil {
		if cas, err := parseCAs(caBytes); err == nil {
			loaded.live.Store(&liveTLS{pool: pool, pem: caBytes, cas: cas, cert: &loaded.nodeCert, pairSum: pairSum(certPEM, keyPEM), mark: bootMark})
		} else {
			loaded.caPath = ""
		}
	}
	return loaded, nil
}

func validateClusterNodeCertificate(cert *tls.Certificate, pool *x509.CertPool) (string, time.Time, error) {
	nodeID, notAfter, _, err := verifyClusterNodeCertificate(cert, pool)
	return nodeID, notAfter, err
}

// verifyClusterNodeCertificate is validateClusterNodeCertificate that also
// returns the certificate's verified chains, which the role pins check.
func verifyClusterNodeCertificate(cert *tls.Certificate, pool *x509.CertPool) (string, time.Time, [][]*x509.Certificate, error) {
	leaf, err := leafCertificate(cert)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	intermediates := x509.NewCertPool()
	for _, raw := range cert.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(raw)
		if err != nil {
			return "", time.Time{}, nil, fmt.Errorf("cluster tls: parse node certificate chain: %w", err)
		}
		intermediates.AddCert(intermediate)
	}
	verify := func(usage x509.ExtKeyUsage) ([][]*x509.Certificate, error) {
		return leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: intermediates,
			DNSName:       clusterServerName,
			CurrentTime:   time.Now(),
			KeyUsages:     []x509.ExtKeyUsage{usage},
		})
	}
	chains, err := verify(x509.ExtKeyUsageServerAuth)
	if err != nil {
		return "", time.Time{}, nil, fmt.Errorf("cluster tls: verify node certificate for server authentication: %w", err)
	}
	if _, err := verify(x509.ExtKeyUsageClientAuth); err != nil {
		return "", time.Time{}, nil, fmt.Errorf("cluster tls: verify node certificate for client authentication: %w", err)
	}
	nodeID := ExtractPeerNodeID(leaf)
	if nodeID == "" {
		return "", time.Time{}, nil, errors.New("cluster tls: node certificate requires a node:<id> SAN")
	}
	return nodeID, leaf.NotAfter, chains, nil
}

func earliestPEMCertificateExpiry(raw []byte) (time.Time, error) {
	var earliest time.Time
	for len(raw) > 0 {
		block, rest := pem.Decode(raw)
		raw = rest
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, err
		}
		if earliest.IsZero() || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
		}
	}
	if earliest.IsZero() {
		return time.Time{}, errors.New("no PEM certificates")
	}
	return earliest, nil
}

func leafCertificate(cert *tls.Certificate) (*x509.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("cluster tls: empty certificate")
	}
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	return x509.ParseCertificate(cert.Certificate[0])
}

// certRoleSANprefix is the URI SAN an external-CA certificate carries for
// its node's role (aerolvm-role:<role>, plan §15.2.1). The operator asks
// for it; the bank's issuer signs it.
const certRoleSANprefix = "aerolvm-role:"

// ExtractCertRoles returns every role a certificate's URI SANs name. A
// join by certificate takes exactly one.
func ExtractCertRoles(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	var out []string
	for _, uri := range cert.URIs {
		if uri == nil {
			continue
		}
		s := uri.String()
		if uri.Opaque != "" {
			s = uri.Scheme + ":" + uri.Opaque
		}
		if role, ok := strings.CutPrefix(strings.TrimSpace(s), certRoleSANprefix); ok && strings.TrimSpace(role) != "" {
			out = append(out, strings.TrimSpace(role))
		}
	}
	return out
}

// ExtractPeerNodeID returns the node-bound identity from a peer certificate.
// Only DNS/URI SAN `node:<id>` is authoritative; common-name and shared-SAN
// fallbacks are intentionally unsupported.
func ExtractPeerNodeID(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, name := range cert.DNSNames {
		if id := parseNodeIDSAN(name); id != "" {
			return id
		}
	}
	for _, uri := range cert.URIs {
		if uri == nil {
			continue
		}
		if id := parseNodeIDSAN(uri.String()); id != "" {
			return id
		}
		if id := parseNodeIDSAN(uri.Opaque); id != "" {
			return id
		}
		if id := parseNodeIDSAN(strings.TrimPrefix(uri.Path, "/")); id != "" {
			return id
		}
	}
	return ""
}

func parseNodeIDSAN(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, nodeIDSANprefix) {
		return ""
	}
	id := strings.TrimSpace(strings.TrimPrefix(s, nodeIDSANprefix))
	if id == "" || id == clusterServerName {
		return ""
	}
	return id
}

// VerifyPeerNodeID reports whether expected matches the peer cert's node-bound
// identity. Empty expected is a no-op (returns true). Used by withInternalMTLS
// when the caller supplies an expected peer id.
func VerifyPeerNodeID(cert *x509.Certificate, expected string) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return true
	}
	got := ExtractPeerNodeID(cert)
	return got != "" && got == expected
}

// serverConfig builds the *tls.Config used by both the raft TLS StreamLayer
// and the cluster-internal HTTPS listener. mTLS is mandatory: a peer that
// can't present a cert chained to the cluster CA is refused at the handshake,
// before any application-layer auth (PAT) is consulted. This is the property
// that closes the "internal apply rides over HTTP with only a shared bearer
// token" gap — possession of the PAT is no longer sufficient to forge an
// internal apply.
func (t *ClusterTLS) serverConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return t.certificateForHandshake()
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  t.roots(),
		MinVersion: tls.VersionTLS12,
		// With role pins, no session tickets: a resumed session would carry
		// the chains checked when it began. Go runs VerifyConnection on a
		// resumption too, so the pins would still apply, but this way every
		// connection shows its chain afresh. Our clients keep no session
		// cache, so nothing is lost.
		SessionTicketsDisabled: t.pinned(),
		// Apply to both HTTP and Raft listeners: a CA-valid generic client
		// certificate is not a node credential. Higher HTTP layers additionally
		// bind this identity to live membership in enterprise mode.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || ExtractPeerNodeID(cs.PeerCertificates[0]) == "" {
				return errors.New("cluster tls: peer certificate requires a node:<id> SAN")
			}
			if t.pinned() {
				return t.checkPeerChains(cs.VerifiedChains)
			}
			return nil
		},
	}
}

// clientConfig builds the *tls.Config used when this node dials another peer
// for raft replication or a leader-forwarded apply. The client cert is the
// same node cert (mTLS is symmetric in cluster-internal traffic), and the
// peer's cert must chain to the cluster CA — public CAs are never trusted on
// these channels.
func (t *ClusterTLS) clientConfig() *tls.Config {
	cfg := &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return t.certificateForHandshake()
		},
		RootCAs:    t.roots(),
		MinVersion: tls.VersionTLS12,
		// Decouple cert verification from network address: every node cert
		// carries the same fixed SAN (clusterServerName), so dialing by IP or
		// hostname both verify against that one name. Per-peer node:<id>
		// binding is added by ClientForPeer when dialing a known member.
		ServerName: clusterServerName,
	}
	if t.pinned() {
		// The dialed node's role must come from a CA its pins allow: a
		// gateway never forwards to a worker Aerol's sub-CA signed.
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return t.checkPeerChains(cs.VerifiedChains)
		}
	}
	return cfg
}

// certificateForHandshake reloads an atomically replaced node.crt/node.key
// (and ca.crt, tls_reload.go) on the next TLS handshake. Existing
// connections drain naturally; malformed, expired, wrong-usage, or
// wrong-node replacements fail closed.
func (t *ClusterTLS) certificateForHandshake() (*tls.Certificate, error) {
	if t == nil {
		return nil, errors.New("cluster tls: unavailable")
	}
	if t.certPath == "" || t.keyPath == "" {
		return &t.nodeCert, nil
	}
	return t.reload()
}

// lastGoodCertificate keeps new handshakes available while an operator is in
// the unavoidable two-rename window of node.crt/node.key replacement. Invalid
// material is never served; the last fully validated pair remains active and
// the failure counter makes a stuck rotation alertable.
func (t *ClusterTLS) lastGoodCertificate(reloadErr error) (*tls.Certificate, error) {
	clusterTLSReloadFailures.Add(1)
	if current := t.current.Load(); current != nil {
		return current, nil
	}
	return nil, reloadErr
}

// ClientForPeer returns an HTTP client that verifies the dialed peer presents
// DNS SAN node:<expectedNodeID> (in addition to the shared clusterServerName
// hostname check).
// Empty expected or a non-TLS base is a no-op.
func ClientForPeer(base *http.Client, expectedNodeID string) *http.Client {
	expectedNodeID = strings.TrimSpace(expectedNodeID)
	if base == nil || expectedNodeID == "" {
		return base
	}
	tr, ok := base.Transport.(*http.Transport)
	if !ok || tr == nil || tr.TLSClientConfig == nil {
		return base
	}
	tlsCfg := tr.TLSClientConfig.Clone()
	parent := tlsCfg.VerifyPeerCertificate
	want := expectedNodeID
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if parent != nil {
			if err := parent(rawCerts, verifiedChains); err != nil {
				return err
			}
		}
		if len(rawCerts) == 0 {
			return fmt.Errorf("cluster tls: missing peer certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("cluster tls: parse peer certificate: %w", err)
		}
		if VerifyPeerNodeID(cert, want) {
			return nil
		}
		return fmt.Errorf("cluster tls: peer node id mismatch: want node:%s", want)
	}
	return &http.Client{
		Transport:     peerTransport(tr, tlsCfg),
		CheckRedirect: base.CheckRedirect,
		Jar:           base.Jar,
		Timeout:       base.Timeout,
	}
}

// peerTransport is tr cloned with cfg as its TLS config. Every clone of a
// peer transport goes through here: a tracked transport (role pins) dials
// TLS itself with its own config, so a clone that kept the copied dial
// would dial with tr's config and skip cfg's checks (4h review F1).
func peerTransport(tr *http.Transport, cfg *tls.Config) *http.Transport {
	cloned := tr.Clone()
	cloned.TLSClientConfig = cfg
	if tr.DialTLSContext != nil {
		trackClone(tr, cloned)
	}
	return cloned
}
