package nodeops

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"path/filepath"
	"slices"
)

// checkNodeTLS is step 2's check of the --node-tls folder: the node's cert
// Secret, as the operator mounts it from restoreFrom.nodeCertSecret.
//
// A backup taken with --with-node-tls holds the node's own files under
// node-tls/, and the folder must be those files, byte for byte, so the
// Secret the operator writes next is this backup's.
//
// An online backup never holds node-tls/: the running server does not put
// its private key in an archive (internal/service OnlineBackup). Neither
// does a backup taken without --with-node-tls. Refusing those (NoNodeTLS,
// as before) left an external-CA cell no restore from its scheduled
// backups. So the folder is checked on its own: its first CA is the cell's
// (o.ClusterID), and its certificate is this node's, signed by that CA, on
// the key beside it, as the operator checks it before it writes anything
// (checkRestoreInputs). A folder with nothing to check is still NoNodeTLS:
// nothing would give the node a certificate.
//
// No byte of a key reaches a message.
func (o *BootstrapOptions) checkNodeTLS(idx *archiveIndex) error {
	if len(idx.nodeTLS) > 0 {
		if got := caHashPEM(idx.nodeTLS["ca.crt"]); got != o.ClusterID {
			return refuse(RefusedClusterID, "the backup's node-tls/ca.crt is of cluster %q, not %s", got, o.ClusterID)
		}
		for _, f := range nodeTLSFiles {
			want, err := readBounded(filepath.Join(o.NodeTLS, f), maxNodeTLSBytes)
			if err != nil {
				return refuse(RefusedNodeTLSMismatch, "the node certificate Secret has no readable %s: %v", f, err)
			}
			if !bytes.Equal(idx.nodeTLS[f], want) {
				return refuse(RefusedNodeTLSMismatch, "the node certificate Secret's %s is not the backup's node-tls/%s: make the Secret from this backup", f, f)
			}
		}
		return nil
	}
	given := map[string][]byte{}
	for _, f := range nodeTLSFiles {
		raw, err := readBounded(filepath.Join(o.NodeTLS, f), maxNodeTLSBytes)
		if err != nil {
			return refuse(RefusedNoNodeTLS, "the backup holds no node-tls/, and --node-tls has no readable %s (%v): nothing gives %s its certificate", f, err, o.NodeID)
		}
		given[f] = raw
	}
	if got := caHashPEM(given["ca.crt"]); got != o.ClusterID {
		return refuse(RefusedClusterID, "the node certificate Secret's ca.crt is of cluster %q, not %s: another cell's certificate", got, o.ClusterID)
	}
	pair, err := tls.X509KeyPair(given["node.crt"], given["node.key"])
	if err != nil {
		// tls.X509KeyPair names no key bytes in its errors, but its text
		// is not ours to promise: say what failed, not how.
		return refuse(RefusedNodeTLSMismatch, "the node certificate Secret's node.key is not the key of node.crt, or node.crt holds no certificate")
	}
	leaf, err := keyPairLeaf(pair)
	if err != nil || !namesNode(leaf, o.NodeID) {
		return refuse(RefusedNodeTLSMismatch, "the node certificate Secret's node.crt is not %s's (no node:%s name)", o.NodeID, o.NodeID)
	}
	roots := pemCerts(given["ca.crt"])
	var between []*x509.Certificate
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			between = append(between, c)
		}
	}
	if !chainsTo(leaf, roots[0], append(between, roots[1:]...)) {
		return refuse(RefusedNodeTLSMismatch, "the node certificate Secret's node.crt is not signed by the CA first in ca.crt")
	}
	return nil
}

// keyPairLeaf is pair's certificate. tls.X509KeyPair parses it to match
// it with the key, but keeps it in pair.Leaf only while GODEBUG
// x509keypairleaf is not 0, which an operator may set.
func keyPairLeaf(pair tls.Certificate) (*x509.Certificate, error) {
	if pair.Leaf != nil {
		return pair.Leaf, nil
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

// namesNode says whether cert names node by the URI node:<id>, as the
// operator's Certificate asks for it and checks it (isNodeCert). The
// whole name, not a prefix: node:cell-a-server-10 is not cell-a-server-1's.
// The common name does not count: the operator sets it, a forger can too.
func namesNode(cert *x509.Certificate, node string) bool {
	return slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == "node:"+node })
}

// pemCerts is every certificate in raw that parses, in order.
func pemCerts(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// chainsTo says whether cert is signed by root, directly or through the
// CAs in between. Signatures only, not dates, as the operator checks it
// (restore.go chainsTo): an issuer signs server 0's key again later. So
// an expired certificate from the cell's CA passes, as in the operator.
// Each link is found by its signature, never by its issuer's name: a
// forger can name any CA as the issuer of what it signs.
func chainsTo(cert, root *x509.Certificate, between []*x509.Certificate) bool {
	for range len(between) + 1 {
		if cert.CheckSignatureFrom(root) == nil {
			return true
		}
		next := slices.IndexFunc(between, func(ca *x509.Certificate) bool { return cert.CheckSignatureFrom(ca) == nil })
		if next < 0 {
			return false
		}
		cert = between[next]
	}
	return false
}
