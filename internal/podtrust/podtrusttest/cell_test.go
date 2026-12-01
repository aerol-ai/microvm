package podtrusttest

import (
	"crypto/x509"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/podtrust"
)

// The test cell's node certificates read the way the cluster's do: the
// cluster's own ExtractPeerNodeID and ExtractPeerRole name the same node and
// role, they verify for client use against the cell, and podtrust reads the
// same node.
func TestNodeCertificatesLookLikeTheClusters(t *testing.T) {
	c := NewCell(t)
	pair, _, _ := c.Node(t, "worker-0", "worker")
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := cluster.ExtractPeerNodeID(leaf); got != "worker-0" {
		t.Errorf("cluster reads node %q", got)
	}
	if got := cluster.ExtractPeerRole(leaf); got != "worker" {
		t.Errorf("cluster reads role %q", got)
	}
	if got := podtrust.NodeIDOf(leaf); got != "worker-0" {
		t.Errorf("podtrust reads node %q", got)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.Pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("not a client certificate of the cell: %v", err)
	}
	if pool, err := podtrust.LoadCAs(c.CertPEM); err != nil || pool == nil {
		t.Errorf("CertPEM = %v", err)
	}
}
