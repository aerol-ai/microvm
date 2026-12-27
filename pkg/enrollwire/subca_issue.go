package enrollwire

import "bytes"

// The cell's side of the sub-CA's first issue (microvm#2305). The operator
// of the cell's orchestrator (a control-only cell) makes the sub-CA's key
// in its CA Issuer's Secret, makes the CSR, runs CheckCSR on it, and
// publishes it in the Secret SubCAIssueSecret names, in the cell's
// namespace. The enrollment service reads it there and hands it out
// (CSRHandedOut). Once it has taken the sign-back (SignedSubCABack), it
// writes it into the same Secret (SubCAIssueData). The operator runs
// CheckSubCA on it against the CSR, checks that the certificate is on its
// key, and installs it beside the key.
//
//	operator ─► csr.pem                          ─► the service hands it out
//	service  ─► certificate.pem, chain.pem,      ─► the operator checks and
//	            data-plane-ca.pem                   installs the sub-CA
//
// One Secret, both ways, and only these four keys: the CSR and the
// sign-back are public, and the key never leaves the Issuer's Secret.

// SubCAIssueSecret is a cell's first-issue Secret, in the cell's namespace.
func SubCAIssueSecret(cluster string) string { return cluster + "-sub-ca-issue" }

const (
	// SubCAIssueLabel is on every first-issue Secret, with the value
	// "true", so one selector finds them in every cell's namespace.
	SubCAIssueLabel = "aerolvm.io/sub-ca-issue"
	// SubCAIssueCSRKey holds the PEM CSR. The operator writes it once.
	SubCAIssueCSRKey = "csr.pem"
	// SubCAIssueCertificateKey, SubCAIssueChainKey and
	// SubCAIssueDataPlaneCAKey hold a SignBack's three fields, as the
	// service took them. The service writes them.
	SubCAIssueCertificateKey = "certificate.pem"
	SubCAIssueChainKey       = "chain.pem"
	SubCAIssueDataPlaneCAKey = "data-plane-ca.pem"
)

// SubCAIssueData is the Secret data that carries back: the keys the
// service writes, to merge into the Secret.
func SubCAIssueData(back SignBack) map[string][]byte {
	return map[string][]byte{
		SubCAIssueCertificateKey: []byte(back.Certificate),
		SubCAIssueChainKey:       []byte(back.Chain),
		SubCAIssueDataPlaneCAKey: []byte(back.DataPlaneCA),
	}
}

// SubCAIssueSignBack reads the sign-back from a first-issue Secret's data.
// ok is false while it holds no certificate: nothing has come back yet.
func SubCAIssueSignBack(data map[string][]byte) (back SignBack, ok bool) {
	if len(bytes.TrimSpace(data[SubCAIssueCertificateKey])) == 0 {
		return SignBack{}, false
	}
	return SignBack{
		Certificate: string(data[SubCAIssueCertificateKey]),
		Chain:       string(data[SubCAIssueChainKey]),
		DataPlaneCA: string(data[SubCAIssueDataPlaneCAKey]),
	}, true
}
