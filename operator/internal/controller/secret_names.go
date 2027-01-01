package controller

import (
	"slices"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// OperatorSecrets are the names of every Secret the operator makes for a
// cluster, in its namespace or in the worker namespace: one entry for
// each name function. A field of the spec that names a Secret you bring
// must name none of them. If it does, the operator overwrites what the
// nodes read, or the nodes read one of the operator's credentials as a
// key ring or a Vault token (checkDataRing; #2781 was the -data-ring
// name, #2788 the rest).
//
// TestOperatorSecretsNamesEveryOne reads this package's exported
// XxxSecret(cluster string) string functions, and enrollwire's, and fails
// when one is not called here: a new Secret joins this list when it is
// made.
//
// A node's own Secrets (JoinSecret, NodeCert) are not here: a managed
// cell's gateways and workers take random names, so theirs cannot be
// named ahead, and a pattern would refuse names a cell may already use.
func OperatorSecrets(cluster string) []string {
	return []string{
		GossipSecret(cluster),
		DataRingSecret(cluster),
		NodeDataRingSecret(cluster),
		NodeKeyStoreSecret(cluster),
		CredentialCopySecret(cluster),
		EnrollmentCredentialSecret(cluster),
		OrchestratorSubCASecret(cluster),
		SubCAEnrollmentSecret(cluster),
		SubCAKeySecret(cluster),
		SubCARenewalSecret(cluster),
		enrollwire.SubCAIssueSecret(cluster),
		OperatorTokenSecret(cluster),
		AdminSecret(cluster),
		EdgeACMEDNSAccountSecret(cluster),
		NextACMEDNSLoginSecret(cluster),
	}
}

// operatorSecret reports whether name is one of the Secrets the operator
// makes for cluster.
func operatorSecret(cluster, name string) bool {
	return slices.Contains(OperatorSecrets(cluster), name)
}
