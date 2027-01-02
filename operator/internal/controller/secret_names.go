package controller

import (
	"fmt"
	"slices"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// OperatorSecrets are the names of every Secret the operator makes for a
// cluster, in its namespace or in the worker namespace: one entry for
// each name function. A field of the spec that names a Secret you bring
// must name none of them. If it does, the operator overwrites what the
// nodes read, or the nodes read one of the operator's credentials as a
// key ring or a Vault token (#2781 was the -data-ring name, #2788 the
// rest).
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
		SettingsKeySecret(cluster),
	}
}

// reservedSecrets are every Secret the operator writes for c: its
// per-cluster Secrets, and the acme-dns login from the enrollment, which
// goes to the Secret the annotation names or, with none, to
// DefaultACMEDNSLoginSecret (storeEnrollment). TestOperatorSecretsNamesEveryOne
// also checks that each exported const XxxSecret name is here.
func reservedSecrets(c *v1.AerolCluster) []string {
	out := append(OperatorSecrets(c.Name), DefaultACMEDNSLoginSecret)
	if name := c.Annotations[AnnotationEdgeACMEDNSLogin]; name != "" && !slices.Contains(out, name) {
		out = append(out, name)
	}
	return out
}

// dataRingSecretNames are the Secrets a dataRing names: the wrapped ring,
// the key store's settings, and for Vault its token and its CA.
func dataRingSecretNames(d *v1.DataRingSpec) []string {
	names := []string{d.WrappedKeySecret.Name, d.KeyStoreSecret.Name}
	if d.VaultTokenSecret != nil {
		names = append(names, d.VaultTokenSecret.Name)
	}
	if d.VaultCASecret != nil {
		names = append(names, d.VaultCASecret.Name)
	}
	return names
}

// refuseReservedRing says why c's dataRing names a Secret the operator
// writes (reservedSecrets), or "". checkDataRing always refuses the four
// the operator has refused from the start; this one holds the rest, and
// the reconciler asks it only while the cell has no nodes, like
// RefuseLongNames: a cell that started with such a name before this check
// is never set Refused by an upgrade (#2788 review).
func refuseReservedRing(c *v1.AerolCluster) string {
	r := remoteOrchestrator(c)
	if r == nil || r.DataRing == nil {
		return ""
	}
	reserved := reservedSecrets(c)
	for _, name := range dataRingSecretNames(r.DataRing) {
		if slices.Contains(reserved, name) {
			return fmt.Sprintf("orchestrator.remote.dataRing names %s, a Secret the operator makes: use another name", name)
		}
	}
	return ""
}
