package controller

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/aerol-ai/microvm/pkg/restorewire"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A new cell from its server 0's backup (servers.restoreFrom; plan Phase 7
// item 6, design N3):
//
//	operator's checks ─► claim ─► restore pod: sandboxd restore --bootstrap
//	  ─► server 0's certificate Secret (external CA) ─► server 0's pod
//	  ─► it leads alone with the backup's records ─► Bootstrapped, Restored
//
// Every check that can refuse runs before anything is written: the
// operator's own here (refuseRestore, checkRestoreInputs), then the
// command's, which writes nothing when it refuses. A refusal ends the
// restore (RestorePhaseFailed): the fix is in the input, and a new
// AerolCluster takes it.

const (
	// CondRestore says how servers.restoreFrom goes: Unknown while it
	// runs, True once server 0 leads with the backup's records, and False
	// when it failed or is ignored, with the cause as the reason: a
	// refusal code of `sandboxd restore --bootstrap` (restoreRefusals), or
	// one of the operator's own (the Reason* constants below).
	CondRestore = "Restore"

	// The operator's own reasons on CondRestore.
	ReasonRestoring       = "Restoring"
	ReasonWaitingForInput = "WaitingForInput"
	ReasonNodeCertInvalid = "NodeCertInvalid"
	// ReasonUnknownRefusal is a refusal code this operator does not know
	// (a newer sandboxd): the message carries the code as it came.
	ReasonUnknownRefusal = "UnknownRefusal"

	// Event reasons. One fixed reason per kind of event: a support bundle
	// copies only the reasons it lists (cmd/aerolvm supportEventReasons),
	// and the code is in the message and on CondRestore.
	eventRestoreStarted          = "RestoreStarted"
	eventRestoreRefused          = "RestoreRefused"
	eventRestoreClusterID        = "RestoreClusterIDMismatch"
	eventRestored                = "Restored"
	eventRestoreOldServerDeleted = "RestoreOldServerDeleted"

	// ReasonOldServerNotDeleted: an old server's record is not deleted yet.
	ReasonOldServerNotDeleted = "OldServerNotDeleted"

	// The runbook's sections.
	runbookBootstrap = "Start a New Cell From Server 0's Backup"
	runbookStartOver = "Start over with another backup"
	runbookLogVolume = "A Raft log on its own volume"
)

// restoreHelp is what one refusal code means in this cell's terms, and the
// runbook section that has its fix.
type restoreHelp struct{ fix, section string }

// restoreRefusals are the refusal codes of `sandboxd restore --bootstrap`
// (pkg/restorewire), each with what to do on Kubernetes. Every code has
// one (TestRestoreRefusalsCoverEveryCode).
var restoreRefusals = map[string]restoreHelp{
	restorewire.Checksum:        {"the backup file's SHA-256 is not restoreFrom.sha256: a damaged copy or another file. Copy the backup into the volume again, or make a new AerolCluster with the right restoreFrom", runbookBootstrap},
	restorewire.TargetNotEmpty:  {"server 0's data disk already holds a node, and a restore needs an empty one. Delete the AerolCluster and server 0's claims, then make it again", runbookBootstrap},
	restorewire.BadArchive:      {"the file is not a usable backup of a server. Take a new backup of server 0", runbookBootstrap},
	restorewire.NoClusterID:     {"the backup does not name its cluster: an older sandboxd took it. Take a new backup with this release", runbookBootstrap},
	restorewire.ClusterID:       {"the backup is of another cluster than restoreFrom.clusterID. Use this cell's backup", runbookBootstrap},
	restorewire.NodeID:          {"the backup is not of this cell's server 0. Use server 0's backup, in an AerolCluster with the old cell's name", runbookBootstrap},
	restorewire.NotAServer:      {"the backup is of a gateway or a worker, which hold no Raft log. Use server 0's backup", runbookBootstrap},
	restorewire.BackupTooNew:    {"a newer release took the backup. Set spec.version to that release or a later one", runbookBootstrap},
	restorewire.NoNodeTLS:       {"the backup holds no node certificate, and restoreFrom.nodeCertSecret gave the restore none to check. Make that Secret with ca.crt, tls.crt and tls.key", runbookBootstrap},
	restorewire.NodeTLSMismatch: {"restoreFrom.nodeCertSecret is not the certificate and key in the backup's node-tls/ or, for a backup with none (a scheduled backup), not server 0's certificate from the cell's CA on its key. Make that Secret from this backup, or from server 0's certificate Secret in the old cell", runbookBootstrap},
	restorewire.Layout:          {"the backup's node kept its database or Raft folder where a server pod does not: a machine cell's backup. Restore it on a machine", runbookBootstrap},
	restorewire.WALDirUnusable:  {"server 0's Raft log volume is not where the restore pod looks for it", runbookLogVolume},
	restorewire.WALDirNotEmpty:  {"server 0's Raft log volume holds files this restore did not write. Delete the AerolCluster and server 0's claims, then make it again", runbookLogVolume},
	restorewire.ArchiveChanged:  {"a restore that did not finish on server 0's disk used another backup. Use that backup, or clear the half-done restore", runbookStartOver},
	restorewire.NoSpace:         {"server 0's data disk has no room for the restore's one copy of the backup file, or then for the files it restores. Delete the AerolCluster and server 0's claims, then make it again with a larger servers.storage.size", runbookBootstrap},
	// restoreCommand always passes --advertise, so this is a bug in the
	// restore pod's command, not in the person's input.
	restorewire.NoAdvertise: {"the restore pod gave sandboxd no --advertise, which this operator always passes: a bug. Report it with the pod's command (kubectl get pod -o yaml)", runbookBootstrap},
	// A run again gets the same answer from the same file system, so this
	// stops the restore instead of a new pod every 30 s.
	restorewire.CopyNotPrivate: {"server 0's data disk does not keep POSIX owners and modes (NFS with root squash, an EFS access point, SMB), so the restore cannot keep its copy of the backup file private there. Delete the AerolCluster and server 0's claims, then make it again with a block storage class for servers.storage", runbookBootstrap},
	// The restore pod is given no key, so an encrypted backup (#2667) is
	// opened before it reaches the volume.
	restorewire.NoBackupKey: {"the backup is encrypted, and the restore pod has no key that opens it. Open it first with a recipient's key and the SHA-256 the backup job recorded (aerolvm backup decrypt --sha256 <status.backup.lastSuccess.sha256>: it refuses any other file), copy the plain file into the volume, and set restoreFrom.sha256 to the plain file's SHA-256 (decrypt writes it to <output>.sha256)", runbookBootstrap},
}

// maxRefusalWhy caps what the operator copies from the restore pod's
// output into the status.
const maxRefusalWhy = 1024

// restoreRefusal reads how the restore command ended, from its exit status
// and the end of its output (the pod's termination message). A refusal,
// exit status 3 with the refusal line, ends the restore: it gives the
// reason and message CondRestore shows. Anything else is not a refusal.
func restoreRefusal(exit int32, out string) (reason, msg string, refused bool) {
	code, why, ok := restorewire.ParseRefusal(out)
	if exit != restorewire.ExitRefused || !ok {
		return "", "", false
	}
	why = clip(why, maxRefusalWhy)
	if h, ok := restoreRefusals[code]; ok {
		return code, fmt.Sprintf("%s (sandboxd: %s). %s", h.fix, why, runbook(h.section)), true
	}
	// Shown as it came: a newer sandboxd's code is still a refusal, and
	// its own words say why.
	return ReasonUnknownRefusal, fmt.Sprintf("sandboxd refused the restore with code %s, which this operator does not know (sandboxd: %s). %s", code, why, runbook(runbookBootstrap)), true
}

func runbook(section string) string {
	return fmt.Sprintf("Runbook: setup/runbooks/backup-restore.md, %q", section)
}

// clip keeps the first n bytes of s, at a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

var restoreSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// refuseRestore names what is wrong with restoreFrom on its own, as
// refuseSpec does for the rest of the spec. The CRD checks most of it;
// this holds where the CRD's checks did not run (an older CRD).
func refuseRestore(c *v1.AerolCluster) string {
	rf := c.Spec.Servers.RestoreFrom
	if rf == nil {
		return ""
	}
	if remoteOrchestrator(c) != nil {
		return "servers.restoreFrom: a remote cell's servers run elsewhere; restore them there"
	}
	if c.Status.Restore == nil && meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) {
		// The CRD refuses the field on an AerolCluster that exists; this is
		// where its rule did not run. Restoring under a running cell would
		// lay old records over its servers.
		return "servers.restoreFrom: this cell had started before the field was set. A restore makes a new AerolCluster"
	}
	if st := c.Status.Restore; st != nil && st.ID != rf.ID {
		return fmt.Sprintf("servers.restoreFrom.id is %s, but restore %s ran here. A new restore makes a new AerolCluster", rf.ID, st.ID)
	}
	if !filepath.IsLocal(rf.File) || path.Clean(rf.File) != rf.File {
		return fmt.Sprintf("servers.restoreFrom.file %q must be a plain path inside the volume: relative, with no \"..\" or \".\" parts", rf.File)
	}
	if !restoreSHA256.MatchString(rf.SHA256) {
		return "servers.restoreFrom.sha256 must be the file's SHA-256, 64 hex characters"
	}
	if !pinPattern.MatchString(rf.ClusterID) {
		return "servers.restoreFrom.clusterID must be sha256: and 64 lower-case hex digits, the cell's cluster ID"
	}
	switch {
	case externalCA(c) && rf.NodeCertSecret == "":
		return "servers.restoreFrom.nodeCertSecret is required with security.externalCA: the restored cell knows server 0 only by the key in the backup"
	case !externalCA(c) && rf.NodeCertSecret != "":
		return "servers.restoreFrom.nodeCertSecret is only for security.externalCA: without it, server 0's key is in the backup"
	}
	vol, err := rf.VolumeSource()
	if err != nil {
		// The CRD keeps no schema for it, so any object is stored; the
		// restore pod could not take this one (#2833).
		return fmt.Sprintf("servers.restoreFrom.volume is not a volume source a pod takes: %v", err)
	}
	if n := volumeSources(vol); n != 1 {
		return fmt.Sprintf("servers.restoreFrom.volume names %d volume sources; name one", n)
	}
	return ""
}

// volumeSources counts the sources a volume names: a pod takes exactly one.
func volumeSources(v corev1.VolumeSource) int {
	raw, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return 0
	}
	return len(fields)
}

// reconcileRestore runs the restore from servers.restoreFrom up to server
// 0's pod. It says whether the pass stops here: no server is made while
// the restore has not filled server 0's disk, and none ever after it
// failed. Past that, restoreHolds keeps the other servers waiting.
func (r *ClusterReconciler) reconcileRestore(ctx context.Context, c *v1.AerolCluster) (stop bool, err error) {
	rf := c.Spec.Servers.RestoreFrom
	if rf == nil {
		return false, nil
	}
	st := c.Status.Restore
	if st == nil {
		reason, why, err := r.checkRestoreInputs(ctx, c)
		switch {
		case err != nil:
			return true, err
		case reason == ReasonWaitingForInput:
			r.setCondition(c, CondRestore, metav1.ConditionUnknown, reason, why)
			return true, nil
		case reason != "":
			r.failRestore(c, reason, why)
			return true, nil
		}
		now := metav1.NewTime(r.now())
		c.Status.Restore = &v1.RestoreStatus{ID: rf.ID, Phase: v1.RestorePhaseRestoring, StartedAt: &now}
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, "restoring server 0 from "+rf.File)
		r.event(c, corev1.EventTypeNormal, eventRestoreStarted, fmt.Sprintf("restore %s: server 0 from %s", rf.ID, rf.File))
		return true, nil
	}
	switch st.Phase {
	case v1.RestorePhaseFailed:
		return true, nil
	case v1.RestorePhaseRestoring:
		return true, r.runRestorePod(ctx, c)
	case v1.RestorePhaseSecretWritten:
		ok, err := r.finishRestorePod(ctx, c)
		return !ok, err
	}
	return false, nil
}

// restoreHolds says the servers past server 0 wait: until server 0 leads
// with the backup's records, then until the old servers' records are
// deleted (G1). A new server may take an old one's ID, so it is made only
// after that ID's record is gone.
func restoreHolds(c *v1.AerolCluster) bool {
	st := c.Status.Restore
	if c.Spec.Servers.RestoreFrom == nil || st == nil {
		return false
	}
	switch st.Phase {
	case v1.RestorePhaseSecretWritten, v1.RestorePhaseRestored:
		return true
	case v1.RestorePhaseGrowing:
		return !oldServersGone(st)
	}
	return false
}

func oldServersGone(st *v1.RestoreStatus) bool {
	for _, id := range st.OldServers {
		if !slices.Contains(st.Deleted, id) {
			return false
		}
	}
	return true
}

// restoredBootstrap is how Bootstrapped reads when server 0 first leads:
// from the backup's records after a restore. It moves the restore on.
func (r *ClusterReconciler) restoredBootstrap(c *v1.AerolCluster) (reason, msg string) {
	server0 := ServerName(c.Name, 0)
	st := c.Status.Restore
	if c.Spec.Servers.RestoreFrom == nil || st == nil || st.Phase != v1.RestorePhaseSecretWritten {
		return "FirstServerUp", server0 + " started the cluster"
	}
	st.Phase = v1.RestorePhaseRestored
	rf := c.Spec.Servers.RestoreFrom
	msg = fmt.Sprintf("%s leads with the records of backup %s, sha256 %s (restore %s)", server0, rf.File, strings.ToLower(rf.SHA256), st.ID)
	r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, msg+"; the other servers come next")
	return eventRestored, msg
}

// restoreOldServers deletes the records of the backup's other servers
// (G1), then says when the cell is whole. The list is read from the cell
// once, when server 0 first leads and no other server is made yet, so a
// server made after the restore is never on it. A record whose node is
// alive is not deleted: an old server that answers means the old cell
// still runs, which the person must stop first.
//
// Reconcile calls this after ensureServers, which reads the stored status
// (restoreHolds). So a new server that takes an old ID is made only after
// a stored `deleted` holds that ID: if the status write after a delete is
// lost, the next pass deletes again before any new server exists, and
// finds the old record or nothing.
func (r *ClusterReconciler) restoreOldServers(ctx context.Context, c *v1.AerolCluster, api AerolAPI, nodes []v1.AerolNode, members []aerolapi.Node, merr error) {
	st := c.Status.Restore
	if c.Spec.Servers.RestoreFrom == nil || st == nil {
		return
	}
	server0 := ServerName(c.Name, 0)
	switch st.Phase {
	case v1.RestorePhaseRestored:
		if merr != nil {
			return
		}
		old := []string{}
		for _, m := range members {
			if m.Role == v1.RoleServer && m.NodeID != server0 {
				old = append(old, m.NodeID)
			}
		}
		slices.Sort(old)
		// Saved before the first delete: this pass's status write.
		st.OldServers, st.Phase = old, v1.RestorePhaseGrowing
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, fmt.Sprintf("the backup names %d other servers; their records go before the new servers come", len(old)))
		return
	case v1.RestorePhaseGrowing:
	default:
		return
	}
	alive := map[string]bool{}
	for _, m := range members {
		alive[m.NodeID] = m.Alive
	}
	for _, id := range st.OldServers {
		if slices.Contains(st.Deleted, id) {
			continue
		}
		if merr != nil {
			return
		}
		if alive[id] {
			r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonOldServerNotDeleted,
				fmt.Sprintf("old server %s answers: the old cell still runs. Stop it; its record is deleted then. %s", id, runbook(runbookBootstrap)))
			return
		}
		if err := api.DeleteNode(ctx, id, true); err != nil {
			r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonOldServerNotDeleted, fmt.Sprintf("deleting old server %s's record: %v", id, err))
			return
		}
		st.Deleted = append(st.Deleted, id)
		r.event(c, corev1.EventTypeNormal, eventRestoreOldServerDeleted, fmt.Sprintf("restore %s: deleted old server %s's record", st.ID, id))
	}
	serving := 0
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleServer && n.Status.State == v1.StateServing {
			serving++
		}
	}
	if serving < int(c.Spec.Servers.Count) {
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, fmt.Sprintf("%d of %d servers serve", serving, c.Spec.Servers.Count))
		return
	}
	now := metav1.NewTime(r.now())
	st.Phase, st.FinishedAt = v1.RestorePhaseDone, &now
	r.setCondition(c, CondRestore, metav1.ConditionTrue, eventRestored, fmt.Sprintf("restore %s is done: %d servers serve", st.ID, serving))
}

// failRestore ends the restore: nothing was written, and it does not run
// again. A cluster ID that is not this cell's has an event of its own: it
// is the one refusal that may mean another customer's backup.
func (r *ClusterReconciler) failRestore(c *v1.AerolCluster, reason, msg string) {
	restoreFailed(c, r.now(), reason, msg)
	event := eventRestoreRefused
	if reason == restorewire.ClusterID {
		event = eventRestoreClusterID
	}
	r.event(c, corev1.EventTypeWarning, event, reason+": "+msg)
}

// restoreFailed writes the end of a failed restore into c's status. The
// node controller fails a restore too (restoreCAHolds), so the status
// write and the event are the caller's.
func restoreFailed(c *v1.AerolCluster, at time.Time, reason, msg string) {
	now := metav1.NewTime(at)
	st := c.Status.Restore
	if st == nil {
		st = &v1.RestoreStatus{ID: c.Spec.Servers.RestoreFrom.ID}
		c.Status.Restore = st
	}
	st.Phase, st.Reason, st.Message, st.FinishedAt = v1.RestorePhaseFailed, reason, msg, &now
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type: CondRestore, Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: c.Generation,
	})
}

// restoreCAHolds is the node controller's check of a server's signed
// certificate Secret s while a restore runs: the first CA in its ca.crt
// must be the backup's (restoreFrom.clusterID). The issuer writes that
// ca.crt, and the server trusts it as the cell's root. An issuer that
// signs with another CA (one swapped, or re-signing server 0's
// certificate before its first start) would start the restored cell
// under another cluster ID, and the backup's records bound to the old
// one would stop checking. So the pod is held, and the restore fails
// once, with ClusterIDMismatch and its event. It says why the pod waits,
// "" when it may be made.
//
// The check holds until the restore is Done, Failed included: a failed
// restore makes no new server, and its servers' pods are not made on the
// wrong CA either. The status write is a patch on the resourceVersion
// read, so a write of the cluster controller's in between is never lost:
// the patch fails, and the next pass reads again.
func (r *NodeReconciler) restoreCAHolds(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, s *corev1.Secret) (string, error) {
	rf, st := c.Spec.Servers.RestoreFrom, c.Status.Restore
	if rf == nil || n.Spec.Role != v1.RoleServer || (st != nil && st.Phase == v1.RestorePhaseDone) {
		return "", nil
	}
	got := "none"
	if roots := certsOf(s.Data["ca.crt"]); len(roots) > 0 {
		got = caHash(roots[0])
	}
	if got == rf.ClusterID {
		return "", nil
	}
	msg := fmt.Sprintf("the issuer signed %s's certificate (Secret %s) with a CA of cluster %s, not the backup's restoreFrom.clusterID %s: %s would start the restored cell under another cluster ID. Point the issuer at the backup's CA. %s",
		n.Name, s.Name, got, rf.ClusterID, n.Name, runbook(runbookBootstrap))
	if st == nil || st.Phase != v1.RestorePhaseFailed {
		patch := client.MergeFromWithOptions(c.DeepCopy(), client.MergeFromWithOptimisticLock{})
		restoreFailed(c, r.now(), restorewire.ClusterID, msg)
		if err := r.Status().Patch(ctx, c, patch); err != nil {
			return "", err
		}
		if r.Recorder != nil {
			r.Recorder.Event(c, corev1.EventTypeWarning, eventRestoreClusterID, restorewire.ClusterID+": "+msg)
		}
	}
	return "held by the restore: " + msg, nil
}

// checkRestoreInputs is the operator's own check of what the restore
// writes besides the disk (G2): with an external CA, server 0's
// certificate Secret, which it writes after the restore from
// restoreFrom.nodeCertSecret. That Secret's CA must be the cell's
// (restoreFrom.clusterID), and its certificate server 0's, signed by that
// CA, on its key. A Secret not made yet is waited for. The restore command
// then checks the same files against the backup's own, or, for a backup
// with none (a scheduled one), the same way on their own (NodeTLSMismatch).
// No key byte reaches a message.
func (r *ClusterReconciler) checkRestoreInputs(ctx context.Context, c *v1.AerolCluster) (reason, why string, err error) {
	rf := c.Spec.Servers.RestoreFrom
	if !externalCA(c) {
		return "", "", nil
	}
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: rf.NodeCertSecret}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return ReasonWaitingForInput, "waiting for Secret " + rf.NodeCertSecret + " (servers.restoreFrom.nodeCertSecret), server 0's certificate from the backup", nil
		}
		return "", "", err
	}
	for _, k := range []string{"ca.crt", "tls.crt", "tls.key"} {
		if len(s.Data[k]) == 0 {
			return ReasonNodeCertInvalid, fmt.Sprintf("Secret %s has no %s: make it from the backup's node-tls/ (ca.crt, node.crt as tls.crt, node.key as tls.key)", s.Name, k), nil
		}
	}
	roots := certsOf(s.Data["ca.crt"])
	if len(roots) == 0 {
		return ReasonNodeCertInvalid, "Secret " + s.Name + "'s ca.crt holds no certificate", nil
	}
	if got := caHash(roots[0]); got != rf.ClusterID {
		return restorewire.ClusterID, fmt.Sprintf("Secret %s's CA is of cluster %s, not restoreFrom.clusterID %s: another cell's certificate", s.Name, got, rf.ClusterID), nil
	}
	chain := certsOf(s.Data["tls.crt"])
	if len(chain) == 0 {
		return ReasonNodeCertInvalid, "Secret " + s.Name + "'s tls.crt holds no certificate", nil
	}
	leaf, server0 := chain[0], ServerName(c.Name, 0)
	if !isNodeCert(leaf, server0) {
		return ReasonNodeCertInvalid, fmt.Sprintf("Secret %s's certificate is not %s's (no URI node:%s)", s.Name, server0, server0), nil
	}
	if !chainsTo(leaf, roots[0], slices.Concat(chain[1:], roots[1:])) {
		return ReasonNodeCertInvalid, fmt.Sprintf("Secret %s's certificate is not signed by the CA first in its ca.crt", s.Name), nil
	}
	if !keyMatches(s.Data["tls.key"], leaf) {
		return ReasonNodeCertInvalid, fmt.Sprintf("Secret %s's tls.key is not the key of its certificate", s.Name), nil
	}
	// cert-manager keeps the key it finds only when the Certificate asks
	// for that kind (nodeCertificate: ECDSA P-256, rotationPolicy Never);
	// for another it signs nothing, and server 0 never gets a certificate.
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return ReasonNodeCertInvalid, fmt.Sprintf("Secret %s's key is not ECDSA P-256, the kind server 0's Certificate asks for", s.Name), nil
	}
	return "", "", nil
}

// certsOf is every certificate in a PEM bundle, in order.
func certsOf(raw []byte) []*x509.Certificate {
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
		if cert, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, cert)
		}
	}
}

// chainsTo says whether cert is signed by root, directly or through the
// CAs in between. Signatures only, not dates: a backup's certificate may
// have expired, and it still holds the key the restored cell knows for
// server 0; cert-manager signs that key again (rotationPolicy Never).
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

// isNodeCert says whether cert names node, as nodeCertificate asks for it.
func isNodeCert(cert *x509.Certificate, node string) bool {
	for _, u := range cert.URIs {
		if u.String() == "node:"+node {
			return true
		}
	}
	return false
}

// keyMatches says whether the PEM private key is cert's.
func keyMatches(raw []byte, cert *x509.Certificate) bool {
	pub, ok := publicKeyOf(raw)
	return ok && pub.Equal(cert.PublicKey)
}

// sameKey says whether two PEM private keys are one key, whatever the
// encoding of each (SEC 1, PKCS #1 or PKCS #8).
func sameKey(a, b []byte) bool {
	pa, ok := publicKeyOf(a)
	if !ok {
		return false
	}
	pb, ok := publicKeyOf(b)
	return ok && pa.Equal(pb)
}

// publicKeyOf is the public half of a PEM private key.
func publicKeyOf(raw []byte) (interface{ Equal(crypto.PublicKey) bool }, bool) {
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, false
	}
	var key any
	var err error
	switch {
	case strings.Contains(b.Type, "EC "):
		key, err = x509.ParseECPrivateKey(b.Bytes)
	case strings.Contains(b.Type, "RSA "):
		key, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	}
	if err != nil {
		return nil, false
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, false
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return pub, ok
}
