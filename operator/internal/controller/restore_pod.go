package controller

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The restore pod fills server 0's new disk; then server 0's own pod
// starts on it (restore.go has the whole order).

const (
	// AnnotationRestoreID, on server 0's data claim, names the restore that
	// made it. The restore takes only a claim it made: any other may hold
	// a node, and the operator never deletes a disk.
	AnnotationRestoreID = "aerolvm.io/restore-id"

	// restoreContainer runs `sandboxd restore --bootstrap`.
	restoreContainer = "restore"
	// componentRestore is the restore pod's component label: not
	// "server", so no server Service sends it traffic.
	componentRestore = "restore"
	// The restore pod's own volumes: the backup, and server 0's
	// certificate from restoreFrom.nodeCertSecret (external CA).
	restoreBackupVolume = "restore-backup"
	restoreBackupMount  = "/restore"
	restoreTLSVolume    = "restore-tls"
	restoreTLSMount     = "/restore-tls"

	// restoreRetryAfter is how long a failed restore pod that did not
	// refuse stays before a new one runs it again.
	restoreRetryAfter = 30 * time.Second

	// The operator's own reasons while the pod runs.
	ReasonClaimExists    = "ClaimExists"
	ReasonNodeCertExists = "NodeCertExists"
	ReasonRestorePodNot  = "RestorePodNotOurs"
	ReasonRestoreFailed  = "RestoreFailed"
	ReasonNoTemplate     = "NoServerTemplate"
	ReasonWaitingImages  = "WaitingForImages"

	eventRestorePodFailed = "RestorePodFailed"
)

// RestorePodName is the pod that runs restore id of cluster.
func RestorePodName(cluster, id string) string { return cluster + "-restore-" + id }

// restoreKeep are the agent's mounts the restore needs: the node's settings
// and state on the data claim, scratch space, and the Raft log claim.
var restoreKeep = map[string]bool{EtcVolume: true, StateVolume: true, "tmp": true, RaftLogVolume: true}

// restorePod is the pod that runs `sandboxd restore --bootstrap` for
// server 0 on its new claims. It is server 0's own pod as Stamp makes it in
// maintenance (the same image, settings, zone and claims, so the restore
// sees the layout server 0's sandboxd will open), cut down to the restore:
// one container with setup's rights (no privilege, a read-only root, no
// capability), no Kubernetes API token, no Secret in its environment, and
// only the claims, the backup and the certificate to compare. shared:
// the operator is a shared one (StampInput.SharedOperator).
func restorePod(t corev1.PodTemplateSpec, c *v1.AerolCluster, logPVC string, shared bool) (*corev1.Pod, error) {
	rf := c.Spec.Servers.RestoreFrom
	server0 := ServerName(c.Name, 0)
	n := &v1.AerolNode{ObjectMeta: metav1.ObjectMeta{Name: server0, Namespace: c.Namespace},
		// ensureServers puts server 0 in the first zone: the claim binds
		// where its first pod runs, so this pod runs there too.
		Spec: v1.AerolNodeSpec{Cluster: c.Name, Role: v1.RoleServer, Zone: c.Spec.Zones[0]}}
	if containerIndex(t.Spec.Containers, AgentContainer) < 0 {
		return nil, fmt.Errorf("the server template has no %s container", AgentContainer)
	}
	in := StampInput{Cluster: c, Node: n, Namespace: c.Namespace, Version: newNodeVersion(c), Maintenance: true,
		PVC: PVCName(server0), LogPVC: logPVC, SharedOperator: shared}
	pod, err := Stamp(t, in)
	if err != nil {
		return nil, err
	}
	pod.Name = RestorePodName(c.Name, rf.ID)
	delete(pod.Labels, v1.AnnotationMaintenance)
	delete(pod.Labels, LabelNode)
	pod.Labels[LabelComponent] = componentRestore
	// No name under the servers' headless Service.
	pod.Spec.Hostname, pod.Spec.Subdomain = "", ""
	pod.Spec.RestartPolicy = corev1.RestartPolicyNever
	pod.Spec.AutomountServiceAccountToken = ptr(false)
	pod.Spec.EnableServiceLinks = ptr(false)
	pod.Spec.InitContainers = nil

	ctr := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	ctr.Name = restoreContainer
	ctr.Command = restoreCommand(c)
	ctr.Args = nil
	ctr.Ports = nil
	ctr.ReadinessProbe, ctr.LivenessProbe, ctr.StartupProbe, ctr.Lifecycle = nil, nil, nil, nil
	ctr.SecurityContext = setupSecurity(ctr.SecurityContext)
	// The refusal line is the output's last: the operator reads it from
	// the log's tail when the command fails (restorewire.ParseRefusal).
	ctr.TerminationMessagePolicy = corev1.TerminationMessageFallbackToLogsOnError
	ctr.Env = slices.DeleteFunc(ctr.Env, func(e corev1.EnvVar) bool {
		return agentOnlyEnv[e.Name] || (e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil)
	})
	ctr.EnvFrom = slices.DeleteFunc(ctr.EnvFrom, func(e corev1.EnvFromSource) bool { return e.SecretRef != nil })
	ctr.VolumeMounts = slices.DeleteFunc(ctr.VolumeMounts, func(m corev1.VolumeMount) bool { return !restoreKeep[m.Name] })
	ctr.VolumeMounts = append(ctr.VolumeMounts, corev1.VolumeMount{Name: restoreBackupVolume, MountPath: restoreBackupMount, ReadOnly: true})
	pod.Spec.Containers = []corev1.Container{ctr}

	used := map[string]bool{}
	for _, m := range ctr.VolumeMounts {
		used[m.Name] = true
	}
	pod.Spec.Volumes = slices.DeleteFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return !used[v.Name] })
	// A fresh decode: setting ReadOnly below changes nothing in the spec.
	backup, err := rf.VolumeSource()
	if err != nil {
		return nil, fmt.Errorf("servers.restoreFrom.volume: %w", err)
	}
	switch {
	case backup.PersistentVolumeClaim != nil:
		backup.PersistentVolumeClaim.ReadOnly = true
	case backup.CSI != nil:
		backup.CSI.ReadOnly = ptr(true)
	}
	pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: restoreBackupVolume, VolumeSource: backup})
	if externalCA(c) {
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: restoreTLSVolume, VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName: rf.NodeCertSecret,
				// The names the backup's node-tls/ has, which the restore
				// compares byte for byte.
				Items: []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}, {Key: "tls.crt", Path: "node.crt"},
					{Key: "tls.key", Path: "node.key"}},
				DefaultMode: ptr(readMode(&pod.Spec, ctr.SecurityContext, 0o400)),
			},
		}})
		c0 := &pod.Spec.Containers[0]
		c0.VolumeMounts = append(c0.VolumeMounts, corev1.VolumeMount{Name: restoreTLSVolume, MountPath: restoreTLSMount, ReadOnly: true})
	}
	return pod, nil
}

// restoreCommand is the restore. Its --advertise is server 0's DNS name in
// this cell, the one its pod advertises (advertise): the backup's records
// keep the old cell's addresses until the restore rewrites them.
func restoreCommand(c *v1.AerolCluster) []string {
	rf := c.Spec.Servers.RestoreFrom
	server0 := ServerName(c.Name, 0)
	cmd := []string{"sandboxd", "restore", "--bootstrap",
		"--input", restoreBackupMount + "/" + rf.File,
		"--sha256", rf.SHA256,
		"--cluster-id", rf.ClusterID,
		"--node-id", server0,
		"--advertise", ServerDNS(server0, c.Name, c.Namespace)}
	if externalCA(c) {
		cmd = append(cmd, "--node-tls", restoreTLSMount)
	}
	return cmd
}

// runRestorePod is the Restoring phase: server 0's claims, then the
// restore pod, then its end. It says whether the pass stops here.
func (r *ClusterReconciler) runRestorePod(ctx context.Context, c *v1.AerolCluster) error {
	rf := c.Spec.Servers.RestoreFrom
	var pod corev1.Pod
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: RestorePodName(c.Name, rf.ID)}, &pod)
	switch {
	case apierrors.IsNotFound(err):
		return r.startRestorePod(ctx, c)
	case err != nil:
		return err
	}
	if !metav1.IsControlledBy(&pod, c) {
		r.failRestore(c, ReasonRestorePodNot, fmt.Sprintf("pod %s is there and is not this AerolCluster's; nothing was written. Move it, then make the AerolCluster again", pod.Name))
		return nil
	}
	switch pod.Status.Phase {
	case corev1.PodSucceeded:
		// Before the Secret write, so a pass that stops after it writes
		// the same Secret again (finishRestorePod).
		c.Status.Restore.Phase = v1.RestorePhaseSecretWritten
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, "server 0's disk is restored; starting server 0")
		return nil
	case corev1.PodFailed:
	default:
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, fmt.Sprintf("pod %s restores server 0 (%s)", pod.Name, orNone(string(pod.Status.Phase))))
		return nil
	}
	exit, out := restoreEnd(&pod)
	if reason, msg, refused := restoreRefusal(exit, out); refused {
		// Nothing was written: the command checks all before its first
		// write. The pod stays, for its log.
		r.failRestore(c, reason, msg)
		return nil
	}
	// A crash, a kill or an error that is not a refusal: the next pod
	// runs it again. The disk's marker makes the run finish what this one
	// began, and only with the same backup (ArchiveChanged).
	why := fmt.Sprintf("pod %s failed (exit %d) and runs again: %s", pod.Name, exit, orNone(clip(lastLine(out), maxRefusalWhy)))
	r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoreFailed, why)
	if r.now().Sub(restoreEndedAt(&pod)) < restoreRetryAfter {
		// Not at once: a fault that stays (a full disk) would spin.
		return nil
	}
	r.event(c, corev1.EventTypeWarning, eventRestorePodFailed, why)
	if err := r.Delete(ctx, &pod, client.Preconditions{UID: &pod.UID}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// startRestorePod makes server 0's claims, then the restore pod. The
// claims must be new: a claim this restore did not make, or a server 0
// certificate Secret, may hold another node, and the restore refuses it
// with nothing written.
func (r *ClusterReconciler) startRestorePod(ctx context.Context, c *v1.AerolCluster) error {
	rf := c.Spec.Servers.RestoreFrom
	server0 := ServerName(c.Name, 0)
	var data corev1.PersistentVolumeClaim
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: PVCName(server0)}, &data)
	switch {
	case err == nil:
		if data.Annotations[AnnotationRestoreID] != rf.ID {
			r.failRestore(c, ReasonClaimExists, fmt.Sprintf("claim %s exists, and a restore needs an empty disk: delete the AerolCluster and the claim, then make the AerolCluster again", data.Name))
			return nil
		}
	case !apierrors.IsNotFound(err):
		return err
	default:
		if c.Spec.Servers.LogStorage != nil {
			var old corev1.PersistentVolumeClaim
			err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: LogPVCName(server0)}, &old)
			if err == nil {
				r.failRestore(c, ReasonClaimExists, fmt.Sprintf("claim %s holds an old Raft log, and a restore needs an empty one: delete the AerolCluster and the claim, then make the AerolCluster again", old.Name))
				return nil
			}
			if !apierrors.IsNotFound(err) {
				return err
			}
		}
		if externalCA(c) {
			var s corev1.Secret
			err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: NodeCert(server0)}, &s)
			if err == nil {
				r.failRestore(c, ReasonNodeCertExists, fmt.Sprintf("Secret %s exists: it may hold another server 0's key. Delete the AerolCluster and the Secret, then make the AerolCluster again", s.Name))
				return nil
			}
			if !apierrors.IsNotFound(err) {
				return err
			}
		}
	}
	// The claim names this restore: the next pass takes it as its own.
	if err := r.ensurePVC(ctx, c, server0, map[string]string{AnnotationRestoreID: rf.ID}); err != nil {
		return err
	}
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: PVCName(server0)}, &data); err != nil {
		return err
	}
	tpl, ok, err := r.serverTemplate(ctx, c)
	if err != nil {
		return err
	}
	if !ok {
		_, name, _ := r.podTemplates(ctx, c.Namespace)
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonNoTemplate, "waiting for the server pod template ("+orNone(name)+")")
		return nil
	}
	if version := newNodeVersion(c); r.Pins != nil && pinsDigests(c) {
		if rec := releaseRecord(c, version); rec == nil || !r.Pins.recordUsable(c, rec) {
			// Fail closed, as every server pod (releaseimages.go).
			r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonWaitingImages, "waiting for the operator to pin "+version+"'s release images by digest")
			return nil
		}
	}
	pod, err := restorePod(tpl, c, data.Annotations[AnnotationLogClaim], r.TrialsOnly)
	if err != nil {
		r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonNoTemplate, "the server pod template: "+err.Error())
		return nil
	}
	if err := controllerutil.SetControllerReference(c, pod, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, pod); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, "pod "+pod.Name+" restores server 0")
	return nil
}

// certManagerAnnotations name a node's Certificate and its issuer on its
// Secret, as cert-manager writes them (nodeCertificate's issuerRef).
func certManagerAnnotations(c *v1.AerolCluster, certificate string) map[string]string {
	ref := c.Spec.Security.ExternalCA.IssuerRef
	return map[string]string{
		"cert-manager.io/certificate-name": certificate,
		"cert-manager.io/issuer-name":      ref.Name,
		"cert-manager.io/issuer-kind":      ref.Kind,
		"cert-manager.io/issuer-group":     "cert-manager.io",
	}
}

// writeServer0Cert puts server 0's certificate Secret in place from
// restoreFrom.nodeCertSecret, and says whether it is there.
//
// A Secret this restore wrote (owned by this AerolCluster) is the one:
// the source is not read again, so a person may delete it once this one
// is written (the runbook says when), and the pass that finds it after a
// lost status write goes on. Its key is not checked again either, and
// need not be: cert-manager signs that key again and keeps it
// (rotationPolicy Never), and a key put there by hand is refused by the
// cell itself, whose restored state admits only the backup's key for
// server 0 (internal/cluster checkPeerKey, on the Raft link and the
// internal routes). A Secret someone else wrote is compared with the
// source by its public key, never by its bytes: the same key in another
// PEM encoding is the same key. Another key here would lock server 0 out,
// so that is said and waited on: deleting a key is a person's call.
func (r *ClusterReconciler) writeServer0Cert(ctx context.Context, c *v1.AerolCluster) (bool, error) {
	rf, server0 := c.Spec.Servers.RestoreFrom, ServerName(c.Name, 0)
	name := types.NamespacedName{Namespace: c.Namespace, Name: NodeCert(server0)}
	var have corev1.Secret
	err := r.apiReader().Get(ctx, name, &have)
	switch {
	case err == nil && ownedBy(&have, c):
		return true, nil
	case err != nil && !apierrors.IsNotFound(err):
		return false, err
	}
	exists := err == nil
	var src corev1.Secret
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: rf.NodeCertSecret}, &src); err != nil {
		if apierrors.IsNotFound(err) {
			r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonWaitingForInput, "Secret "+rf.NodeCertSecret+" (servers.restoreFrom.nodeCertSecret) is gone; server 0 needs it once more, to write its certificate Secret")
			return false, nil
		}
		return false, err
	}
	if exists {
		if !sameKey(have.Data["tls.key"], src.Data["tls.key"]) {
			r.setCondition(c, CondRestore, metav1.ConditionFalse, ReasonNodeCertExists, fmt.Sprintf("Secret %s, which this restore did not write, holds another key than %s: delete it, and server 0 starts with the backup's", name.Name, rf.NodeCertSecret))
			return false, nil
		}
		return true, nil
	}
	dst := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name.Name, Namespace: c.Namespace,
			// As nodeCertificate's secretTemplate has them: the operator
			// deletes only a Secret with them (removeNodeCert).
			Labels:      map[string]string{LabelName: "aerolvm", LabelCluster: c.Name, LabelNode: server0, LabelManagedBy: "aerolvm-operator"},
			Annotations: certManagerAnnotations(c, name.Name)},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"ca.crt": src.Data["ca.crt"], "tls.crt": src.Data["tls.crt"], "tls.key": src.Data["tls.key"]},
	}
	// Not the controller: ensureNodeCert adds server 0's Certificate as an
	// owner. With this one, a cell deleted before that leaves no key
	// behind, and the next pass knows the Secret is this restore's.
	if err := controllerutil.SetOwnerReference(c, dst, r.Scheme); err != nil {
		return false, err
	}
	// Made between the read and here: the next pass judges it.
	if err := r.Create(ctx, dst); err != nil {
		return false, err
	}
	return true, nil
}

// restoreEnd is the restore container's exit status and the end of its
// output.
func restoreEnd(pod *corev1.Pod) (int32, string) {
	for _, s := range pod.Status.ContainerStatuses {
		if s.Name == restoreContainer && s.State.Terminated != nil {
			return s.State.Terminated.ExitCode, s.State.Terminated.Message
		}
	}
	return -1, ""
}

// restoreEndedAt is when the restore container ended, or the pod was made.
func restoreEndedAt(pod *corev1.Pod) time.Time {
	for _, s := range pod.Status.ContainerStatuses {
		if s.Name == restoreContainer && s.State.Terminated != nil {
			return s.State.Terminated.FinishedAt.Time
		}
	}
	return pod.CreationTimestamp.Time
}

func lastLine(s string) string {
	lines := bytes.Split(bytes.TrimRight([]byte(s), "\r\n"), []byte("\n"))
	return string(bytes.TrimSpace(lines[len(lines)-1]))
}

// finishRestorePod is the SecretWritten phase, before server 0's pod: with
// an external CA, server 0's certificate Secret from
// restoreFrom.nodeCertSecret, then the restore pod goes (it holds the
// claim). It says whether server 0 may be made.
//
// The Secret is made once and never written over: when cert-manager signs
// it again for server 0's Certificate (at a renewal, or when it finds the
// Secret does not match the Certificate), it keeps the key
// (rotationPolicy Never), and that new certificate must stay. Its
// annotations name the Certificate and its issuer, as cert-manager's own
// Secrets do.
func (r *ClusterReconciler) finishRestorePod(ctx context.Context, c *v1.AerolCluster) (bool, error) {
	rf := c.Spec.Servers.RestoreFrom
	if externalCA(c) {
		if ok, err := r.writeServer0Cert(ctx, c); !ok || err != nil {
			return false, err
		}
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: RestorePodName(c.Name, rf.ID), Namespace: c.Namespace}}
	if err := r.Delete(ctx, pod); err != nil && !apierrors.IsNotFound(err) {
		return false, err
	}
	r.setCondition(c, CondRestore, metav1.ConditionUnknown, ReasonRestoring, "server 0's disk is restored; server 0 starts on it")
	return true, nil
}
