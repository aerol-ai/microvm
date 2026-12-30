package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// The keys a cell's backups are encrypted for (#2667) reach its servers as
// a file, not as env: a pod's env is fixed when the pod is made, and only
// a control-only cell's servers are made again when a setting changes
// (cell_limits.go). Every server pod mounts the cell's ConfigMap, optional,
// and sandboxd reads the file at each backup (SB_BACKUP_RECIPIENTS_FILE),
// so a change of spec.backup.recipients reaches a running server once the
// kubelet syncs the volume, within about a minute.
//
// The ConfigMap is the operator's: it is made from the spec, owned by the
// AerolCluster, and made again from the spec when anyone else changes it
// (an event and a counter say so). The backup job takes the expected keys
// from the spec, not from the ConfigMap (backupCronJob), so a file changed
// between two passes makes a backup the job refuses, never one encrypted
// for someone else's key.
const (
	backupRecipientsKey    = "recipients"
	backupRecipientsVolume = "backup-recipients"
	backupRecipientsDir    = "/etc/aerolvm/backup-recipients"
	envBackupRecipients    = "SB_BACKUP_RECIPIENTS_FILE"
	// annotationRecipientsSpec is the hash of the line the operator last
	// wrote: data that differs while the hash is the spec's was changed by
	// someone else.
	annotationRecipientsSpec = "aerolvm.io/backup-recipients-hash"
	// CondBackupCustomerKey is False when spec.backup.recipients names no
	// age key: the cell's backups open only with the operator's KMS key.
	CondBackupCustomerKey = "BackupCustomerKey"
)

var (
	backupCustomerKeyMissing = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_backup_customer_key_missing",
		Help: "1 when spec.backup.recipients names keys and none is the customer's (an age key): the cell's backups open only with the operator's KMS key. 0 when one is. Absent when the cell names no recipients.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	backupRecipientsRewrites = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aerolvm_operator_backup_recipients_rewrites_total",
		Help: "Times the operator found the cell's backup recipients ConfigMap changed by someone else, and wrote it again from spec.backup.recipients.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
)

func init() {
	metrics.Registry.MustRegister(backupCustomerKeyMissing, backupRecipientsRewrites)
}

// BackupRecipientsConfigMap is the ConfigMap cluster's servers read their
// backup recipients from.
func BackupRecipientsConfigMap(cluster string) string { return cluster + "-backup-recipients" }

// wireRecipients is b's recipients in the wire form backupwire checks.
func wireRecipients(b *v1.BackupSpec) []backupwire.Recipient {
	if b == nil {
		return nil
	}
	rs := make([]backupwire.Recipient, len(b.Recipients))
	for i, r := range b.Recipients {
		rs[i] = backupwire.Recipient{Name: r.Name, Key: r.Key}
	}
	return rs
}

// recipientsHash is the hash annotationRecipientsSpec holds.
func recipientsHash(line string) string {
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:16])
}

// useBackupRecipients mounts the cell's recipients ConfigMap into a server
// pod and points sandboxd at the file. Optional: a cell that names no
// recipients has no ConfigMap, and its servers back up plain.
func useBackupRecipients(spec *corev1.PodSpec, cluster string) {
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: backupRecipientsVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: BackupRecipientsConfigMap(cluster)},
			Optional:             ptr(true),
		}}})
	agent := &spec.Containers[containerIndex(spec.Containers, AgentContainer)]
	agent.VolumeMounts = append(agent.VolumeMounts, corev1.VolumeMount{Name: backupRecipientsVolume, MountPath: backupRecipientsDir, ReadOnly: true})
	setEnv(spec, AgentContainer, []corev1.EnvVar{{Name: envBackupRecipients, Value: backupRecipientsDir + "/" + backupRecipientsKey}})
}

// syncBackupRecipients keeps the cell's recipients ConfigMap as
// spec.backup.recipients says, and the BackupCustomerKey condition and
// metric. why is a reason to hold the backup schedule: recipients the
// servers would refuse, or a ConfigMap of that name that is not this
// cell's. With bad recipients the ConfigMap keeps the last good ones: the
// servers go on encrypting for them, and the held schedule pages.
func (r *ClusterReconciler) syncBackupRecipients(ctx context.Context, c *v1.AerolCluster) (why string, err error) {
	id := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	rs := wireRecipients(c.Spec.Backup)
	if err := backupwire.CheckRecipients(rs); err != nil {
		return "spec.backup.recipients: " + err.Error(), nil
	}
	switch {
	case len(rs) == 0:
		meta.RemoveStatusCondition(&c.Status.Conditions, CondBackupCustomerKey)
		backupCustomerKeyMissing.DeleteLabelValues(id.Namespace, id.Name)
	case backupwire.HasCustomerKey(rs):
		r.setCondition(c, CondBackupCustomerKey, metav1.ConditionTrue, "Present", "a customer key is among the backup recipients")
		backupCustomerKeyMissing.WithLabelValues(id.Namespace, id.Name).Set(0)
	default:
		r.setCondition(c, CondBackupCustomerKey, metav1.ConditionFalse, "Missing",
			"spec.backup.recipients names no customer key: backups are encrypted, and open only with the operator's KMS key. Add the customer's age key (age1pq1...)")
		backupCustomerKeyMissing.WithLabelValues(id.Namespace, id.Name).Set(1)
	}

	line := backupwire.RecipientsLine(rs)
	name := types.NamespacedName{Namespace: c.Namespace, Name: BackupRecipientsConfigMap(c.Name)}
	var cm corev1.ConfigMap
	err = r.Get(ctx, name, &cm)
	switch {
	case apierrors.IsNotFound(err):
		if line == "" {
			return "", nil
		}
		cm = corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: BackupRecipientsConfigMap(c.Name), Namespace: c.Namespace,
			Labels:      map[string]string{LabelCluster: c.Name},
			Annotations: map[string]string{annotationRecipientsSpec: recipientsHash(line)}},
			Data: map[string]string{backupRecipientsKey: line}}
		if err := controllerutil.SetControllerReference(c, &cm, r.Scheme); err != nil {
			return "", err
		}
		if err := r.Create(ctx, &cm); err != nil {
			return "", err
		}
		r.event(c, corev1.EventTypeNormal, "BackupRecipientsSet", "backups are encrypted for "+backupwire.DescribeRecipients(rs))
		return "", nil
	case err != nil:
		return "", err
	}
	if !metav1.IsControlledBy(&cm, c) {
		return "the ConfigMap " + name.Name + " exists and is not this cell's: the servers would read someone else's recipients", nil
	}
	have := cm.Data[backupRecipientsKey]
	if have == line && cm.Annotations[annotationRecipientsSpec] == recipientsHash(line) {
		return "", nil
	}
	// The data differs while the hash says the operator last wrote this
	// spec's line: someone else changed it.
	tampered := have != line && cm.Annotations[annotationRecipientsSpec] == recipientsHash(line)
	if cm.Annotations == nil {
		cm.Annotations = map[string]string{}
	}
	cm.Annotations[annotationRecipientsSpec] = recipientsHash(line)
	cm.Data = map[string]string{backupRecipientsKey: line}
	if err := r.Update(ctx, &cm); err != nil {
		return "", err
	}
	switch {
	case tampered:
		backupRecipientsRewrites.WithLabelValues(id.Namespace, id.Name).Inc()
		r.event(c, corev1.EventTypeWarning, "BackupRecipientsRewritten", "the ConfigMap "+name.Name+" was changed outside spec.backup.recipients; written again from the spec")
	case have != line:
		r.event(c, corev1.EventTypeNormal, "BackupRecipientsSet", "backups are encrypted for "+describeOrPlain(rs))
	}
	return "", nil
}

func describeOrPlain(rs []backupwire.Recipient) string {
	if len(rs) == 0 {
		return "no one (plain)"
	}
	return backupwire.DescribeRecipients(rs)
}

// forgetBackupRecipients drops the cell's recipients series.
func forgetBackupRecipients(id types.NamespacedName) {
	backupCustomerKeyMissing.DeleteLabelValues(id.Namespace, id.Name)
	backupRecipientsRewrites.DeleteLabelValues(id.Namespace, id.Name)
}
