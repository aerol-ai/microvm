package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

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
// (cell_limits.go). A server pod made while the cell names recipients
// mounts the cell's ConfigMap, optional, and sandboxd reads the file at
// each backup (SB_BACKUP_RECIPIENTS_FILE), so a change of the keys
// reaches a running server once the kubelet syncs the volume, within
// about a minute. A pod made while the cell names none has neither, and
// backs up plain.
//
// sandboxd fails closed: with the variable set, a backup fails unless the
// file names keys. So a deleted ConfigMap stops every backup, manual ones
// too, never makes a plain one, and the operator makes it again with a
// Warning. A cell that stops naming keys gets an empty file: its servers
// made before fail their backups until they are made again (the
// control-only roll does that, cell_limits.go), never back up for keys
// the spec no longer names.
//
// The ConfigMap is the operator's: it is made from the spec, owned by the
// AerolCluster, and made again from the spec when anyone else changes or
// deletes it (an event and a counter say so). The backup job takes the
// expected keys from the spec, not from the ConfigMap (backupCronJob), so
// a file changed between two passes makes a backup the job refuses, never
// one encrypted for someone else's key.
const (
	backupRecipientsKey    = "recipients"
	backupRecipientsVolume = "backup-recipients"
	backupRecipientsDir    = "/etc/aerolvm/backup-recipients"
	envBackupRecipients    = "SB_BACKUP_RECIPIENTS_FILE"
	backupRecipientsFile   = backupRecipientsDir + "/" + backupRecipientsKey
	// annotationRecipientsSpec is the hash of the line the operator last
	// wrote, with that line: a line whose hash it is not was changed by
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

// backupRecipientsNamed reports whether c's spec names backup recipients.
func backupRecipientsNamed(c *v1.AerolCluster) bool {
	return c != nil && c.Spec.Backup != nil && len(c.Spec.Backup.Recipients) > 0
}

// useBackupRecipients mounts the cell's recipients ConfigMap into a server
// pod of a cell that names recipients, and points sandboxd at the file.
// A cell that names none gets neither, and its servers back up plain: the
// variable set means "encrypt or fail" to sandboxd. The volume is
// optional, so a deleted ConfigMap stops the backups, not the server.
func useBackupRecipients(spec *corev1.PodSpec, c *v1.AerolCluster) {
	if !backupRecipientsNamed(c) {
		return
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: backupRecipientsVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: BackupRecipientsConfigMap(c.Name)},
			Optional:             ptr(true),
		}}})
	agent := &spec.Containers[containerIndex(spec.Containers, AgentContainer)]
	agent.VolumeMounts = append(agent.VolumeMounts, corev1.VolumeMount{Name: backupRecipientsVolume, MountPath: backupRecipientsDir, ReadOnly: true})
	setEnv(spec, AgentContainer, []corev1.EnvVar{{Name: envBackupRecipients, Value: backupRecipientsFile}})
}

// syncBackupRecipients keeps the cell's recipients ConfigMap as
// spec.backup.recipients says, and the BackupCustomerKey condition and
// metric. why is a reason to hold the backup schedule: recipients the
// servers would refuse, or a ConfigMap of that name that is not this
// cell's. With bad recipients the ConfigMap keeps the last good ones: the
// servers go on encrypting for them, and the held schedule pages.
//
// The condition is set only once the ConfigMap holds the spec's keys, so
// a cell that has it from an earlier pass had its ConfigMap made: one
// gone now was deleted by someone else, and is made again with a Warning.
func (r *ClusterReconciler) syncBackupRecipients(ctx context.Context, c *v1.AerolCluster) (why string, err error) {
	id := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	rs := wireRecipients(c.Spec.Backup)
	if err := backupwire.CheckRecipients(rs); err != nil {
		return "spec.backup.recipients: " + err.Error(), nil
	}
	madeBefore := meta.FindStatusCondition(c.Status.Conditions, CondBackupCustomerKey) != nil
	if why, err := r.writeBackupRecipients(ctx, c, rs, madeBefore); why != "" || err != nil {
		return why, err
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
	return "", nil
}

// writeBackupRecipients makes the ConfigMap hold rs's line. madeBefore:
// the operator made it in an earlier pass, so one not there was deleted.
func (r *ClusterReconciler) writeBackupRecipients(ctx context.Context, c *v1.AerolCluster, rs []backupwire.Recipient, madeBefore bool) (why string, err error) {
	id := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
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
		if madeBefore {
			backupRecipientsRewrites.WithLabelValues(id.Namespace, id.Name).Inc()
			r.event(c, corev1.EventTypeWarning, "BackupRecipientsRewritten", "the ConfigMap "+name.Name+" was deleted, so the servers' backups failed while it was gone; made again from spec.backup.recipients")
			return "", nil
		}
		r.event(c, corev1.EventTypeNormal, "BackupRecipientsSet", "backups are encrypted for "+backupwire.DescribeRecipients(rs))
		return "", nil
	case err != nil:
		return "", err
	}
	if !metav1.IsControlledBy(&cm, c) {
		return "the ConfigMap " + name.Name + " exists and is not this cell's: the servers would read someone else's recipients", nil
	}
	have, sealed := cm.Data[backupRecipientsKey], cm.Annotations[annotationRecipientsSpec]
	if have == line && sealed == recipientsHash(line) {
		return "", nil
	}
	// The operator writes the hash with every line it writes, so a line
	// whose hash is not the annotation was changed by someone else,
	// whatever else changed with it: the annotation too, or the spec.
	tampered := sealed != recipientsHash(have)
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
		return "no one: servers made while the cell named keys fail their backups until they are made again; servers made after back up plain"
	}
	return backupwire.DescribeRecipients(rs)
}

// forgetBackupRecipients drops the cell's recipients series.
func forgetBackupRecipients(id types.NamespacedName) {
	backupCustomerKeyMissing.DeleteLabelValues(id.Namespace, id.Name)
	backupRecipientsRewrites.DeleteLabelValues(id.Namespace, id.Name)
}

// kmsRecipientPrefix starts a backup recipient that is an AWS KMS key
// (pkg/backupcrypt KMSPrefix): the servers call kms:Encrypt with it at
// every backup.
const kmsRecipientPrefix = "awskms:"

// The roll's part for the servers' account (cell_limits.go): a pod on the
// namespace's default account reads as accountDefault, any other as
// accountOwn.
const (
	accountOwn     = "account=own"
	accountDefault = "account=default"
)

// backupKMSRecipient reports whether c's backup recipients name a KMS key.
func backupKMSRecipient(c *v1.AerolCluster) bool {
	if !backupRecipientsNamed(c) {
		return false
	}
	return slices.ContainsFunc(c.Spec.Backup.Recipients, func(r v1.BackupRecipient) bool {
		return strings.HasPrefix(r.Key, kmsRecipientPrefix)
	})
}

// serverAccountForBackup: a control-only cell whose backup recipients name
// a KMS key runs its servers on their own account, <cluster>-server, as a
// wrapped ring does (useServerAccount), so the key's kms:Encrypt is given
// to that account alone, not to the namespace's default account, which
// any pod there may run as. Never on a shared operator: the trial-cells
// fence lets its pods run as default or the node account only, so a pod
// on <cluster>-server would be refused, and its server never made again.
func serverAccountForBackup(c *v1.AerolCluster, shared bool) bool {
	return !shared && controlOnly(c) && backupKMSRecipient(c)
}

// onDefaultAccount: the pod runs as its namespace's default account. A
// pod whose template names an account (the audit store's node account)
// runs on the servers' own account already, and keeps it.
func onDefaultAccount(pod *corev1.Pod) bool {
	return pod.Spec.ServiceAccountName == "" || pod.Spec.ServiceAccountName == "default"
}

// accountWant is the roll's want for the servers' account: accountOwn on
// a cell whose servers take their own account for the backup key, "" on
// any other, whose want is then as before.
func accountWant(c *v1.AerolCluster, shared bool) string {
	if !serverAccountForBackup(c, shared) {
		return ""
	}
	return accountOwn
}

// accountWantAndHave are accountWant and pod's part: a server made before
// the cell named a KMS key runs on the default account, and the roll
// makes it again once, on its own.
func accountWantAndHave(c *v1.AerolCluster, shared bool, pod *corev1.Pod) (want, have string) {
	if want = accountWant(c, shared); want == "" {
		return "", ""
	}
	if onDefaultAccount(pod) {
		return want, accountDefault
	}
	return want, accountOwn
}
