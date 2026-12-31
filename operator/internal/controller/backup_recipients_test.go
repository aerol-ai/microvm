package controller

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// ageKey is a bech32 key of hrp and n bytes of b: what age-keygen prints,
// as far as the operator's check can tell (it checks the checksum and the
// length; sandboxd parses the key itself).
func ageKey(hrp string, n int, b byte) string {
	var values []byte
	acc, bits := 0, 0
	for _, x := range bytes.Repeat([]byte{b}, n) {
		acc, bits = acc<<8|int(x), bits+8
		for bits >= 5 {
			bits -= 5
			values = append(values, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		values = append(values, byte(acc<<(5-bits)&31))
	}
	expand := []byte{}
	for _, c := range hrp {
		expand = append(expand, byte(c>>5))
	}
	expand = append(expand, 0)
	for _, c := range hrp {
		expand = append(expand, byte(c&31))
	}
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range append(append(expand, values...), 0, 0, 0, 0, 0, 0) {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	chk ^= 1
	for i := 0; i < 6; i++ {
		values = append(values, byte(chk>>(5*(5-i))&31))
	}
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	var s strings.Builder
	s.WriteString(hrp + "1")
	for _, v := range values {
		s.WriteByte(charset[v])
	}
	return s.String()
}

var (
	customerPQ  = ageKey("age1pq", 1216, 1)
	customerPQ2 = ageKey("age1pq", 1216, 2)
	customerX   = ageKey("age", 32, 3)
	operatorKMS = "awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
)

func recipientsMap(t *testing.T, r *ClusterReconciler) *corev1.ConfigMap {
	t.Helper()
	var cm corev1.ConfigMap
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-backup-recipients"}, &cm); err != nil {
		return nil
	}
	return &cm
}

func setRecipients(t *testing.T, r *ClusterReconciler, rs ...v1.BackupRecipient) {
	t.Helper()
	var c v1.AerolCluster
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Backup.Recipients = rs
	if err := r.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
}

// spec.backup.recipients reach the servers through a ConfigMap the cell
// owns, and the backup job takes the expected keys from the spec. A change
// of the spec rewrites the ConfigMap; a change of the ConfigMap by anyone
// else is undone, with a Warning and a count; recipients the servers would
// refuse hold the schedule and leave the last good keys in place.
func TestBackupRecipients(t *testing.T) {
	c := backupCell()
	c.Spec.Backup.Recipients = []v1.BackupRecipient{{Name: "customer", Key: customerPQ}, {Name: "operator", Key: operatorKMS}}
	r, cl, rec := backupRig(t, c)
	cell := syncCell(t, r)
	wire := []backupwire.Recipient{{Name: "customer", Key: customerPQ}, {Name: "operator", Key: operatorKMS}}
	line := backupwire.RecipientsLine(wire)

	cm := recipientsMap(t, r)
	if cm == nil || cm.Data[backupRecipientsKey] != line || !metav1.IsControlledBy(cm, cell) {
		t.Fatalf("ConfigMap %+v", cm)
	}
	args := strings.Join(backupCronJob(t, cl).Spec.JobTemplate.Spec.Template.Spec.Containers[0].Args, " ")
	if !strings.Contains(args, "--require-format tar.gz+age --expect-recipients "+backupwire.DescribeRecipients(wire)) {
		t.Fatalf("CronJob args %s", args)
	}
	if cond := meta.FindStatusCondition(cell.Status.Conditions, CondBackupCustomerKey); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition %+v", cond)
	}
	if g := gauge(backupCustomerKeyMissing.WithLabelValues(testNS, "prod")); g != 0 {
		t.Fatalf("customer key missing = %v", g)
	}
	if ev := drainEvents(rec); !strings.Contains(ev, "BackupRecipientsSet") {
		t.Fatalf("events %q", ev)
	}

	// Someone edits the ConfigMap to add their own key: written back from
	// the spec at the next pass, with a Warning and a count.
	rewrites := counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod"))
	cm.Data[backupRecipientsKey] = line + ",attacker=" + customerPQ2
	if err := cl.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	syncCell(t, r)
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got != line {
		t.Fatalf("after an edit: %q", got)
	}
	if n := counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod")); n != rewrites+1 {
		t.Fatalf("rewrites %v, want %v", n, rewrites+1)
	}
	if ev := drainEvents(rec); !strings.Contains(ev, "Warning BackupRecipientsRewritten") {
		t.Fatalf("events %q", ev)
	}
	// The line and its hash changed together, or the hash alone: the hash
	// is not the line's, so someone else wrote it.
	for name, edit := range map[string]func(cm *corev1.ConfigMap){
		"the line and the hash": func(cm *corev1.ConfigMap) {
			cm.Data[backupRecipientsKey] = "attacker=" + customerPQ2
			cm.Annotations[annotationRecipientsSpec] = "0123456789abcdef0123456789abcdef"
		},
		"the hash alone": func(cm *corev1.ConfigMap) { delete(cm.Annotations, annotationRecipientsSpec) },
	} {
		cm := recipientsMap(t, r)
		edit(cm)
		if err := cl.Update(context.Background(), cm); err != nil {
			t.Fatal(err)
		}
		rewrites = counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod"))
		syncCell(t, r)
		got := recipientsMap(t, r)
		if got.Data[backupRecipientsKey] != line || got.Annotations[annotationRecipientsSpec] != recipientsHash(line) {
			t.Fatalf("%s: not written back: %+v", name, got)
		}
		if n := counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod")); n != rewrites+1 {
			t.Fatalf("%s: rewrites %v, want %v", name, n, rewrites+1)
		}
		if ev := drainEvents(rec); !strings.Contains(ev, "Warning BackupRecipientsRewritten") {
			t.Fatalf("%s: events %q", name, ev)
		}
	}
	// Deleted: the servers' backups fail while it is gone (sandboxd fails
	// closed), and the operator makes it again, with a Warning and a count.
	if err := cl.Delete(context.Background(), recipientsMap(t, r)); err != nil {
		t.Fatal(err)
	}
	rewrites = counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod"))
	syncCell(t, r)
	if got := recipientsMap(t, r); got == nil || got.Data[backupRecipientsKey] != line {
		t.Fatalf("a deleted ConfigMap was not made again: %+v", got)
	}
	if n := counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod")); n != rewrites+1 {
		t.Fatalf("a delete: rewrites %v, want %v", n, rewrites+1)
	}
	if ev := drainEvents(rec); !strings.Contains(ev, "Warning BackupRecipientsRewritten") || !strings.Contains(ev, "was deleted") {
		t.Fatalf("a delete: events %q", ev)
	}

	// The spec changes: a plain update, not counted as an edit.
	setRecipients(t, r, v1.BackupRecipient{Name: "operator", Key: operatorKMS})
	cell = syncCell(t, r)
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got != "operator="+operatorKMS {
		t.Fatalf("after a spec change: %q", got)
	}
	if n := counter(backupRecipientsRewrites.WithLabelValues(testNS, "prod")); n != rewrites+1 {
		t.Fatalf("a spec change counted as an edit: %v", n)
	}
	// Operator only: encrypted, and the cell says the customer key is
	// missing.
	if cond := meta.FindStatusCondition(cell.Status.Conditions, CondBackupCustomerKey); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "Missing" {
		t.Fatalf("condition %+v", cond)
	}
	if g := gauge(backupCustomerKeyMissing.WithLabelValues(testNS, "prod")); g != 1 {
		t.Fatalf("customer key missing = %v", g)
	}

	// Keys the servers would refuse: the schedule is held (the stale alert
	// counts), and the ConfigMap keeps the last good keys.
	setRecipients(t, r, v1.BackupRecipient{Name: "customer", Key: customerPQ}, v1.BackupRecipient{Name: "old", Key: customerX})
	cell = syncCell(t, r)
	if cond := meta.FindStatusCondition(cell.Status.Conditions, CondBackup); cond == nil || cond.Status != metav1.ConditionFalse ||
		!strings.Contains(cond.Message, "spec.backup.recipients: recipient customer is post-quantum") {
		t.Fatalf("condition %+v", cond)
	}
	if backupCronJob(t, cl) != nil {
		t.Fatal("a held schedule kept its CronJob")
	}
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got != "operator="+operatorKMS {
		t.Fatalf("bad keys reached the ConfigMap: %q", got)
	}

	// No recipients: plain again, and the condition goes.
	setRecipients(t, r)
	cell = syncCell(t, r)
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got != "" {
		t.Fatalf("no recipients: %q", got)
	}
	if meta.FindStatusCondition(cell.Status.Conditions, CondBackupCustomerKey) != nil {
		t.Fatal("the condition stayed")
	}
	if args := strings.Join(backupCronJob(t, cl).Spec.JobTemplate.Spec.Template.Spec.Containers[0].Args, " "); strings.Contains(args, "--require-format") {
		t.Fatalf("a plain cell's job requires a format: %s", args)
	}

	// Keys again, then spec.backup removed outright: the file is written
	// empty too, so a server made while the cell named keys fails its
	// online backups (aerolvm backup) instead of encrypting them for keys
	// the spec dropped.
	setRecipients(t, r, v1.BackupRecipient{Name: "customer", Key: customerPQ})
	syncCell(t, r)
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got == "" {
		t.Fatal("keys named again, and the file is still empty")
	}
	var c2 v1.AerolCluster
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c2); err != nil {
		t.Fatal(err)
	}
	c2.Spec.Backup = nil
	if err := r.Update(context.Background(), &c2); err != nil {
		t.Fatal(err)
	}
	cell = syncCell(t, r)
	if got := recipientsMap(t, r); got == nil || got.Data[backupRecipientsKey] != "" || got.Annotations[annotationRecipientsSpec] != recipientsHash("") {
		t.Fatalf("spec.backup removed: the ConfigMap is %+v, want an empty line with the hash of \"\"", got)
	}
	if meta.FindStatusCondition(cell.Status.Conditions, CondBackupCustomerKey) != nil {
		t.Fatal("spec.backup removed: the condition stayed")
	}
}

// A ConfigMap of that name that is not this cell's is never taken over:
// the schedule is held.
func TestBackupRecipientsNameTaken(t *testing.T) {
	c := backupCell()
	c.Spec.Backup.Recipients = []v1.BackupRecipient{{Name: "operator", Key: operatorKMS}}
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "prod-backup-recipients", Namespace: testNS},
		Data: map[string]string{backupRecipientsKey: "attacker=" + customerPQ2}}
	r, cl, _ := backupRig(t, c, other)
	cell := syncCell(t, r)
	if cond := meta.FindStatusCondition(cell.Status.Conditions, CondBackup); cond == nil || !strings.Contains(cond.Message, "exists and is not this cell's") {
		t.Fatalf("condition %+v", cond)
	}
	if backupCronJob(t, cl) != nil {
		t.Fatal("a schedule next to someone else's recipients")
	}
	if got := recipientsMap(t, r).Data[backupRecipientsKey]; got != "attacker="+customerPQ2 {
		t.Fatalf("took the ConfigMap over: %q", got)
	}
}

// A server pod of a cell that names recipients mounts the cell's
// recipients ConfigMap, optional, and points sandboxd at the file. A
// server of a cell that names none gets neither, and backs up plain:
// sandboxd with the variable set fails a backup that has no keys. Other
// pods never read it.
func TestServerPodsReadTheRecipientsFile(t *testing.T) {
	named := backupCell()
	named.Spec.Backup.Recipients = []v1.BackupRecipient{{Name: "operator", Key: operatorKMS}}
	for _, tc := range []struct {
		name, role, template string
		cell                 *v1.AerolCluster
		want                 bool
	}{
		{name: "server, keys named", role: v1.RoleServer, template: TemplateServer, cell: named, want: true},
		{name: "server, no keys", role: v1.RoleServer, template: TemplateServer, cell: backupCell()},
		{name: "server, no backup", role: v1.RoleServer, template: TemplateServer, cell: testCluster()},
		{name: "gateway, keys named", role: v1.RoleGateway, template: TemplateGateway, cell: named},
	} {
		c := tc.cell
		t.Run(tc.name, func(t *testing.T) {
			tm, err := ParsePodTemplate(templates(t).Data[tc.template])
			if err != nil {
				t.Fatal(err)
			}
			pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-"+tc.role+"-0", tc.role, "", "z-a"),
				Namespace: testNS, Version: "v0.8.1", PVC: "data-x"})
			if err != nil {
				t.Fatal(err)
			}
			var vol *corev1.Volume
			for i := range pod.Spec.Volumes {
				if pod.Spec.Volumes[i].Name == backupRecipientsVolume {
					vol = &pod.Spec.Volumes[i]
				}
			}
			env := agentEnvValue(&pod.Spec, envBackupRecipients)
			if !tc.want {
				if vol != nil || env != "" {
					t.Fatalf("%s: the pod reads backup recipients", tc.name)
				}
				return
			}
			if vol == nil || vol.ConfigMap == nil || vol.ConfigMap.Name != "prod-backup-recipients" || vol.ConfigMap.Optional == nil || !*vol.ConfigMap.Optional {
				t.Fatalf("volume %+v", vol)
			}
			if env != backupRecipientsFile {
				t.Fatalf("%s=%q", envBackupRecipients, env)
			}
		})
	}
}

// counter reads one counter.
func counter(c prometheus.Counter) float64 {
	var m dto.Metric
	_ = c.Write(&m)
	return m.GetCounter().GetValue()
}
