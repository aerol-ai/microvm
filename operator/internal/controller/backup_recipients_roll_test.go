package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// withKeys gives c a backup schedule that names keys.
func withKeys(c *v1.AerolCluster, keys ...string) *v1.AerolCluster {
	c.Spec.Backup = &v1.BackupSpec{Schedule: "*/15 * * * *", Bucket: "aerol-backups-eu-west-1", Region: "eu-west-1",
		KMSKeyID: "arn:aws:kms:eu-west-1:111122223333:key/backup"}
	for i, k := range keys {
		c.Spec.Backup.Recipients = append(c.Spec.Backup.Recipients, v1.BackupRecipient{Name: []string{"customer", "operator"}[i], Key: k})
	}
	c.Status.Version = c.Spec.Version
	return c
}

// fileEnv is the recipients file's setting, as a server pod made while its
// cell names keys carries it (useBackupRecipients).
var fileEnv = corev1.EnvVar{Name: envBackupRecipients, Value: backupRecipientsFile}

// onAccount puts pod on account sa.
func onAccount(pod *corev1.Pod, sa string) *corev1.Pod {
	pod.Spec.ServiceAccountName = sa
	return pod
}

// stampServer is server 0's pod as Stamp makes it now, with the server
// template's account set to sa.
func stampServer(t *testing.T, c *v1.AerolCluster, sa string, shared bool) *corev1.Pod {
	t.Helper()
	tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	tm.Spec.ServiceAccountName = sa
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"),
		Namespace: testNS, Version: c.Spec.Version, PVC: "data-x", SharedOperator: shared})
	if err != nil {
		t.Fatal(err)
	}
	return pod
}

// inSyncAlone: a one-server cell whose only pod is pod restarts nothing.
func inSyncAlone(t *testing.T, c *v1.AerolCluster, pod *corev1.Pod, shared bool) {
	t.Helper()
	pod.UID = "pod-0"
	g := newCellRig(t, c, server("prod-server-0", v1.StateServing), pod)
	g.r.TrialsOnly = shared
	g.api.members = voters("prod-server-0", "prod-server-0")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if g.podUID(t, "prod-server-0") != "pod-0" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("the pod was ended: %q, record %+v, events %q", g.podUID(t, "prod-server-0"), g.c.Status.CellLimitsRoll, g.events())
	}
}

// The backup recipients file joins the control-only server roll (#2667).
// A server pod has the file only when made while its cell names keys, and
// sandboxd with the file set never backs up plain. So a cell that names
// keys makes each server made before again, once, one at a time and the
// leader last, as for any setting; a cell that drops them does the same,
// so no server is left failing its backups. A cell that never names keys
// restarts nothing, so an operator upgrade restarts nothing. A regular
// cell is never rolled for it.
func TestBackupRecipientsJoinTheServerRoll(t *testing.T) {
	t.Run("names none: no restart", func(t *testing.T) {
		c := limitsCell()
		c.Status.Version = c.Spec.Version
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing),
			limitsPod("prod-server-0", "pod-0"), limitsPod("prod-server-1", "pod-1"))
		g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-0") != "pod-0" || g.podUID(t, "prod-server-1") != "pod-1" || g.c.Status.CellLimitsRoll != nil {
			t.Fatalf("a cell with no keys restarted a server: %q %q, record %+v", g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"), g.c.Status.CellLimitsRoll)
		}
		// Its want is what it was before the file existed.
		if wantCellLimits(c) != wantCellLimits(limitsCell()) {
			t.Fatal("naming no keys changed the cell's want")
		}
	})

	t.Run("names a key: a server made before is made again, once", func(t *testing.T) {
		c := withKeys(limitsCell(), customerX)
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
			limitsPod("prod-server-0", "pod-0", fileEnv), limitsPod("prod-server-1", "pod-1"), limitsPod("prod-server-2", "pod-2", fileEnv))
		g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-1") != "" || g.podUID(t, "prod-server-0") != "pod-0" || g.podUID(t, "prod-server-2") != "pod-2" || g.api.transfers != 0 {
			t.Fatalf("servers %q %q %q, transfers %d: want only server 1 made again",
				g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"), g.podUID(t, "prod-server-2"), g.api.transfers)
		}
		if ev := strings.Join(g.events(), "\n"); !strings.Contains(ev, envBackupRecipients) || strings.Contains(ev, "account") {
			t.Fatalf("the restart should name the file's setting alone: %q", ev)
		}
		// Made again by this release: it has the file, and the cell is in
		// sync. Nothing else restarts.
		if err := g.cl.Create(context.Background(), limitsPod("prod-server-1", "pod-1b", fileEnv)); err != nil {
			t.Fatal(err)
		}
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if st, _ := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil || g.podUID(t, "prod-server-0") != "pod-0" {
			t.Fatalf("after the roll: condition %q, record %+v, server 0 %q", st, g.c.Status.CellLimitsRoll, g.podUID(t, "prod-server-0"))
		}
	})

	t.Run("names a key: the leader last", func(t *testing.T) {
		c := withKeys(limitsCell(), customerX)
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
			limitsPod("prod-server-0", "pod-0"), limitsPod("prod-server-1", "pod-1"), limitsPod("prod-server-2", "pod-2", fileEnv))
		g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-1") != "" || g.podUID(t, "prod-server-0") != "pod-0" || g.api.transfers != 0 {
			t.Fatalf("the leader went before a follower: servers %q %q, transfers %d", g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"), g.api.transfers)
		}
	})

	t.Run("names keys, then none: made again once, without the file", func(t *testing.T) {
		c := limitsCell()
		c.Status.Version = c.Spec.Version
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0", fileEnv))
		g.api.members = voters("prod-server-0", "prod-server-0")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-0") != "" {
			t.Fatal("a server with the file stayed after its cell dropped its keys: its backups would fail")
		}
		if ev := strings.Join(g.events(), "\n"); !strings.Contains(ev, envBackupRecipients) {
			t.Fatalf("the restart does not name the setting: %q", ev)
		}
	})

	t.Run("a regular cell is never rolled for it", func(t *testing.T) {
		c := withKeys(testCluster(), customerX, operatorKMS)
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0"))
		g.api.members = voters("prod-server-0", "prod-server-0")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-0") != "pod-0" || len(serverSettingsEnv(c)) != 0 {
			t.Fatal("a regular cell's server was rolled for the recipients file")
		}
	})

	t.Run("a pod stamped now is in sync", func(t *testing.T) {
		for name, c := range map[string]*v1.AerolCluster{
			"no keys":    limitsCell(),
			"an age key": withKeys(limitsCell(), customerX),
			"a KMS key":  withKeys(limitsCell(), customerX, operatorKMS),
		} {
			t.Run(name, func(t *testing.T) {
				c.Status.Version = c.Spec.Version
				inSyncAlone(t, c, stampServer(t, c, "", false), false)
			})
		}
	})
}

// A control-only cell whose backups name a KMS key runs its servers on
// their own account, <cluster>-server, so the key's kms:Encrypt is bound
// to that account and not to the namespace's default one (#2667). The
// move joins the same once-only roll. A pod whose template names an
// account keeps it; an age key alone needs none; a shared operator, whose
// pods may not run as it, never moves them; a regular cell is left as it
// is.
func TestBackupKMSKeyGivesTheServersTheirOwnAccount(t *testing.T) {
	own := ServerServiceAccount("prod")
	kms := func() *v1.AerolCluster { return withKeys(limitsCell(), customerX, operatorKMS) }

	t.Run("stamped on their own account", func(t *testing.T) {
		pod := stampServer(t, kms(), "", false)
		if pod.Spec.ServiceAccountName != own || pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
			t.Fatalf("account %q, automount %v; want %s with no token", pod.Spec.ServiceAccountName, pod.Spec.AutomountServiceAccountToken, own)
		}
	})

	t.Run("left as they are", func(t *testing.T) {
		for _, tc := range []struct {
			name, template, want string
			cell                 *v1.AerolCluster
			shared               bool
		}{
			{name: "a template's own account", cell: kms(), template: "aerolvm-node", want: "aerolvm-node"},
			{name: "an age key alone", cell: withKeys(limitsCell(), customerX)},
			{name: "a shared operator", cell: kms(), shared: true},
			{name: "a regular cell", cell: withKeys(testCluster(), customerX, operatorKMS)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pod := stampServer(t, tc.cell, tc.template, tc.shared)
				if pod.Spec.ServiceAccountName != tc.want {
					t.Fatalf("account %q, want %q", pod.Spec.ServiceAccountName, tc.want)
				}
				if controlOnly(tc.cell) {
					inSyncAlone(t, tc.cell, pod, tc.shared)
				}
			})
		}
	})

	t.Run("a server on the default account is made again, once", func(t *testing.T) {
		g := newCellRig(t, kms(), server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
			onAccount(limitsPod("prod-server-0", "pod-0", fileEnv), own), limitsPod("prod-server-1", "pod-1", fileEnv), onAccount(limitsPod("prod-server-2", "pod-2", fileEnv), own))
		g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-1") != "" || g.podUID(t, "prod-server-0") != "pod-0" || g.podUID(t, "prod-server-2") != "pod-2" {
			t.Fatalf("servers %q %q %q: want only server 1 made again", g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"), g.podUID(t, "prod-server-2"))
		}
		if ev := strings.Join(g.events(), "\n"); !strings.Contains(ev, "the servers' account ("+own+")") || strings.Contains(ev, envBackupRecipients) {
			t.Fatalf("the restart should name the account alone: %q", ev)
		}
		if err := g.cl.Create(context.Background(), onAccount(limitsPod("prod-server-1", "pod-1b", fileEnv), own)); err != nil {
			t.Fatal(err)
		}
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if st, _ := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil {
			t.Fatalf("after the roll: condition %q, record %+v", st, g.c.Status.CellLimitsRoll)
		}
	})

	t.Run("a shared operator never rolls for it", func(t *testing.T) {
		inSyncAlone(t, kms(), limitsPod("prod-server-0", "", fileEnv), true)
	})
}

// The operator makes <cluster>-server for a cell whose backups name a KMS
// key, with no token, before a server runs as it. With no key store, the
// account's annotations are not the spec's: an admin's are kept.
func TestEnsureServerAccountForTheBackupKey(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: ServerServiceAccount("prod")}
	get := func(t *testing.T, r *ClusterReconciler) (*corev1.ServiceAccount, bool) {
		t.Helper()
		var sa corev1.ServiceAccount
		if err := r.Get(ctx, key, &sa); err != nil {
			return nil, false
		}
		return &sa, true
	}

	t.Run("made, and an admin's annotations kept", func(t *testing.T) {
		c := withKeys(limitsCell(), customerX, operatorKMS)
		r, _, _ := clusterRig(t, c)
		var stored v1.AerolCluster
		if err := r.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &stored); err != nil {
			t.Fatal(err)
		}
		if err := r.ensureServerAccount(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		sa, ok := get(t, r)
		if !ok || !metav1.IsControlledBy(sa, &stored) || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken || len(sa.Annotations) != 0 {
			t.Fatalf("account %+v", sa)
		}
		sa.Annotations = map[string]string{"eks.amazonaws.com/role-arn": testRoleARN}
		sa.AutomountServiceAccountToken = ptr(true)
		if err := r.Update(ctx, sa); err != nil {
			t.Fatal(err)
		}
		if err := r.ensureServerAccount(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		sa, _ = get(t, r)
		if sa.Annotations["eks.amazonaws.com/role-arn"] != testRoleARN || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
			t.Fatalf("after an admin's change: %+v", sa)
		}
	})

	for _, tc := range []struct {
		name   string
		cell   *v1.AerolCluster
		shared bool
	}{
		{name: "an age key alone", cell: withKeys(limitsCell(), customerX)},
		{name: "a shared operator", cell: withKeys(limitsCell(), customerX, operatorKMS), shared: true},
		{name: "a regular cell", cell: withKeys(testCluster(), customerX, operatorKMS)},
	} {
		t.Run("none for "+tc.name, func(t *testing.T) {
			r, _, _ := clusterRig(t, tc.cell)
			r.TrialsOnly = tc.shared
			if err := r.ensureServerAccount(ctx, tc.cell); err != nil {
				t.Fatal(err)
			}
			if _, ok := get(t, r); ok {
				t.Fatalf("made %s", key.Name)
			}
		})
	}
}
