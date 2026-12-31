package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// withRecipients gives c a backup schedule that names the operator's key.
func withRecipients(c *v1.AerolCluster) *v1.AerolCluster {
	c.Spec.Backup = &v1.BackupSpec{Schedule: "*/15 * * * *", Bucket: "aerol-backups-eu-west-1", Region: "eu-west-1",
		KMSKeyID: "arn:aws:kms:eu-west-1:111122223333:key/backup", Recipients: []v1.BackupRecipient{{Name: "operator", Key: operatorKMS}}}
	c.Status.Version = c.Spec.Version
	return c
}

// fileEnv is the recipients file's setting, as every server pod made since
// #2667 carries it (useBackupRecipients).
var fileEnv = corev1.EnvVar{Name: envBackupRecipients, Value: backupRecipientsFile}

// The backup recipients file joins the control-only server roll (#2667):
// a cell that names recipients makes each server whose pod predates the
// file again, once, one at a time and the leader last, as for any setting.
// A cell that names none never restarts a server for it, whatever its pods
// carry, so an operator upgrade restarts nothing. A regular cell is never
// rolled for it.
func TestBackupRecipientsJoinTheServerRoll(t *testing.T) {
	t.Run("names none: no restart, old pod or new", func(t *testing.T) {
		c := limitsCell()
		c.Status.Version = c.Spec.Version
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing),
			limitsPod("prod-server-0", "pod-0"), limitsPod("prod-server-1", "pod-1", fileEnv))
		g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-0") != "pod-0" || g.podUID(t, "prod-server-1") != "pod-1" || g.c.Status.CellLimitsRoll != nil {
			t.Fatalf("a cell with no recipients restarted a server: %q %q, record %+v", g.podUID(t, "prod-server-0"), g.podUID(t, "prod-server-1"), g.c.Status.CellLimitsRoll)
		}
		// Its want is what it was before the file existed.
		if wantCellLimits(c) != wantCellLimits(limitsCell()) || strings.Contains(strings.Join(settingNames(c), ","), envBackupRecipients) {
			t.Fatal("naming no recipients changed the cell's want")
		}
	})

	t.Run("names some: the old pod's server is made again, once", func(t *testing.T) {
		c := withRecipients(limitsCell())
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
		if ev := strings.Join(g.events(), "\n"); !strings.Contains(ev, envBackupRecipients) {
			t.Fatalf("the restart does not name the setting: %q", ev)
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

	t.Run("names some: the leader last", func(t *testing.T) {
		c := withRecipients(limitsCell())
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

	t.Run("names some, then none: no restart", func(t *testing.T) {
		c := limitsCell()
		c.Status.Version = c.Spec.Version
		g := newCellRig(t, c, server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0", fileEnv))
		g.api.members = voters("prod-server-0", "prod-server-0")
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		if g.podUID(t, "prod-server-0") != "pod-0" {
			t.Fatal("a cell that stopped naming recipients restarted its server")
		}
	})

	t.Run("a regular cell is never rolled for it", func(t *testing.T) {
		c := withRecipients(testCluster())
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
		c := withRecipients(limitsCell())
		tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
		if err != nil {
			t.Fatal(err)
		}
		pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"),
			Namespace: testNS, Version: c.Spec.Version, PVC: "data-x"})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := podCellLimitsFor(c, pod), wantCellLimits(c); got != want || !strings.Contains(want, "settings=sha256:") {
			t.Fatalf("a pod made now: have %q, want %q", got, want)
		}
	})
}
