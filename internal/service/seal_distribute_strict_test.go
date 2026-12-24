package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	sealedID  = "sb-sealed"
	sealedInc = "inc-sealed"
)

// putSealedRow stores a sealed env row of id and inc, bound as the
// refanout checks it, held by node-n (this node) and node-b. A put that
// reaches node-b records it in the process-wide holder sets, so the
// test clears them, as the other holder tests do.
func putSealedRow(t *testing.T, st *storepkg.Store, id, inc string) string {
	t.Helper()
	clearSecretFanoutHolders(id)
	t.Cleanup(func() { clearSecretFanoutHolders(id) })
	recipients := []string{"node-b", "node-n"}
	ref := secrets.FormatRef(id, inc, secrets.RefVersion)
	payload, err := secrets.SealEnvelopeBound(newTestCipher(t), secrets.Secrets{
		Registry: &models.RegistryAuth{Server: "registry", Username: "u", Password: "p"},
	}, recipients, secrets.SealBinding{SandboxID: id, IncarnationID: inc, Ref: ref, Version: secrets.RefVersion, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutClusterSecret(context.Background(), storepkg.ClusterSecretRecord{
		Ref: ref, SandboxID: id, Version: secrets.RefVersion, Recipients: recipients,
		SealedPayload: payload, SealGeneration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return ref
}

func sealedAt(p cluster.Placement) map[string]cluster.Placement {
	return map[string]cluster.Placement{sealedID: p}
}

// The retirement scan tombs a sealed env on every holder when its sandbox
// has no placement, a deleting one, or one of another lifetime. Its first
// read is a per-term leader read, which a leader replaced while paused (R2)
// answers from before: a sandbox made through the new leader has no
// placement there. So the scan retires only on a strict read that agrees,
// and a failed strict read retires nothing. A live answer costs no strict
// read at all.
func TestSecretRetirementScanRetiresOnlyOnAStrictRead(t *testing.T) {
	ctx := context.Background()
	live := cluster.Placement{SandboxID: sealedID, OwnerNodeID: "node-x", IncarnationID: sealedInc}
	older, deleting := live, live
	older.IncarnationID = "inc-older"
	deleting.State = cluster.PlacementStateDeleting
	for _, tc := range []struct {
		name        string
		first       map[string]cluster.Placement
		strict      map[string]cluster.Placement
		strictErr   error
		wantStrict  int
		wantRetired bool
	}{
		{name: "a live answer: no strict read", first: sealedAt(live)},
		{name: "R2: no placement on the old leader, its strict read refused", strictErr: errR2Deposed, wantStrict: 1},
		{name: "R1: no placement, the strict read's barrier stalls", strictErr: errR1ApplyStall, wantStrict: 1},
		{name: "no placement, but the strict read finds it", strict: sealedAt(live), wantStrict: 1},
		{name: "an older lifetime, but the strict read has this one", first: sealedAt(older), strict: sealedAt(live), wantStrict: 1},
		{name: "deleting, but the strict read has it live", first: sealedAt(deleting), strict: sealedAt(live), wantStrict: 1},
		{name: "the strict read agrees it is gone", wantStrict: 1, wantRetired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openSealTestStore(t)
			ref := putSealedRow(t, st, sealedID, sealedInc)
			c := newStrictReadCluster()
			c.first, c.strict, c.strictErr = tc.first, tc.strict, tc.strictErr
			svc := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: c}

			err := svc.runSecretRetirementScan(ctx)
			if (err != nil) != (tc.strictErr != nil) {
				t.Fatalf("scan = %v, want an error only when the strict read fails", err)
			}
			if len(c.strictAsked) != tc.wantStrict {
				t.Fatalf("strict reads = %v, want %d", c.strictAsked, tc.wantStrict)
			}
			_, getErr := st.GetClusterSecret(ctx, ref)
			outbox, _ := st.GetSecretDeleteOutboxForIncarnation(ctx, sealedID, sealedInc)
			if retired := errors.Is(getErr, storepkg.ErrNotFound); retired != tc.wantRetired || (outbox != nil) != tc.wantRetired {
				t.Fatalf("retired = %v (row %v, peer deletes %+v), want %v", retired, getErr, outbox, tc.wantRetired)
			}
		})
	}
}

// The put and staged-delete outboxes turn a sealed env into deletes on the
// same answers, and confirm them the same way.
func TestSecretOutboxesRetireOnlyOnAStrictRead(t *testing.T) {
	ctx := context.Background()
	live := cluster.Placement{SandboxID: sealedID, OwnerNodeID: "node-x", IncarnationID: sealedInc, SecretSealGeneration: 1}
	for _, tc := range []struct {
		name        string
		strict      map[string]cluster.Placement
		strictErr   error
		wantRetired bool
	}{
		{name: "R2: the strict read refused", strictErr: errR2Deposed},
		{name: "the strict read finds it live", strict: sealedAt(live)},
		{name: "the strict read agrees it is gone", wantRetired: true},
	} {
		for _, sweep := range []bool{false, true} {
			path := "one incarnation: "
			if sweep {
				path = "the sweep: "
			}
			t.Run("put outbox, "+path+tc.name, func(t *testing.T) {
				st := openSealTestStore(t)
				ref := putSealedRow(t, st, sealedID, sealedInc)
				if err := st.UpsertSecretPutOutbox(ctx, sealedID, sealedInc, 1, []string{"node-b"}); err != nil {
					t.Fatal(err)
				}
				c := newStrictReadCluster()
				c.strict, c.strictErr = tc.strict, tc.strictErr
				svc := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: c, testSecretPeerPusher: &fakePeerPusher{}}

				if sweep {
					_ = svc.reconcileSecretPutOutboxAt(ctx, time.Now().Add(time.Hour))
				} else {
					svc.reconcileSecretPutOutboxIncarnation(ctx, sealedID, sealedInc)
				}
				_, getErr := st.GetClusterSecret(ctx, ref)
				if retired := errors.Is(getErr, storepkg.ErrNotFound); retired != tc.wantRetired || len(c.strictAsked) != 1 {
					t.Fatalf("retired = %v (%v) after strict reads %v, want %v", retired, getErr, c.strictAsked, tc.wantRetired)
				}
			})
			t.Run("staged delete, "+path+tc.name, func(t *testing.T) {
				clearSecretFanoutHolders(sealedID)
				t.Cleanup(func() { clearSecretFanoutHolders(sealedID) })
				st := openSealTestStore(t)
				retire := []string{"node-b"}
				// A reseal to generation 2 stages the old holders' deletes
				// before the leader's swap; the strict read still has 1.
				if _, err := st.PutClusterSecret(ctx, storepkg.ClusterSecretRecord{
					Ref: secrets.FormatRef(sealedID, sealedInc, secrets.RefVersion), SandboxID: sealedID, Version: secrets.RefVersion,
					Recipients: []string{"node-n", "node-c"}, RetireRecipients: &retire, SealedPayload: []byte("sealed"), SealGeneration: 2,
				}); err != nil {
					t.Fatal(err)
				}
				c := newStrictReadCluster()
				c.strict, c.strictErr = tc.strict, tc.strictErr
				svc := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: c, testSecretPeerPusher: &fakePeerPusher{}}

				if sweep {
					_ = svc.reconcileSecretDeleteOutboxAt(ctx, time.Now().Add(time.Hour))
				} else {
					svc.reconcileSecretDeleteOutboxIncarnation(ctx, sealedID, sealedInc)
				}
				rec, err := st.GetSecretDeleteOutboxForIncarnation(ctx, sealedID, sealedInc)
				if err != nil {
					t.Fatal(err)
				}
				if promoted := rec == nil || !rec.AwaitingPromotion; promoted != tc.wantRetired || len(c.strictAsked) != 1 {
					t.Fatalf("promoted = %v (%+v) after strict reads %v, want %v", promoted, rec, c.strictAsked, tc.wantRetired)
				}
			})
		}
	}
}

// confirmedSecretPlacements reads each sandbox once, strict-reads only those
// whose answer would retire one of the caller's rows, once for all of them,
// and takes the strict answer for those alone.
func TestConfirmedSecretPlacements(t *testing.T) {
	ctx := context.Background()
	at := func(id, inc string) cluster.Placement {
		return cluster.Placement{SandboxID: id, OwnerNodeID: "node-x", IncarnationID: inc}
	}
	c := newStrictReadCluster()
	c.first = map[string]cluster.Placement{"sb-live": at("sb-live", "inc-1"), "sb-two": at("sb-two", "inc-2")}
	c.strict = map[string]cluster.Placement{"sb-gone": at("sb-gone", "inc-1"), "sb-two": at("sb-two", "inc-2")}
	svc := &Service{cfg: config.Config{EnableCluster: true}, cluster: c}

	got, err := svc.confirmedSecretPlacements(ctx, map[string][]string{
		"sb-live":  {"inc-1"},
		"sb-gone":  {"inc-1"},
		"sb-two":   {"inc-1", "inc-2"}, // the inc-1 row would be retired
		" sb-bad ": nil,                // a row whose ref does not parse
	})
	if err != nil || len(c.strictAsked) != 1 || len(c.strictAsked[0]) != 2 || c.strictAsked[0][0] != "sb-gone" || c.strictAsked[0][1] != "sb-two" {
		t.Fatalf("confirmed = %v, %v after strict reads %v", got, err, c.strictAsked)
	}
	if got["sb-live"].IncarnationID != "inc-1" || got["sb-gone"].IncarnationID != "inc-1" || got["sb-two"].IncarnationID != "inc-2" {
		t.Fatalf("confirmed = %v", got)
	}
	// The strict answer wins, absence included.
	c.strict, c.strictAsked = map[string]cluster.Placement{}, nil
	if got, err := svc.confirmedSecretPlacements(ctx, map[string][]string{"sb-live": {"inc-9"}}); err != nil || len(got) != 0 {
		t.Fatalf("an absent strict answer = %v, %v", got, err)
	}
	// Standalone, and a failed first read, pass through as they were.
	if got, err := (&Service{}).confirmedSecretPlacements(ctx, map[string][]string{"sb": {"inc"}}); got != nil || err != nil {
		t.Fatalf("standalone = %v, %v", got, err)
	}
	c.firstErr = errors.New("no leader")
	if _, err := svc.confirmedSecretPlacements(ctx, map[string][]string{"sb-live": {"inc-1"}}); err == nil {
		t.Fatal("a failed first read answered")
	}
	// secretRowsHeld keeps a row whose ref does not parse with no lifetime.
	held := secretRowsHeld([]storepkg.ClusterSecretRecord{
		{SandboxID: "sb-a", Ref: secrets.FormatRef("sb-a", "inc-a", secrets.RefVersion)},
		{SandboxID: "sb-b", Ref: "not a ref"},
		{SandboxID: " "},
	})
	if len(held) != 2 || len(held["sb-a"]) != 1 || held["sb-a"][0] != "inc-a" || len(held["sb-b"]) != 0 {
		t.Fatalf("held = %v", held)
	}
	if _, ok := held["sb-b"]; !ok {
		t.Fatal("a row whose ref does not parse was not read")
	}
}
