package cluster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

func TestAssertOwnershipGuardsAndStalePaths(t *testing.T) {
	c := &Cluster{
		nodeID: "self",
		fsm:    newPlacementFSM(),
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := c.AssertOwnership(context.Background(), nil); err != nil {
		t.Fatalf("empty local: %v", err)
	}
}

func TestRemoveMemberLocalLastVoterAndForce(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	leader, cleanupLeader := newTestCluster(t, "ldr-rm", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)

	// Last voter cannot be removed.
	if err := leader.removeMemberLocal(context.Background(), leader.nodeID, true); !errors.Is(err, ErrLastVoter) {
		t.Fatalf("remove self last voter=%v", err)
	}

	follower, cleanupFollower := newTestCluster(t, "fol-rm", false, []string{leader.gossip.ml.LocalNode().Address()})
	defer cleanupFollower()
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)
	// Both removes below read the leader's view of the follower, and the
	// force remove writes to Raft. So first the two-voter quorum must work
	// (waitForLeader on the follower; TestClusterTwoNodeReplication says
	// why) and the leader's gossip must see the follower alive: a remove
	// without force of a member it does not see goes on to remove it.
	waitForLeader(t, follower, writeAfterVoterJoinsWait)
	deadline := time.Now().Add(10 * time.Second)
	for !leader.memberAlive(follower.nodeID) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !leader.memberAlive(follower.nodeID) {
		t.Fatalf("the leader's gossip never saw %s alive within 10s", follower.nodeID)
	}

	// Alive without force.
	if err := leader.removeMemberLocal(context.Background(), follower.nodeID, false); !errors.Is(err, ErrMemberStillAlive) {
		t.Fatalf("alive without force=%v", err)
	}

	if err := removeMemberEventually(t, func(ctx context.Context) error {
		return leader.removeMemberLocal(ctx, follower.nodeID, true)
	}); err != nil {
		t.Fatalf("force remove: %v", err)
	}
	if _, ok := leader.configuredServer(follower.nodeID); ok {
		t.Fatalf("%s is still in the leader's Raft configuration after the force remove", follower.nodeID)
	}
}

// The retry helpers on their own: how many tries whileLeaderUnavailable's
// loop makes, and when removeMemberEventually takes ErrUnknownMember as done.
func TestTwoNodeRetryHelpers(t *testing.T) {
	steps := func(errs ...error) func() error {
		i := 0
		return func() error {
			err := errs[min(i, len(errs)-1)]
			i++
			return err
		}
	}
	for _, tc := range []struct {
		name      string
		write     func() error
		wait      time.Duration
		wantTries int
		wantErr   error
	}{
		{"two leader changes, then done", steps(ErrNotLeader, ErrNoLeader, nil), time.Second, 3, nil},
		{"another error stops at once", steps(ErrUnknownMember, nil), time.Second, 1, ErrUnknownMember},
		{"no leader until the wait ends", steps(ErrNotLeader), 0, 1, ErrNotLeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tries, err := retryWhileLeaderUnavailable(tc.write, tc.wait, time.Millisecond)
			if tries != tc.wantTries || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("tries=%d err=%v, want tries=%d err=%v", tries, err, tc.wantTries, tc.wantErr)
			}
		})
	}
	// A lost answer: the first try's remove committed while the leader
	// changed; the retry finds the member gone. That is done.
	if err := removeMemberEventually(t, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("plain remove: %v", err)
	}
	lost := steps(ErrNotLeader, ErrUnknownMember)
	if err := removeMemberEventually(t, func(context.Context) error { return lost() }); err != nil {
		t.Fatalf("unknown member after a retry = %v, want done", err)
	}
	// On the first try it is a real error: the member never was there.
	if err := removeMemberEventually(t, func(context.Context) error { return ErrUnknownMember }); !errors.Is(err, ErrUnknownMember) {
		t.Fatalf("unknown member on the first try = %v, want ErrUnknownMember", err)
	}
	// Each try has its own context: none ends before the try starts.
	if err := removeMemberEventually(t, func(ctx context.Context) error { return ctx.Err() }); err != nil {
		t.Fatalf("a try's context ended before it ran: %v", err)
	}
}

func TestDeriveInternalAdvertiseURLBranches(t *testing.T) {
	if got := deriveInternalAdvertiseURL("https://op.example/", "", ""); got != "https://op.example" {
		t.Fatalf("operator override=%q", got)
	}
	if got := deriveInternalAdvertiseURL("", "10.1.2.3:9443", "0.0.0.0:9443"); got != "https://10.1.2.3:9443" {
		t.Fatalf("wildcard bound prefer listen=%q", got)
	}
	if got := deriveInternalAdvertiseURL("", "0.0.0.0:9443", "0.0.0.0:9443"); got != "https://127.0.0.1:9443" {
		t.Fatalf("both wildcard=%q", got)
	}
	// IPv6 keeps its brackets, so peers can parse the URL.
	for _, tc := range []struct{ listen, bound, want string }{
		{"[::1]:7002", "[::1]:7002", "https://[::1]:7002"},
		{"[fd00::5]:7002", "[::]:7002", "https://[fd00::5]:7002"},
		{"", "fd00::5", "https://[fd00::5]"},
	} {
		got := deriveInternalAdvertiseURL("", tc.listen, tc.bound)
		if got != tc.want || validatePeerInternalURL(got) != nil {
			t.Fatalf("deriveInternalAdvertiseURL(%q, %q) = %q, want %q", tc.listen, tc.bound, got, tc.want)
		}
	}
	if got := deriveInternalAdvertiseURL("", "host-only", ""); !strings.HasPrefix(got, "https://") {
		t.Fatalf("bare host=%q", got)
	}
	if h, p := splitHostForAdvertise(""); h != "" || p != "" {
		t.Fatalf("empty split=%q %q", h, p)
	}
	if h, p := splitHostForAdvertise("barehost"); h != "barehost" || p != "" {
		t.Fatalf("bare split=%q %q", h, p)
	}
}

func TestRemoveMemberLocalExpiredDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	leader, cleanupLeader := newTestCluster(t, "ldr-rm2", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)

	follower, cleanupFollower := newTestCluster(t, "fol-rm2", false, []string{leader.gossip.ml.LocalNode().Address()})
	defer cleanupFollower()
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)

	leader.gossip.memberIndex.upsert(Member{NodeID: follower.nodeID, Alive: false, Role: config.NodeRoleServer, RaftAddr: "x", APIURL: follower.apiURL})
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	_ = leader.removeMemberLocal(ctx, follower.nodeID, true)
}

func TestClientCloseStopFuncs(t *testing.T) {
	stopped := 0
	stop := func() { stopped++ }
	c := &Cluster{
		voterReconcileStop: stop,
		deadOwnerLoopStop:  stop,
		reservationGCStop:  stop,
		capacityLeaseStop:  stop,
		ownerWatcherStop:   stop,
		logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if stopped != 5 {
		t.Fatalf("stopped=%d", stopped)
	}
}

func TestDeriveInternalAdvertiseEmptyHostPort(t *testing.T) {
	// bound addr that parses to empty host shouldn't happen often; exercise port-empty path
	// via bare host already covered — force host=="" branch via listen/bound both empty-ish.
	if got := deriveInternalAdvertiseURL("", "", ":8443"); got != "https://127.0.0.1:8443" {
		t.Fatalf("empty hosts with port=%q", got)
	}
}
