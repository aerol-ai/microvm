package cluster

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// TestCutoffShareOverALink runs the share over a real link session: the
// gateway's sync loop reports its holder, the leader's handler issues, the
// next sync hands the share to the holder, and on shutdown the holder
// returns it through syncLeader and waits for the ack.
func TestCutoffShareOverALink(t *testing.T) {
	r := newCLRig(t)
	r.grant(100)
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	info := LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
	_, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{Handlers: map[string]LinkStreamHandler{
		LinkStreamSync: linkSyncHandlerCutoff(func(string, LinkReport) {}, func() LinkInfo { return info },
			func(gw string, rep *LinkCutoffReport) *LinkCutoffAnswer { return r.l.answer(gw, *rep) }),
	}})
	h := newHolder(t, genID('a'))
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}, cutoff: h})
	// The issue is proposed on one sync and handed out on the next.
	linkWait(t, "a share", func() bool { return h.state().Share != nil })
	if s := h.state().Share; s.GatewayID != "gw-1" || s.Generation != genID('a') || s.Amount.Sandboxes != 50 {
		t.Fatalf("share %+v", s)
	}

	// syncLeader with no session to the leader the view names reaches none.
	empty, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{addr}, cutoff: h})
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if empty.syncLeader(context.Background()) {
		t.Fatal("a client with no session reached a leader")
	}

	// The ack is proposed on one syncLeader and named on the next.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out := h.shutdownReturn(ctx, cli.syncLeader); out != "acked" {
		t.Fatalf("shutdown return %q", out)
	}
	if _, ok := r.issued(h.id); ok || h.state().Share != nil {
		t.Fatalf("the share outlived its return: holder %+v", h.state())
	}
	r.checkLedger()
}

// TestCutoffRecordsGoOnlyToTheLeader: the sync loop puts a returned
// share's records in its report only on the session to the node its view
// names leader. A follower never reads them, so sending them there only
// costs bytes on every sync.
func TestCutoffRecordsGoOnlyToTheLeader(t *testing.T) {
	gen := genID('a')
	for _, tc := range []struct {
		name, node string
		records    bool
	}{
		{"a follower", "orch-2", false},
		{"the leader", "orch-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHolder(t, gen)
			h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
				Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7}, Generation: gen, LifeSeconds: 600}}})
			h.mu.Lock()
			st := h.st
			st.Returned = true
			st.Records = csRecords(t, CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})
			err := h.saveLocked(st)
			h.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			tlsByID := linkTestTLS(t, map[string]string{tc.node: JoinRoleServer, "gw-1": JoinRoleIngress})
			info := LinkInfo{NodeID: tc.node, LeaderID: "orch-1", Servers: []LinkMember{{NodeID: tc.node, Role: JoinRoleServer}}}
			var mu sync.Mutex
			var reports []LinkCutoffReport
			_, addr := startLinkServer(t, tlsByID[tc.node], LinkServerConfig{Handlers: map[string]LinkStreamHandler{
				LinkStreamSync: linkSyncHandlerCutoff(func(string, LinkReport) {}, func() LinkInfo { return info },
					func(_ string, rep *LinkCutoffReport) *LinkCutoffAnswer {
						mu.Lock()
						reports = append(reports, *rep)
						mu.Unlock()
						return nil
					}),
			}})
			startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}, cutoff: h})
			// The first report goes before any answer names a leader; the
			// second is sent with the view the first answer gave.
			linkWaitLong(t, "two reports", func() bool { mu.Lock(); defer mu.Unlock(); return len(reports) >= 2 })
			mu.Lock()
			defer mu.Unlock()
			last := reports[len(reports)-1]
			if last.Held == nil || last.Held.Made != 1 || !last.Held.Returned {
				t.Fatalf("the report does not name the returned share: %+v", last.Held)
			}
			if got := last.Held.Records.Len() == 1; got != tc.records {
				t.Fatalf("records sent to %s: %v, want %v", tc.node, last.Held.Records.Items(), tc.records)
			}
		})
	}
}

// TestCutoffAgentShutdownReturn: an agent's PrepareShutdown returns its
// gateway's share alongside the restart notice; an agent with no holder
// or no link client only sends the notice.
func TestCutoffAgentShutdownReturn(t *testing.T) {
	(&Agent{}).PrepareShutdown(context.Background())
	(&Agent{link: &agentLink{}}).PrepareShutdown(context.Background())

	h := newHolder(t, genID('a'))
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
		Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7}, Generation: genID('a')}}})
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	cli, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"127.0.0.1:1"}, cutoff: h})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	(&Agent{link: &agentLink{cutoff: h, client: cli}}).PrepareShutdown(ctx)
	if st := h.state(); !st.Returned || !st.Final {
		t.Fatalf("the share was not returned on shutdown: %+v", st)
	}
}

// TestCutoffLinkAnswerOnTheCluster: the handler's cut-off part answers
// only on a leader past its term's barrier with no generation marker, and
// the driver is nil without the link.
func TestCutoffLinkAnswerOnTheCluster(t *testing.T) {
	if (&Cluster{}).newCutoffLinkLeader() != nil {
		t.Fatal("a driver without the link")
	}
	var nilLeader *cutoffLinkLeader
	nilLeader.start()
	nilLeader.close()

	h := newHookLeader(3)
	h.link = &orchestratorLink{witness: newLinkWitness()}
	h.cutoffLink = h.newCutoffLinkLeader()
	var index uint64
	apply := func(cmd command) any {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		index++
		return h.fsm.Apply(&raft.Log{Index: index, Data: payload})
	}
	var proposals atomic.Int32
	h.cutoffLink.propose = func(_ context.Context, op opCode, sc CutoffShareCommand) (cutoffShareApplyResult, error) {
		proposals.Add(1)
		res, _ := apply(command{Op: op, CutoffShare: &sc}).(cutoffShareApplyResult)
		return res, nil
	}
	apply(genChangeCmd(genBoot(genID('a'))))
	apply(ccCmd(h.fsm.createControlRecord().Version, false, "", ccGrant(10)))
	rep := &LinkCutoffReport{HolderID: csHolder(1), Build: fsmOpsVersion}

	// S1: only a leader past its term's barrier, with no generation marker
	// pending, answers. A first answer is nil anyway (the share is issued
	// in the background), so each guard is checked twice: before any share
	// it must propose nothing, and once the holder has a share it must
	// still answer nil.
	guards := []struct {
		name     string
		set, off func()
	}{
		{"a follower answered",
			func() { h.mu.Lock(); h.leading = false; h.mu.Unlock() },
			func() { h.mu.Lock(); h.leading = true; h.mu.Unlock() }},
		// A barrier holds for its whole term, so a new term starts here:
		// one whose barrier has not passed.
		{"answered before the term's barrier",
			func() { h.mu.Lock(); h.term++; h.barrierErr = errors.New("quorum lost"); h.mu.Unlock() },
			func() { h.mu.Lock(); h.barrierErr = nil; h.mu.Unlock() }},
		{"answered with a generation marker pending",
			func() {
				h.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('n'), CutIndex: 1, Reason: CellGenerationRecoverQuorum})
			},
			func() { h.cellGen.marker.Store(nil) }},
	}
	checkGuards := func(when string) {
		t.Helper()
		before := proposals.Load()
		for _, g := range guards {
			g.set()
			a := h.cutoffLinkAnswer("gw-1", rep)
			h.cutoffLink.wg.Wait()
			g.off()
			if a != nil {
				t.Fatalf("%s: %s: %+v", when, g.name, a)
			}
			if n := proposals.Load(); n != before {
				t.Fatalf("%s: %s: it proposed %d times", when, g.name, n-before)
			}
		}
	}

	if h.cutoffLinkAnswer("gw-1", nil) != nil {
		t.Fatal("answered no report")
	}
	checkGuards("before a share")
	h.cutoffLinkAnswer("gw-1", rep)
	h.cutoffLink.wg.Wait()
	a := h.cutoffLinkAnswer("gw-1", rep)
	if a == nil || a.Share == nil || a.Share.Amount.Sandboxes != 10 || a.Share.Generation != genID('a') {
		t.Fatalf("the leader's answer %+v", a)
	}
	checkGuards("with a share held")
	if a := h.cutoffLinkAnswer("gw-1", rep); a == nil || a.Share == nil {
		t.Fatalf("no answer once every guard is down: %+v", a)
	}

	// The loop starts and stops; with no raft and no hook, it leads nothing.
	h.cutoffLink.start()
	h.cutoffLink.close()
	plain := &Cluster{link: &orchestratorLink{witness: newLinkWitness()}}
	if leading, _ := plain.newCutoffLinkLeader().leading(); leading {
		t.Fatal("a cluster with no raft leads")
	}
}
