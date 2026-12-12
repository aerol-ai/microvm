package service

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// confidentialMover is the moving fake on a confidential Nitro node.
type confidentialMover struct{ *fakeMoverRuntime }

func (confidentialMover) Confidential() bool { return true }

// signingMoveCluster is a server's view (a serverSigningCluster: the
// signing record in its own FSM) on a cluster whose servers sign tokens,
// or not yet. A real worker's view is feedMoveCluster.
type signingMoveCluster struct {
	*moveStubCluster
	signing bool
	// localLags: this server's own FSM has not applied the confidential
	// record yet; the leader's (AuthoritativePlacementsByIDs) has.
	localLags bool
}

func (c *signingMoveCluster) PlacementOf(id string) (cluster.Placement, bool) {
	p, ok := c.moveStubCluster.PlacementOf(id)
	if c.localLags {
		p.Confidential, p.ConfidentialImage = false, ""
	}
	return p, ok
}

func (c *signingMoveCluster) ServerSigningRecord() (cluster.ServerSigning, bool) {
	return cluster.ServerSigning{SinceUnixNano: 1}, c.signing
}
func (c *signingMoveCluster) ServerSigningGate(bool) cluster.ServerSigningGate {
	return cluster.ServerSigningGate{}
}
func (c *signingMoveCluster) WriteServerSigning(context.Context, cluster.ServerSigningWrite, bool) (cluster.ServerSigning, error) {
	return cluster.ServerSigning{}, errors.New("not in this test")
}
func (c *signingMoveCluster) IsLeader() bool { return false }

const moveKMSRole = "arn:aws:iam::111122223333:role/payments"

// kmsMoveWorker is moveWorker on a confidential Nitro node with
// SB_CONFIDENTIAL_KMS_KEY_ARN, in a cluster whose servers sign, where a
// server recorded the sandbox as confidential.
func kmsMoveWorker(t *testing.T, self string, cipher *secrets.Cipher) (*Service, *fakeMoverRuntime, *signingMoveCluster) {
	t.Helper()
	svc, rt, stub := moveWorker(t, self, cipher)
	svc.firecracker = confidentialMover{rt}
	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, SupportedRuntimes: []string{models.RuntimeFirecrackerNitro}},
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	svc.cfg.EnableCluster = true
	svc.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	stub.confidential = true
	c := &signingMoveCluster{moveStubCluster: stub, signing: true}
	svc.AttachCluster(c)
	return svc, rt, c
}

// feedMoveCluster is a real worker's view (cluster.Agent): no raft and no
// placement state of its own. Whether servers sign comes from their feed
// (a signingFeedCluster, never a serverSigningCluster), and every
// placement read asks a server: PlacementOf as Agent.PlacementOf does, a
// failed read answering "no placement", and AuthoritativePlacementsByIDs
// as the leader answers it. The confidential record is only there.
type feedMoveCluster struct {
	*moveStubCluster
	mu sync.Mutex
	// since is the feed's Since: 0 while servers do not sign.
	since   int64
	feedErr error
	// leaderErrs is how many placement reads fail first (no leader, as
	// during an election).
	leaderErrs int
	// noPlacement: the leader holds no placement for the sandbox.
	noPlacement bool
}

func (c *feedMoveCluster) set(edit func(*feedMoveCluster)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	edit(c)
}

func (c *feedMoveCluster) FetchSigningKeys(context.Context) (cluster.SigningKeys, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.feedErr != nil {
		return cluster.SigningKeys{}, c.feedErr
	}
	return cluster.SigningKeys{SinceUnixNano: c.since}, nil
}

func (*feedMoveCluster) SignSandboxToken(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	return cluster.SandboxTokenSignResponse{}, errors.New("not in this test")
}

func (*feedMoveCluster) SignIdentityToken(context.Context, cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	return cluster.IdentityTokenSignResponse{}, errors.New("not in this test")
}

// serverRead is one placement read from a server.
func (c *feedMoveCluster) serverRead(id string) (cluster.Placement, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.leaderErrs > 0 {
		c.leaderErrs--
		return cluster.Placement{}, false, cluster.ErrNotLeader
	}
	if c.noPlacement {
		return cluster.Placement{}, false, nil
	}
	p, _ := c.moveStubCluster.PlacementOf(id)
	return p, true, nil
}

func (c *feedMoveCluster) PlacementOf(id string) (cluster.Placement, bool) {
	p, ok, err := c.serverRead(id)
	return p, ok && err == nil
}

func (c *feedMoveCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		p, ok, err := c.serverRead(id)
		if err != nil {
			return nil, err
		}
		if ok {
			out[id] = p
		}
	}
	return out, nil
}

// kmsFeedWorker is kmsMoveWorker on a real worker's view: servers sign
// (the feed's Since is set), and the leader's placement has the record.
func kmsFeedWorker(t *testing.T, self string, cipher *secrets.Cipher) (*Service, *fakeMoverRuntime, *feedMoveCluster) {
	t.Helper()
	svc, rt, c := kmsMoveWorker(t, self, cipher)
	fc := &feedMoveCluster{moveStubCluster: c.moveStubCluster, since: 1}
	svc.AttachCluster(fc)
	return svc, rt, fc
}

// readFeedBeforeTheRecord leaves the worker's copy of the feed saying
// servers do not sign, read just now; then the leader writes the record.
// This is the live run m2-mv-12040510: B read the feed when it joined,
// 15 s before the record, and was asked to move 25 s after that read.
func readFeedBeforeTheRecord(t *testing.T, svc *Service, c *feedMoveCluster) {
	t.Helper()
	c.set(func(c *feedMoveCluster) { c.since = 0 })
	if svc.currentSigningMode().on {
		t.Fatal("a copy read before the record says servers sign")
	}
	c.set(func(c *feedMoveCluster) { c.since = 1 })
}

// kmsSandboxOn stores a started confidential sandbox with an AWS role, as
// a KMS create leaves it.
func kmsSandboxOn(t *testing.T, svc *Service, id string) {
	t.Helper()
	ctx := context.Background()
	if err := svc.store.Create(ctx, &models.Sandbox{ID: id, Name: id, Image: "alpine@sha256:11", Runtime: models.RuntimeFirecrackerNitro,
		Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token", AuditIncarnationID: "inc-1", OwnerRef: "team:payments"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.PutSandboxIdentity(ctx, store.SandboxIdentity{SandboxID: id, OwnerRef: "team:payments", RoleTag: "deploy",
		Audience: "sts.amazonaws.com", AWSRoleARN: moveKMSRole}); err != nil {
		t.Fatal(err)
	}
}

// A confidential sandbox whose disk key KMS wraps moves by its disk (D19):
// the source stops it for the move, the target pulls the stopped folder
// sealed for it, keeps the row and its cloud identity (so it may stop and
// start there, and gets its tokens there), and starts it once the
// placement names it. A recreate move is still refused, and the
// decommission's deadline stop stops it like any sandbox that can stop.
func TestConfidentialKMSSandboxMovesByItsDisk(t *testing.T) {
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, srcRT, _ := kmsMoveWorker(t, "worker-a", cipher)
	srcRT.snapshot = bytes.Repeat([]byte("ciphertext disk "), 10_000)
	kmsSandboxOn(t, src, "sb-kms")
	srv := serveBundles(src, "worker-b")
	defer srv.Close()
	dst, dstRT, dstC := kmsMoveWorker(t, "worker-b", cipher)
	dstC.srv = srv

	if got := src.ReleaseForMove(ctx, []string{"sb-kms"}, nil)["sb-kms"]; !strings.HasPrefix(got, cluster.MoveRefusedPrefix) || !strings.Contains(got, "new, empty disk") {
		t.Fatalf("a recreate move answered %q", got)
	}
	if row, _ := src.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted || src.moves.known("sb-kms") {
		t.Fatalf("a refused recreate move stopped or fenced it: %s", row.Status)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	if !bytes.Equal(dstRT.imported, srcRT.snapshot) {
		t.Fatalf("the target got %d bytes of disk, want %d", len(dstRT.imported), len(srcRT.snapshot))
	}
	row, err := dst.store.Get(ctx, "sb-kms")
	if err != nil || row.Status != models.SandboxStatusStopped || row.StatusReason != statusReasonMovedIn || row.AuditIncarnationID != "inc-1" {
		t.Fatalf("target row = %+v, %v", row, err)
	}
	if row.Identity == nil || row.Identity.AWSRoleARN != moveKMSRole || row.Identity.RoleTag != "deploy" || dst.confidentialStopsOff(row) {
		t.Fatalf("the target row's identity %+v", row.Identity)
	}
	dstC.owner = "worker-b"
	if err := dst.StartMoved(ctx, "sb-kms", "inc-1", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	if row, _ := dst.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted {
		t.Fatalf("after start: %s", row.Status)
	}

	// At the decommission's deadline it stops like any sandbox that can.
	if got := dst.StopForDecommission(ctx, []string{"sb-kms"}, nil)["sb-kms"]; got != MoveStopped {
		t.Fatalf("the deadline stop answered %q", got)
	}
}

// moveAnswerRetried and moveAnswerForGood are how a source's answer
// starts when the leader asks again next pass ("error: ") or stops asking
// for the decommission (cluster.MoveRefusedPrefix).
const moveAnswerRetried = "error: "

// The source's check before a confidential disk move reads what the
// servers hold: whether they sign, confirmed with their feed on a worker,
// and the record from the leader, never its own view. Only the leader's
// "no record" is a refusal for good; anything it cannot confirm yet is an
// error the leader retries. Each row is the source's answers to the
// leader's asks, in order; a refused or retried ask leaves the sandbox as
// it was. The first row is the live run m2-mv-12040510, which ended with
// the move refused for good.
func TestConfidentialDiskMoveSourceReadsTheServers(t *testing.T) {
	ctx := context.Background()
	cipher, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	refused := cluster.MoveRefusedPrefix
	for _, tc := range []struct {
		name string
		// server: the source is a server (its FSM); else a worker.
		server bool
		// single: cluster mode is off, with a cluster still attached, as a
		// single node's Noop is.
		single bool
		// stale: the worker's copy of the feed was read before the record.
		stale  bool
		worker func(*feedMoveCluster)
		srv    func(*signingMoveCluster)
		want   []string
	}{
		{name: "single node: cluster mode is off", server: true, single: true, srv: func(*signingMoveCluster) {}, want: []string{refused}},
		{name: "worker: its copy of the feed was read before the record", stale: true, want: []string{MoveReleased}},
		{name: "worker: servers do not sign yet", stale: true, worker: func(c *feedMoveCluster) { c.since = 0 },
			want: []string{moveAnswerRetried, moveAnswerRetried}},
		{name: "worker: the feed does not answer", stale: true, worker: func(c *feedMoveCluster) { c.feedErr = errors.New("no server answered") },
			want: []string{moveAnswerRetried}},
		{name: "worker: no leader for one read", worker: func(c *feedMoveCluster) { c.leaderErrs = 1 },
			want: []string{moveAnswerRetried, MoveReleased}},
		{name: "worker: the leader has no placement", worker: func(c *feedMoveCluster) { c.noPlacement = true }, want: []string{refused}},
		{name: "worker: the leader's placement has no record", worker: func(c *feedMoveCluster) { c.confidential = false }, want: []string{refused}},
		{name: "server: its own view lags the leader's", server: true, srv: func(c *signingMoveCluster) { c.localLags = true }, want: []string{MoveReleased}},
		{name: "server: servers do not sign yet", server: true, srv: func(c *signingMoveCluster) { c.signing = false }, want: []string{moveAnswerRetried}},
		{name: "server: the leader's placement has no record", server: true, srv: func(c *signingMoveCluster) { c.confidential = false }, want: []string{refused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var src *Service
			if tc.server {
				s, rt, c := kmsMoveWorker(t, "worker-a", cipher)
				rt.snapshot = []byte("ciphertext disk")
				tc.srv(c)
				if tc.single {
					s.cfg.EnableCluster = false
				}
				src = s
			} else {
				s, rt, c := kmsFeedWorker(t, "worker-a", cipher)
				rt.snapshot = []byte("ciphertext disk")
				if tc.stale {
					readFeedBeforeTheRecord(t, s, c)
				}
				if tc.worker != nil {
					c.set(tc.worker)
				}
				src = s
			}
			kmsSandboxOn(t, src, "sb-kms")
			for i, want := range tc.want {
				got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", "")
				if want == MoveReleased {
					if got != MoveReleased {
						t.Fatalf("ask %d answered %q, want %q", i+1, got, want)
					}
					continue
				}
				if !strings.HasPrefix(got, want) {
					t.Fatalf("ask %d answered %q, want it to start %q", i+1, got, want)
				}
				if want == refused && !strings.Contains(got, "record") {
					t.Fatalf("a refusal for good that does not say the record is missing: %q", got)
				}
				if row, _ := src.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted || src.moves.known("sb-kms") {
					t.Fatalf("ask %d (%q) stopped or fenced it: %s", i+1, got, row.Status)
				}
			}
		})
	}
}

// The target's check (ImportMove) on a worker has the same race: its copy
// of the feed, read before the record, said servers do not sign. It now
// reads the feed again before it keeps anything, which also leaves the
// copy saying they sign, so the moved sandbox's release goes to a server
// (confidential_release.go), not to this node's own row. One it cannot
// confirm keeps nothing and is retried; only the leader's "no record" is
// for good.
func TestConfidentialDiskMoveTargetOnAWorker(t *testing.T) {
	ctx := context.Background()
	cipher, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	for _, tc := range []struct {
		name    string
		edit    func(*feedMoveCluster)
		ok      bool
		forGood bool
	}{
		{name: "its copy of the feed was read before the record", ok: true},
		{name: "servers do not sign yet", edit: func(c *feedMoveCluster) { c.since = 0 }},
		{name: "the feed does not answer", edit: func(c *feedMoveCluster) { c.feedErr = errors.New("no server answered") }},
		{name: "the leader's placement has no record", edit: func(c *feedMoveCluster) { c.confidential = false }, forGood: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, srcRT, _ := kmsMoveWorker(t, "worker-a", cipher)
			srcRT.snapshot = []byte("ciphertext disk")
			kmsSandboxOn(t, src, "sb-kms")
			if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			srv := serveBundles(src, "worker-b")
			defer srv.Close()
			dst, dstRT, dstC := kmsFeedWorker(t, "worker-b", cipher)
			dstC.srv = srv
			readFeedBeforeTheRecord(t, dst, dstC)
			if tc.edit != nil {
				dstC.set(tc.edit)
			}
			err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil)
			if tc.ok {
				if err != nil {
					t.Fatalf("import: %v", err)
				}
				if !bytes.Equal(dstRT.imported, srcRT.snapshot) {
					t.Fatalf("the target got %d bytes of disk, want %d", len(dstRT.imported), len(srcRT.snapshot))
				}
				if !dst.currentSigningMode().on {
					t.Fatal("after the import the worker's copy still says servers do not sign: the moved sandbox's release would use this node's row")
				}
				return
			}
			if err == nil || errors.Is(err, runtime.ErrNotMovable) != tc.forGood {
				t.Fatalf("import = %v; want an error, a refusal for good %v", err, tc.forGood)
			}
			if _, err := dst.store.Get(ctx, "sb-kms"); err == nil || dstRT.imported != nil || dst.movesIn.held("sb-kms", time.Now()) {
				t.Fatalf("a refused import kept something: row err %v", err)
			}
			if _, err := dst.store.GetSandboxIdentity(ctx, "sb-kms"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a refused import kept the identity: %v", err)
			}
		})
	}
}
