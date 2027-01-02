package service

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

type fakeAuditFetcher struct {
	pages map[string]cluster.AuditPeerPage
	errs  map[string]error
}

type boundedAuditFetcher struct {
	active atomic.Int32
	max    atomic.Int32
	delay  time.Duration
}

func (f *boundedAuditFetcher) FetchSandboxAuditFromPeer(ctx context.Context, _ string, _ string, _ int, _, _, _, _ string) (cluster.AuditPeerPage, error) {
	active := f.active.Add(1)
	defer f.active.Add(-1)
	for observed := f.max.Load(); active > observed && !f.max.CompareAndSwap(observed, active); observed = f.max.Load() {
	}
	timer := time.NewTimer(f.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return cluster.AuditPeerPage{}, ctx.Err()
	case <-timer.C:
		return cluster.AuditPeerPage{}, nil
	}
}

func (f *fakeAuditFetcher) FetchSandboxAuditFromPeer(_ context.Context, nodeID, _ string, _ int, _, _, _, _ string) (cluster.AuditPeerPage, error) {
	if err, ok := f.errs[nodeID]; ok {
		return cluster.AuditPeerPage{}, err
	}
	if page, ok := f.pages[nodeID]; ok {
		return page, nil
	}
	return cluster.AuditPeerPage{}, fmt.Errorf("unexpected peer %s", nodeID)
}

type stubMembersCluster struct {
	*cluster.Noop
	members   []cluster.Member
	placement cluster.Placement
	acl       cluster.AuditACL
	aclExists bool
}

func (s *stubMembersCluster) Members() []cluster.Member      { return s.members }
func (s *stubMembersCluster) LocalMembers() []cluster.Member { return s.Members() }
func (s *stubMembersCluster) PlacementOf(string) (cluster.Placement, bool) {
	return s.placement, s.placement.SandboxID != ""
}
func (s *stubMembersCluster) AuditACLForSandbox(context.Context, string, string) (cluster.AuditACL, bool, error) {
	return s.acl, s.aclExists, nil
}

func TestListSecretAuditLocalReturnsWrittenEvents(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	s := &Service{
		cfg:         config.Config{DBPath: dbPath, SecretAuditRetentionDays: 30},
		store:       st,
		cluster:     cluster.NewNoop("node-a", "http://a", ""),
		secretAudit: nil,
	}
	t.Cleanup(s.CloseSecretAuditSink)

	sink := s.secretAuditSink()
	emitSecretAudit(sink, "sb-1", "env:sb-1", "node-a", "corr-1", "", nil)
	emitSecretAudit(sink, "sb-other", "env:sb-other", "node-a", "corr-x", "", nil)
	if f, ok := sink.(*fileAuditSink); ok {
		f.Sync()
	}

	events, next, err := s.ListSecretAuditLocal(context.Background(), "sb-1", SecretAuditQuery{Limit: 100})
	if err != nil {
		t.Fatalf("ListSecretAuditLocal: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %+v", len(events), events)
	}
	if events[0].SandboxID != "sb-1" || events[0].CorrelationID != "corr-1" || events[0].NodeID != "node-a" {
		t.Fatalf("event = %+v", events[0])
	}
	if next != "" {
		t.Fatalf("nextCursor = %q, want empty", next)
	}
}

func TestListSecretAuditLocalPaginatesOutOfOrderInput(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := &Service{cfg: config.Config{DBPath: dbPath}, store: st}
	t.Cleanup(s.CloseSecretAuditSink)
	sink := s.secretAuditSink().(*fileAuditSink)
	// Relative to the real clock, not a fixed date: the sink keeps records
	// by their age against the real clock, so a fixed base drops out of the
	// window once real time passes it.
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := 49; i >= 0; i-- {
		sink.Emit(SecretAuditEvent{
			Time:          base.Add(time.Duration(i) * time.Second),
			SandboxID:     "sb-page",
			EventID:       fmt.Sprintf("event-%02d", i),
			CorrelationID: fmt.Sprintf("corr-%02d", i),
			Result:        secretAuditResultSuccess,
			Reason:        secretAuditReasonOK,
		})
	}
	sink.Sync()

	first, cursor, err := s.ListSecretAuditLocal(context.Background(), "sb-page", SecretAuditQuery{Limit: 10})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(first) != 10 || first[0].EventID != "event-00" || first[9].EventID != "event-09" || cursor == "" {
		t.Fatalf("first page = %+v, cursor=%q", first, cursor)
	}
	second, next, err := s.ListSecretAuditLocal(context.Background(), "sb-page", SecretAuditQuery{Limit: 10, Cursor: cursor})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(second) != 10 || second[0].EventID != "event-10" || second[9].EventID != "event-19" || next == "" {
		t.Fatalf("second page = %+v, cursor=%q", second, next)
	}
}

func TestListSecretAuditFanoutMergeCoveragePartial(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	noop := cluster.NewNoop("node-a", "http://self", "")
	s := &Service{
		cfg:   config.Config{DBPath: dbPath},
		store: st,
		cluster: &stubMembersCluster{
			Noop: noop,
			members: []cluster.Member{
				{NodeID: "node-a", APIURL: "http://self", Alive: true},
				{NodeID: "node-b", InternalURL: "https://peer-b.example", Alive: true},
				{NodeID: "node-c", InternalURL: "https://dead.invalid", Alive: true},
			},
			acl:       cluster.AuditACL{SandboxID: "sb-1", AuditNodeIDs: []string{"node-a", "node-b", "node-c"}},
			aclExists: true,
		},
		testAuditFetcher: &fakeAuditFetcher{
			pages: map[string]cluster.AuditPeerPage{
				"node-b": {Events: []cluster.AuditEventDTO{{
					Time: time.Unix(2, 0).UTC(), Actor: "node-b", SandboxID: "sb-1",
					Ref: "env:sb-1", Result: secretAuditResultSuccess, CorrelationID: "peer-corr", NodeID: "node-b",
				}}},
			},
			errs: map[string]error{
				"node-c": errors.New("dial timeout"),
			},
		},
	}
	t.Cleanup(s.CloseSecretAuditSink)

	emitSecretAudit(s.secretAuditSink(), "sb-1", "env:sb-1", "node-a", "local-corr", "", nil)
	if f := s.secretAuditFile; f != nil {
		f.Sync()
	}

	page, err := s.ListSecretAudit(context.Background(), "sb-1", SecretAuditQuery{Limit: 100})
	if err != nil {
		t.Fatalf("ListSecretAudit: %v", err)
	}
	if !page.Coverage.Partial {
		t.Fatalf("expected partial coverage: %+v", page.Coverage)
	}
	if len(page.Coverage.Missing) != 1 || page.Coverage.Missing[0] != "node-c" {
		t.Fatalf("missing = %v, want [node-c]", page.Coverage.Missing)
	}
	if len(page.Events) < 2 {
		t.Fatalf("events = %d, want >= 2: %+v", len(page.Events), page.Events)
	}
}

func TestListSecretAuditAfterDeleteTargetsRetainedOwnerHistory(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	noop := cluster.NewNoop("node-self", "http://self", "")
	s := &Service{
		cfg:   config.Config{DBPath: dbPath},
		store: st,
		cluster: &stubMembersCluster{
			Noop: noop,
			members: []cluster.Member{
				{NodeID: "node-self", APIURL: "http://self", Alive: true},
				{NodeID: "node-old", InternalURL: "https://old", Alive: true},
				{NodeID: "node-current", InternalURL: "https://current", Alive: true},
				{NodeID: "node-unrelated", InternalURL: "https://unrelated", Alive: true},
			},
			acl: cluster.AuditACL{
				SandboxID:    "sb-deleted",
				OwnerRef:     "tenant-a",
				AuditNodeIDs: []string{"node-old", "node-current"},
			},
			aclExists: true,
		},
		testAuditFetcher: &fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{
			"node-old":     {Events: []cluster.AuditEventDTO{{Time: time.Unix(1, 0), SandboxID: "sb-deleted", EventID: "old"}}},
			"node-current": {Events: []cluster.AuditEventDTO{{Time: time.Unix(2, 0), SandboxID: "sb-deleted", EventID: "current"}}},
		}},
	}
	t.Cleanup(s.CloseSecretAuditSink)

	page, err := s.ListSecretAudit(context.Background(), "sb-deleted", SecretAuditQuery{Limit: 100})
	if err != nil {
		t.Fatalf("ListSecretAudit: %v", err)
	}
	if page.Coverage.Partial || len(page.Coverage.Missing) != 0 {
		t.Fatalf("coverage = %+v, unrelated worker must not be queried", page.Coverage)
	}
	if len(page.Events) != 2 {
		t.Fatalf("events = %+v, want retained history from both prior owners", page.Events)
	}
}

func TestListSecretAuditTruncatedHistoryFailsWithoutFleetScan(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	noop := cluster.NewNoop("node-self", "http://self", "")
	s := &Service{
		cfg:   config.Config{DBPath: dbPath},
		store: st,
		cluster: &stubMembersCluster{
			Noop: noop,
			members: []cluster.Member{
				{NodeID: "node-self", APIURL: "http://self", Alive: true},
				{NodeID: "node-a", InternalURL: "https://a", Alive: true},
				{NodeID: "node-b", InternalURL: "https://b", Alive: true},
			},
			acl: cluster.AuditACL{
				SandboxID:           "sb-truncated",
				AuditNodeIDs:        []string{"node-a"},
				AuditNodesTruncated: true,
			},
			aclExists: true,
		},
		testAuditFetcher: &fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{
			"node-a": {},
			"node-b": {},
		}},
	}
	t.Cleanup(s.CloseSecretAuditSink)

	_, err = s.ListSecretAudit(context.Background(), "sb-truncated", SecretAuditQuery{})
	if !errors.Is(err, ErrSecretAuditIndexIncomplete) {
		t.Fatalf("ListSecretAudit error = %v, want ErrSecretAuditIndexIncomplete", err)
	}
}

func TestListSecretAuditFanoutHasBoundedWorkersAndCompleteCoverage(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const peerCount = 200
	members := make([]cluster.Member, 0, peerCount+1)
	members = append(members, cluster.Member{NodeID: "self", APIURL: "http://self", Alive: true})
	for i := range peerCount {
		members = append(members, cluster.Member{
			NodeID:      fmt.Sprintf("worker-%03d", i),
			InternalURL: fmt.Sprintf("https://worker-%03d", i),
			Alive:       true,
		})
	}
	auditNodes := make([]string, 0, peerCount)
	for i := range peerCount {
		auditNodes = append(auditNodes, fmt.Sprintf("worker-%03d", i))
	}
	fetcher := &boundedAuditFetcher{delay: 2 * time.Millisecond}
	s := &Service{
		cfg:   config.Config{DBPath: dbPath},
		store: st,
		cluster: &stubMembersCluster{
			Noop: cluster.NewNoop("self", "http://self", ""), members: members,
			acl: cluster.AuditACL{SandboxID: "sb-scale", AuditNodeIDs: auditNodes}, aclExists: true,
		},
		testAuditFetcher: fetcher,
	}
	t.Cleanup(s.CloseSecretAuditSink)

	page, err := s.ListSecretAudit(context.Background(), "sb-scale", SecretAuditQuery{})
	if err != nil {
		t.Fatalf("ListSecretAudit: %v", err)
	}
	if page.Coverage.Partial || len(page.Coverage.Answered) != peerCount+1 {
		t.Fatalf("coverage = %+v, want all peers plus self", page.Coverage)
	}
	if got := fetcher.max.Load(); got > secretAuditFanoutParallel {
		t.Fatalf("max concurrent fetches = %d, limit = %d", got, secretAuditFanoutParallel)
	}
}

// cancelingAuditFetcher ends the caller's context at its first call, so
// the context ends during the peer fan-out and never before it. Every
// call then returns the context's error.
type cancelingAuditFetcher struct {
	cancel context.CancelFunc
	calls  atomic.Int32
}

func (f *cancelingAuditFetcher) FetchSandboxAuditFromPeer(ctx context.Context, _ string, _ string, _ int, _, _, _, _ string) (cluster.AuditPeerPage, error) {
	f.calls.Add(1)
	f.cancel()
	<-ctx.Done()
	return cluster.AuditPeerPage{}, ctx.Err()
}

// The caller's context ending during the peer fan-out marks every peer
// that did not answer, and every peer not yet asked, as missing, and the
// query still answers with its local rows. The context ends at the fan-out's
// first peer call, not after a wall-clock 10 ms: that deadline also covered
// the local read, which runs first with the same context and took up to
// about 6 ms under -race on an idle machine, so a busy CI runner failed
// the query itself with "context deadline exceeded" (#2838).
func TestListSecretAuditDeadlineMarksUnscheduledPeersMissing(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const peerCount = 100
	members := make([]cluster.Member, 0, peerCount+1)
	members = append(members, cluster.Member{NodeID: "self", APIURL: "http://self", Alive: true})
	for i := range peerCount {
		members = append(members, cluster.Member{
			NodeID:      fmt.Sprintf("worker-%03d", i),
			InternalURL: fmt.Sprintf("https://worker-%03d", i),
			Alive:       true,
		})
	}
	auditNodes := make([]string, 0, peerCount)
	for i := range peerCount {
		auditNodes = append(auditNodes, fmt.Sprintf("worker-%03d", i))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetcher := &cancelingAuditFetcher{cancel: cancel}
	s := &Service{
		cfg:   config.Config{DBPath: dbPath},
		store: st,
		cluster: &stubMembersCluster{
			Noop: cluster.NewNoop("self", "http://self", ""), members: members,
			acl: cluster.AuditACL{SandboxID: "sb-timeout", AuditNodeIDs: auditNodes}, aclExists: true,
		},
		testAuditFetcher: fetcher,
	}
	t.Cleanup(s.CloseSecretAuditSink)

	page, err := s.ListSecretAudit(ctx, "sb-timeout", SecretAuditQuery{})
	if err != nil {
		t.Fatalf("ListSecretAudit: %v", err)
	}
	if fetcher.calls.Load() == 0 {
		t.Fatal("no peer was asked: the context must end during the fan-out")
	}
	if !page.Coverage.Partial || len(page.Coverage.Missing) != peerCount {
		t.Fatalf("coverage = %+v, every unanswered peer must be explicit", page.Coverage)
	}
	if !slices.Equal(page.Coverage.Answered, []string{"self"}) {
		t.Fatalf("answered = %v, want only this node", page.Coverage.Answered)
	}
}

func TestEmitSecretAuditCorrelationIDPresent(t *testing.T) {
	mem := &memSecretAuditSink{}
	emitSecretAudit(mem, "sb", "ref", "node-a", "explicit-id", "", nil)
	evs := mem.Events()
	if len(evs) != 1 || evs[0].CorrelationID != "explicit-id" || evs[0].NodeID != "node-a" {
		t.Fatalf("event = %+v", evs)
	}
	emitSecretAudit(mem, "sb", "ref", "node-a", "", "", nil)
	evs = mem.Events()
	if len(evs) != 2 || evs[1].CorrelationID == "" {
		t.Fatalf("auto correlation missing: %+v", evs[1])
	}
}

func TestPruneSecretAuditDropsOldLines(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	s := &Service{
		cfg:     config.Config{DBPath: dbPath, SecretAuditRetentionDays: 1},
		store:   st,
		cluster: cluster.NewNoop("node-a", "", ""),
	}
	t.Cleanup(s.CloseSecretAuditSink)

	sink := s.secretAuditSink().(*fileAuditSink)
	old := SecretAuditEvent{
		Time: time.Now().UTC().Add(-48 * time.Hour), SandboxID: "sb-1",
		Ref: "env:sb-1", Result: secretAuditResultSuccess, Reason: secretAuditReasonOK,
		CorrelationID: "old", Actor: "node-a", NodeID: "node-a",
	}
	fresh := SecretAuditEvent{
		Time: time.Now().UTC(), SandboxID: "sb-1",
		Ref: "env:sb-1", Result: secretAuditResultSuccess, Reason: secretAuditReasonOK,
		CorrelationID: "new", Actor: "node-a", NodeID: "node-a",
	}
	sink.Emit(old)
	sink.Emit(fresh)
	sink.Sync()

	if err := s.PruneSecretAudit(context.Background()); err != nil {
		t.Fatalf("PruneSecretAudit: %v", err)
	}
	events, _, err := s.ListSecretAuditLocal(context.Background(), "sb-1", SecretAuditQuery{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(events) != 1 || events[0].CorrelationID != "new" {
		t.Fatalf("after prune: %+v", events)
	}
	raw, _ := os.ReadFile(sink.path)
	if len(raw) == 0 {
		t.Fatal("expected rewritten file")
	}
}

func TestListSecretAuditRequiresSandboxLocallyForOwnerScope(t *testing.T) {
	// Smoke: create sandbox then audit — used by handler tests too.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storepkg.Open(dbPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := &Service{cfg: config.Config{DBPath: dbPath}, store: st, cluster: cluster.NewNoop("n", "", "")}
	t.Cleanup(s.CloseSecretAuditSink)
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: "sb-own", Image: "alpine", Status: models.SandboxStatusStarted,
		CPU: 1, MemoryMB: 512, Runtime: models.RuntimeDocker, OwnerRef: "acme",
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	page, err := s.ListSecretAudit(context.Background(), "sb-own", SecretAuditQuery{})
	if err != nil {
		t.Fatalf("ListSecretAudit: %v", err)
	}
	if page.Coverage.Partial {
		t.Fatalf("single-node should not be partial: %+v", page.Coverage)
	}
}

func TestListSecretAuditRejectsCorruptLocalEvidence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := `{"time":"2026-01-01T00:00:00Z","sandbox_id":"sb","event_id":"legacy","result":"success"}` + "\n"
	if err := os.WriteFile(filepath.Join(auditDir, secretAuditFileName), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: dbPath}, secretAudit: unavailableSecretAuditSink{}}
	if _, _, err := svc.ListSecretAuditLocal(context.Background(), "sb", SecretAuditQuery{}); err == nil || !strings.Contains(err.Error(), "integrity verification") {
		t.Fatalf("corrupt evidence query error = %v", err)
	}
}

func TestListSecretAuditRevalidatesPeerScopeAndCursor(t *testing.T) {
	base := time.Unix(1_900_000_000, 0).UTC()
	boundary := SecretAuditEvent{Time: base, EventID: "middle", SandboxID: "sb", IncarnationID: "inc-current", Kind: secretAuditKindEgress}
	valid := SecretAuditEvent{Time: base.Add(time.Second), EventID: "valid", SandboxID: "sb", IncarnationID: "inc-current", Kind: secretAuditKindEgress}
	gap := SecretAuditEvent{Time: base.Add(2 * time.Second), EventID: "gap", Kind: secretAuditKindGap, Result: secretAuditResultGap}
	peerEvents := []cluster.AuditEventDTO{
		{Time: base.Add(time.Second), EventID: "foreign-sandbox", SandboxID: "other", IncarnationID: "inc-current", Kind: secretAuditKindEgress},
		{Time: base.Add(time.Second), EventID: "foreign-incarnation", SandboxID: "sb", IncarnationID: "inc-old", Kind: secretAuditKindEgress},
		{Time: base.Add(time.Second), EventID: "wrong-kind", SandboxID: "sb", IncarnationID: "inc-current", Kind: secretAuditKindSecretOpen},
		{Time: base.Add(-time.Second), EventID: "before", SandboxID: "sb", IncarnationID: "inc-current", Kind: secretAuditKindEgress},
		{Time: base, EventID: "aardvark", SandboxID: "sb", IncarnationID: "inc-current", Kind: secretAuditKindEgress},
		valid,
		gap,
	}
	svc := &Service{
		cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")},
		cluster: &stubMembersCluster{
			Noop:      cluster.NewNoop("self", "http://self", ""),
			members:   []cluster.Member{{NodeID: "self", Alive: true}, {NodeID: "peer", Alive: true, InternalURL: "https://peer"}},
			placement: cluster.Placement{SandboxID: "sb", IncarnationID: "inc-current", AuditNodeIDs: []string{"self", "peer"}},
		},
		testAuditFetcher: &fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{"peer": {Events: peerEvents}}},
	}
	t.Cleanup(svc.CloseSecretAuditSink)
	page, err := svc.ListSecretAudit(context.Background(), "sb", SecretAuditQuery{
		Limit: 10, Cursor: formatSecretAuditCursor(boundary), Kind: secretAuditKindEgress, IncarnationID: "inc-current",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 2 || page.Events[0].EventID != valid.EventID || page.Events[1].EventID != gap.EventID {
		t.Fatalf("peer scope revalidation returned %+v", page.Events)
	}
	if page.Coverage.Partial || len(page.Coverage.Answered) != 2 {
		t.Fatalf("coverage = %+v", page.Coverage)
	}
}

func TestSecretAuditQueryHelpersAndNilPath(t *testing.T) {
	if got := (*Service)(nil).secretAuditPath(); got != "" {
		t.Fatalf("nil audit path = %q", got)
	}
	if got := (*Service)(nil).auditPeerFetcher(); got != nil {
		t.Fatalf("nil audit fetcher = %T", got)
	}
	if _, _, err := parseSecretAuditCursor("2026-01-01T00:00:00Z"); err == nil {
		t.Fatal("cursor without compound event key was accepted")
	}
	if ts, key, err := parseSecretAuditCursor(""); err != nil || !ts.IsZero() || key != "" {
		t.Fatalf("blank cursor = %v %q %v", ts, key, err)
	}
	h := secretAuditEventMaxHeap{{EventID: "a"}, {EventID: "b"}}
	heap.Init(&h)
	if got := heap.Pop(&h).(SecretAuditEvent); got.EventID == "" || len(h) != 1 {
		t.Fatalf("heap pop = %+v remaining=%d", got, len(h))
	}
}

func TestOpenSecretAuditSnapshotStopsAtCompleteAppendBoundary(t *testing.T) {
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}}
	sink := svc.secretAuditSink().(*fileAuditSink)
	t.Cleanup(svc.CloseSecretAuditSink)
	if err := sink.EmitDurable(SecretAuditEvent{EventID: "before-snapshot", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	f, snap, err := svc.openSecretAuditSnapshot(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := sink.EmitDurable(SecretAuditEvent{EventID: "after-snapshot", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, snap.size))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "before-snapshot") || strings.Contains(string(raw), "after-snapshot") {
		t.Fatalf("snapshot boundary leaked concurrent append: %s", raw)
	}
	if _, _, err := svc.openSecretAuditSnapshot(filepath.Join(t.TempDir(), "missing")); !os.IsNotExist(err) {
		t.Fatalf("missing snapshot error = %v", err)
	}
}

// A sandbox's audit coverage names nodes only to an operator role: a caller
// with host powers (the operator, a fleet admin, a peer node, an internal
// call) or the fleet auditor. Every other reader is a tenant, and tenants
// never see node names: each id becomes a label for this page, the same in
// the lists and in the hint, with the lists as long as before and an empty
// list still empty. No tenant can claim the auditor's view: an auditor bound
// to one team, a sandbox token and work marked without host powers all get
// labels.
func TestListSecretAuditCoverageHidesNodeNamesFromTenants(t *testing.T) {
	recorded := []cluster.AuditHandoff{{From: "node-old", To: "node-new", Handoff: strings.Repeat("a", 64), Records: 4, Complete: true, Index: 9}}
	s := &Service{
		cfg: config.Config{EnableCluster: true},
		cluster: &deniedMembersCluster{
			stubMembersCluster: &stubMembersCluster{
				Noop: cluster.NewNoop("node-self", "http://self", ""),
				members: []cluster.Member{{NodeID: "node-self", Alive: true}, {NodeID: "node-new", InternalURL: "https://new", Alive: true},
					{NodeID: "node-slow", InternalURL: "https://slow", Alive: true}},
				placement: cluster.Placement{SandboxID: "sb-moved", OwnerNodeID: "node-new", AuditNodeIDs: []string{"node-old", "node-new", "node-slow"},
					AuditHandoffs: recorded},
			},
			denied: map[string]bool{"node-old": true},
		},
		// node-new took the move in and has since dropped it, so node-old
		// stays removed and both hints name it.
		testAuditFetcher: &fakeCarriedFetcher{
			fakeAuditFetcher: fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{"node-new": {}},
				errs: map[string]error{"node-slow": errors.New("dial timeout")}},
			carried: map[string][]cluster.AuditCarriedSource{"node-new": {{NodeID: "node-old", Complete: true, Handoffs: []string{strings.Repeat("b", 64)}}}},
		},
	}
	t.Cleanup(s.CloseSecretAuditSink)
	read := func(ctx context.Context) SecretAuditCoverage {
		t.Helper()
		page, err := s.ListSecretAudit(ctx, "sb-moved", SecretAuditQuery{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return page.Coverage
	}
	nodes := []string{"node-self", "node-new", "node-slow", "node-old"}
	bg := context.Background()
	fleetAuditor := controlplane.Access{Role: controlplane.RoleAuditor, Fleet: true, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_audit"}}
	for name, ctx := range map[string]context.Context{
		"internal call": bg,
		"operator":      controlplane.ContextWithAccess(bg, controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator}}),
		"fleet admin":   controlplane.ContextWithAccess(bg, controlplane.Access{Role: controlplane.RoleAdmin, Fleet: true}),
		"fleet auditor": controlplane.ContextWithAccess(bg, fleetAuditor),
	} {
		cov := read(ctx)
		if !slices.Equal(cov.Missing, []string{"node-slow"}) || !slices.Equal(cov.Removed, []string{"node-old"}) ||
			!strings.Contains(cov.Hint, "from node-old to node-new") || !strings.Contains(cov.Hint, "(it did from node-old)") {
			t.Fatalf("%s: coverage %+v, want the real ids", name, cov)
		}
	}
	team := func(role controlplane.Role) controlplane.Access {
		return controlplane.Access{Identity: controlplane.Identity{OwnerRef: "tenant-a"}, Role: role, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_team"}}
	}
	fleet := func(role controlplane.Role) controlplane.Access {
		return controlplane.Access{Role: role, Fleet: true, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_fleet"}}
	}
	sandboxToken := fleetAuditor
	sandboxToken.Principal = controlplane.Principal{Kind: controlplane.PrincipalSandboxToken, ID: "sbt_1"}
	for name, ctx := range map[string]context.Context{
		"team viewer":  controlplane.ContextWithAccess(bg, team(controlplane.RoleViewer)),
		"team runner":  controlplane.ContextWithAccess(bg, team(controlplane.RoleRunner)),
		"fleet viewer": controlplane.ContextWithAccess(bg, fleet(controlplane.RoleViewer)),
		"fleet runner": controlplane.ContextWithAccess(bg, fleet(controlplane.RoleRunner)),
		// Misbindings and claims a tenant could try: none reads real ids.
		"auditor bound to one team":                 controlplane.ContextWithAccess(bg, team(controlplane.RoleAuditor)),
		"admin bound to one team":                   controlplane.ContextWithAccess(bg, team(controlplane.RoleAdmin)),
		"sandbox token claiming the auditor":        controlplane.ContextWithAccess(bg, sandboxToken),
		"fleet auditor in work without host powers": controlplane.ContextWithoutHostPowers(controlplane.ContextWithAccess(bg, fleetAuditor)),
	} {
		cov := read(ctx)
		all := strings.Join(append(append(append([]string{cov.Hint}, cov.Answered...), cov.Missing...), cov.Removed...), " ")
		for _, id := range nodes {
			if strings.Contains(all, id) {
				t.Fatalf("%s: coverage %+v names %s", name, cov, id)
			}
		}
		if len(cov.Answered) != 2 || len(cov.Missing) != 1 || len(cov.Removed) != 1 || !cov.Partial {
			t.Fatalf("%s: coverage %+v, want 2 answered, 1 missing, 1 removed", name, cov)
		}
		removed := cov.Removed[0]
		if !strings.HasPrefix(removed, "hidden-node-") || !strings.Contains(cov.Hint, "from "+removed+" to ") ||
			!strings.Contains(cov.Hint, "(it did from "+removed+")") || slices.Contains(cov.Answered, removed) {
			t.Fatalf("%s: removed %q is not the label the hint uses: %+v", name, removed, cov)
		}
	}
	if newAuditNodeNames(controlplane.ContextWithAccess(bg, controlplane.Access{Role: controlplane.RoleViewer}), SecretAuditCoverage{}, true).list(nil) != nil {
		t.Fatal("an empty list must stay nil for a tenant, so the page reads as before")
	}
}

// A single node has no layout to hide: its audit page names it "standalone"
// for every reader, a viewer included, as before the labels.
func TestListSecretAuditCoverageSingleNodeKeepsStandalone(t *testing.T) {
	s := &Service{cluster: cluster.NewNoop("standalone", "", "")}
	t.Cleanup(s.CloseSecretAuditSink)
	viewer := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Identity: controlplane.Identity{OwnerRef: "tenant-a"}, Role: controlplane.RoleViewer})
	page, err := s.ListSecretAudit(viewer, "sb-1", SecretAuditQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(page.Coverage.Answered, []string{"standalone"}) || page.Coverage.Partial {
		t.Fatalf("coverage = %+v, want answered [standalone]", page.Coverage)
	}
}
