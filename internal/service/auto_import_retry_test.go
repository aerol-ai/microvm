package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakePendingStore is a hand-rolled in-memory store covering only the
// surface AutoImportReconciler depends on. Concurrent-safe so the
// reconciler's bounded fan-out doesn't race the test.
type fakePendingStore struct {
	mu       sync.Mutex
	sandbox  map[string]*models.Sandbox
	pending  map[string]bool
	getErr   map[string]error
	setErr   error
	setCalls atomic.Int64
}

func newFakeStore() *fakePendingStore {
	return &fakePendingStore{
		sandbox: map[string]*models.Sandbox{},
		pending: map[string]bool{},
		getErr:  map[string]error{},
	}
}

func (f *fakePendingStore) seed(id string, pending bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sandbox[id] = &models.Sandbox{ID: id, AutoImportPending: pending}
	f.pending[id] = pending
}

func (f *fakePendingStore) seedDeleted(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending[id] = true
	f.getErr[id] = errors.New("sandbox vanished")
}

func (f *fakePendingStore) ListAutoImportPendingIDs(ctx context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.pending))
	for id, on := range f.pending {
		if on {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f *fakePendingStore) Get(ctx context.Context, id string) (*models.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.getErr[id]; err != nil {
		return nil, err
	}
	s, ok := f.sandbox[id]
	if !ok {
		return nil, errors.New("not found")
	}
	copy := *s
	copy.AutoImportPending = f.pending[id]
	return &copy, nil
}

func (f *fakePendingStore) SetAutoImportPending(ctx context.Context, id string, pending bool) error {
	f.setCalls.Add(1)
	if f.setErr != nil {
		return f.setErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending[id] = pending
	if s, ok := f.sandbox[id]; ok {
		s.AutoImportPending = pending
	}
	return nil
}

type fakeSpecResolver struct {
	mu    sync.Mutex
	specs map[string]*models.CreateSandboxRequest
	// err is a spec read that failed: a worker that reached no server.
	err error
}

func (r *fakeSpecResolver) GetSandboxSpec(_ context.Context, id string) (*models.CreateSandboxRequest, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, false, r.err
	}
	s, ok := r.specs[id]
	return s, ok, nil
}

func (r *fakeSpecResolver) set(id string, spec *models.CreateSandboxRequest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.specs[id] = spec
}

func eligibleSpec() *models.CreateSandboxRequest {
	return &models.CreateSandboxRequest{
		Image:                 "ghcr.io/aerol-ai/sandbox:v1",
		ImageDigest:           "sha256:aabbccdd",
		ImageRegistryRef:      "ghcr.io/aerol-ai/sandbox:v1",
		ImageDistributionMode: models.ImageDistributionExternalRegistry,
		Failover:              &models.Failover{Policy: models.FailoverPolicyRecreate},
	}
}

func runReconciler(t *testing.T, store *fakePendingStore, specs map[string]*models.CreateSandboxRequest, srv *httptest.Server) AutoImportReconcileStats {
	t.Helper()
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	r := NewAutoImportReconciler(imp, store, &fakeSpecResolver{specs: specs}, slog.Default(), 2)
	stats, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	return stats
}

func TestReconciler_SuccessClearsPending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importedReply("ghcr.io/aerol-ai/sandbox:v1--idle-90d"))
	}))
	defer srv.Close()

	store := newFakeStore()
	store.seed("sb-1", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}, srv)
	if stats.Succeeded != 1 || stats.Failed != 0 || stats.Skipped != 0 {
		t.Fatalf("stats = %+v, want 1/0/0", stats)
	}
	if store.pending["sb-1"] {
		t.Fatalf("pending flag not cleared after success")
	}
}

func TestReconciler_FailureLeavesPending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer srv.Close()

	store := newFakeStore()
	store.seed("sb-1", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}, srv)
	if stats.Failed != 1 {
		t.Fatalf("expected Failed=1, got %+v", stats)
	}
	if !store.pending["sb-1"] {
		t.Fatalf("pending flag must remain set on failure for next sweep")
	}
}

// A success reply that points outside this cluster's imported path is an
// AOCR bug. It must not reach the spec, and the row stays pending.
func TestReconciler_ForeignTargetRefNeverReachesSpec(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importResponse{Imported: true, TargetRef: "cluster/cl-other/_imported/ghcr.io/aerol-ai/sandbox:v1--idle-90d"})
	}))
	defer srv.Close()

	store := newFakeStore()
	store.seed("sb-1", true)
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	r := NewAutoImportReconciler(imp, store, &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}}, slog.Default(), 1)
	mut := &markImportedSpy{}
	r.SetSpecMutator(mut)
	stats, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if stats.Failed != 1 || mut.calls != 0 || !store.pending["sb-1"] {
		t.Fatalf("stats=%+v mutator calls=%d pending=%v, want 1 failed, no spec write, still pending", stats, mut.calls, store.pending["sb-1"])
	}
}

// The spec is written before the flag is cleared. A spec write that fails
// leaves the row pending, so the next sweep writes it again; cleared first,
// it was never retried.
func TestReconciler_SpecWriteBeforeFlagClear(t *testing.T) {
	var aocrCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aocrCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(importResponse{AlreadyPresent: true, TargetRef: "cluster/cl-prod-us-east/_imported/ghcr.io/aerol-ai/sandbox:v1--idle-90d"})
	}))
	defer srv.Close()
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	specs := &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}}

	t.Run("spec write fails, then lands", func(t *testing.T) {
		store := newFakeStore()
		store.seed("sb-1", true)
		r := NewAutoImportReconciler(imp, store, specs, slog.Default(), 1)
		mut := &markImportedSpy{err: errors.New("no leader")}
		r.SetSpecMutator(mut)
		stats, err := r.RunOnce(context.Background())
		if err != nil || stats.Failed != 1 || mut.calls != 1 || !store.pending["sb-1"] {
			t.Fatalf("err=%v stats=%+v writes=%d pending=%v, want 1 failed, 1 write, still pending", err, stats, mut.calls, store.pending["sb-1"])
		}
		mut.err = nil
		stats, err = r.RunOnce(context.Background())
		if err != nil || stats.Succeeded != 1 || mut.calls != 2 || store.pending["sb-1"] {
			t.Fatalf("err=%v stats=%+v writes=%d pending=%v, want 1 succeeded, 2 writes, cleared", err, stats, mut.calls, store.pending["sb-1"])
		}
	})
	t.Run("flag clear fails after the write", func(t *testing.T) {
		store := newFakeStore()
		store.seed("sb-1", true)
		store.setErr = errors.New("flag clear boom")
		specs := &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}}
		r := NewAutoImportReconciler(imp, store, specs, slog.Default(), 1)
		mut := &markImportedSpy{}
		r.SetSpecMutator(mut)
		calls := aocrCalls.Load()
		if got := r.retryOne(context.Background(), "sb-1"); got != retryFailed || mut.calls != 1 || !store.pending["sb-1"] {
			t.Fatalf("outcome=%v writes=%d pending=%v, want retryFailed after 1 write, still pending", got, mut.calls, store.pending["sb-1"])
		}
		// The next sweep reads the spec the first one wrote: it only drops
		// the flag, with no second import and no second write.
		imported := eligibleSpec()
		imported.ImageDistributionMode = models.ImageDistributionAOCRImported
		imported.ImageRegistryRef = mut.ref
		specs.set("sb-1", imported)
		store.setErr = nil
		stats, err := r.RunOnce(context.Background())
		if err != nil || stats.Skipped != 1 || stats.Succeeded != 0 || mut.calls != 1 || store.pending["sb-1"] || aocrCalls.Load() != calls+1 {
			t.Fatalf("err=%v stats=%+v writes=%d pending=%v AOCR calls=%d, want 1 skipped, still 1 write, cleared, 1 AOCR call",
				err, stats, mut.calls, store.pending["sb-1"], aocrCalls.Load()-calls)
		}
	})
	t.Run("spec read fails", func(t *testing.T) {
		store := newFakeStore()
		store.seed("sb-1", true)
		var logs bytes.Buffer
		specs := &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}, err: errors.New("no leader")}
		r := NewAutoImportReconciler(imp, store, specs, slog.New(slog.NewTextHandler(&logs, nil)), 1)
		mut := &markImportedSpy{}
		r.SetSpecMutator(mut)
		calls := aocrCalls.Load()
		stats, err := r.RunOnce(context.Background())
		if err != nil || stats.Failed != 1 || stats.Skipped != 0 || mut.calls != 0 || !store.pending["sb-1"] || aocrCalls.Load() != calls {
			t.Fatalf("err=%v stats=%+v writes=%d pending=%v AOCR calls=%d, want 1 failed, no import, no write, still pending",
				err, stats, mut.calls, store.pending["sb-1"], aocrCalls.Load()-calls)
		}
		if !strings.Contains(logs.String(), "spec read failed; retrying next sweep") {
			t.Fatalf("log %q, want the read failure", logs.String())
		}
	})
}

// A worker's spec write-back reads the spec again before it writes. A read
// that fails there must not count as "no spec, nothing to write": that
// cleared the flag and logged success with no spec written.
func TestReconciler_WriteBackReadFailureKeepsRowPending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(importResponse{AlreadyPresent: true, TargetRef: "cluster/cl-prod-us-east/_imported/ghcr.io/aerol-ai/sandbox:v1--idle-90d"})
	}))
	defer srv.Close()
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	for _, tc := range []struct {
		name    string
		lookErr error
		gone    bool
	}{
		{name: "write-back read fails", lookErr: errors.New("no leader")},
		{name: "write-back read finds no spec", gone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			c := &lookupSpecCluster{laggingSpecCluster: newLaggingSpecCluster(eligibleSpec(), 0), err: tc.lookErr}
			if tc.gone {
				c.spec, c.prev = nil, nil
			}
			svc := &Service{logger: logger}
			svc.AttachCluster(c)
			store := newFakeStore()
			store.seed("sb-1", true)
			specs := &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": eligibleSpec()}}
			r := NewAutoImportReconciler(imp, store, specs, logger, 1)
			r.SetSpecMutator(svc)
			stats, err := r.RunOnce(context.Background())
			if err != nil || stats.Failed != 1 || stats.Succeeded != 0 || !store.pending["sb-1"] || c.writes != 0 {
				t.Fatalf("err=%v stats=%+v pending=%v writes=%d, want 1 failed, still pending, no write", err, stats, store.pending["sb-1"], c.writes)
			}
			if strings.Contains(logs.String(), "auto-import retry: succeeded") {
				t.Fatalf("log claims success:\n%s", logs.String())
			}
			// One warning, worded for a caller that retries.
			if n := strings.Count(logs.String(), "level=WARN"); n != 1 || !strings.Contains(logs.String(), "spec write failed; retrying next sweep") {
				t.Fatalf("%d warnings, want 1 saying it retries:\n%s", n, logs.String())
			}
		})
	}
}

// serviceSpecResolver is the daemon's resolver: it reads through
// Service.LookupReplicatedSpec.
type serviceSpecResolver struct{ svc *Service }

func (r serviceSpecResolver) GetSandboxSpec(ctx context.Context, id string) (*models.CreateSandboxRequest, bool, error) {
	spec, err := r.svc.LookupReplicatedSpec(ctx, id)
	return spec, spec != nil, err
}

// A restarted server (a mixed node) reads its own replica, which lacks every
// sandbox placed since its last snapshot until it catches up; its LookupSpec
// answers ErrNotCaughtUp then. The row stays pending with no AOCR call and
// no write, and the read is not a warning per row: a fleet restart would
// otherwise log one for every pending row on every node. Once caught up, the
// next sweep imports it.
func TestReconciler_CatchingUpServerKeepsRowPending(t *testing.T) {
	var aocrCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aocrCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(importResponse{AlreadyPresent: true, TargetRef: "cluster/cl-prod-us-east/_imported/ghcr.io/aerol-ai/sandbox:v1--idle-90d"})
	}))
	defer srv.Close()
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	c := &lookupSpecCluster{laggingSpecCluster: newLaggingSpecCluster(eligibleSpec(), 0), err: cluster.ErrNotCaughtUp}
	svc := &Service{logger: logger}
	svc.AttachCluster(c)
	store := newFakeStore()
	store.seed("sb-1", true)
	r := NewAutoImportReconciler(imp, store, serviceSpecResolver{svc: svc}, logger, 1)
	r.SetSpecMutator(svc)

	stats, err := r.RunOnce(context.Background())
	if err != nil || stats.Failed != 1 || stats.Skipped != 0 || !store.pending["sb-1"] || aocrCalls.Load() != 0 || c.writes != 0 {
		t.Fatalf("catching up: err=%v stats=%+v pending=%v AOCR calls=%d writes=%d, want 1 failed, still pending, no AOCR call, no write",
			err, stats, store.pending["sb-1"], aocrCalls.Load(), c.writes)
	}
	if strings.Contains(logs.String(), "level=WARN") || strings.Contains(logs.String(), "succeeded") {
		t.Fatalf("catching up logged a warning or a success:\n%s", logs.String())
	}

	c.err = nil // caught up; set between sweeps, when no read runs
	stats, err = r.RunOnce(context.Background())
	if err != nil || stats.Succeeded != 1 || store.pending["sb-1"] || c.writes != 1 {
		t.Fatalf("caught up: err=%v stats=%+v pending=%v writes=%d, want 1 succeeded, cleared, 1 write", err, stats, store.pending["sb-1"], c.writes)
	}
}

// An imported tag over the registry limit can never be imported: the row is
// dropped with one warning, AOCR is never called, and the spec is untouched.
func TestReconciler_TooLongTagDropsRowOnce(t *testing.T) {
	const dgst = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("import endpoint hit for a tag past the limit")
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, image, digest string
		// suffix is the configured suffix when set; validImportCfg's otherwise.
		suffix string
	}{
		{name: "long tag", image: "ghcr.io/aerol-ai/sandbox:" + strings.Repeat("t", 120)}, // 120 + "--idle-90d" = 130
		// A digest alone is imported as "sha256-<hex>", 71 characters.
		// 71 + 58 = 129.
		{name: "digest only, 58-character suffix", image: "ghcr.io/aerol-ai/sandbox@" + dgst, digest: dgst, suffix: "--" + strings.Repeat("a", 56)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validImportCfg(srv.URL)
			if tc.suffix != "" {
				cfg.RetentionSuffix = tc.suffix
			}
			imp, err := NewAutoImporter(cfg)
			if err != nil {
				t.Fatalf("importer: %v", err)
			}
			spec := eligibleSpec()
			spec.Image = tc.image
			spec.ImageRegistryRef = spec.Image
			if tc.digest != "" {
				spec.ImageDigest = tc.digest
			}
			store := newFakeStore()
			store.seed("sb-1", true)
			var logs bytes.Buffer
			r := NewAutoImportReconciler(imp, store, &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": spec}}, slog.New(slog.NewTextHandler(&logs, nil)), 1)
			mut := &markImportedSpy{}
			r.SetSpecMutator(mut)
			for sweep := 1; sweep <= 2; sweep++ {
				if _, err := r.RunOnce(context.Background()); err != nil {
					t.Fatalf("sweep %d: %v", sweep, err)
				}
			}
			if store.pending["sb-1"] || mut.calls != 0 {
				t.Fatalf("pending=%v writes=%d, want the row dropped and no spec write", store.pending["sb-1"], mut.calls)
			}
			if n := strings.Count(logs.String(), "imported tag would be too long"); n != 1 {
				t.Fatalf("%d warnings over two sweeps, want 1:\n%s", n, logs.String())
			}
		})
	}
}

// A ref with a digest and no tag is imported under "sha256-<hex>", made
// from the request's digest. The fake AOCR checks the tag with
// ImportAPI.ts's TAG_PATTERN (it refused the empty tag sent before) and
// builds target_ref from the request as ImportAPI.ts does, so the reply
// must pass the exact target_ref check for the spec to get the copy's ref.
func TestReconciler_DigestOnlyRefImportsUnderDigestTag(t *testing.T) {
	const dgstHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const dgst = "sha256:" + dgstHex
	const wantRef = "aocr.aerol.ai/cluster/cl-prod-us-east/_imported/ghcr.io/org/app:sha256-" + dgstHex + "--idle-90d"
	aocrTagPattern := regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	var mu sync.Mutex
	var got importBody
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body importBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		got = body
		mu.Unlock()
		if !aocrTagPattern.MatchString(body.UpstreamTag) {
			http.Error(w, `{"error":"invalid upstream_tag"}`, http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importResponse{Imported: true, Digest: strings.ToLower(body.UpstreamDigest),
			TargetRef: "cluster/" + body.ClusterID + "/_imported/" + strings.ToLower(body.UpstreamHost) + "/" + body.UpstreamRepo + ":" + body.UpstreamTag + body.TargetTagSuffix})
	}))
	defer srv.Close()
	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("importer: %v", err)
	}
	for _, tc := range []struct{ name, ref, digest string }{
		{name: "digest only", ref: "ghcr.io/org/app@" + dgst, digest: dgst},
		{name: "upper-case hex", ref: "ghcr.io/org/app@sha256:" + strings.ToUpper(dgstHex), digest: "sha256:" + strings.ToUpper(dgstHex)},
		// AOCR fetches the request's digest; the copy is named for it.
		{name: "the ref names another digest", ref: "ghcr.io/org/app@sha256:" + strings.Repeat("f", 64), digest: dgst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := eligibleSpec()
			spec.Image = "ghcr.io/org/app@" + tc.digest
			spec.ImageRegistryRef = tc.ref
			spec.ImageDigest = tc.digest
			store := newFakeStore()
			store.seed("sb-1", true)
			r := NewAutoImportReconciler(imp, store, &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{"sb-1": spec}}, slog.Default(), 1)
			mut := &markImportedSpy{}
			r.SetSpecMutator(mut)
			stats, err := r.RunOnce(context.Background())
			if err != nil || stats.Succeeded != 1 || store.pending["sb-1"] || mut.ref != wantRef {
				t.Fatalf("err=%v stats=%+v pending=%v ref=%q, want 1 succeeded, cleared, ref %q", err, stats, store.pending["sb-1"], mut.ref, wantRef)
			}
			mu.Lock()
			defer mu.Unlock()
			if got.UpstreamTag != "sha256-"+dgstHex || got.UpstreamDigest != tc.digest {
				t.Fatalf("sent tag %q digest %q, want tag %q digest %q", got.UpstreamTag, got.UpstreamDigest, "sha256-"+dgstHex, tc.digest)
			}
		})
	}
}

func TestReconciler_NoSpecSkipsAndClears(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("import endpoint hit despite missing spec")
	}))
	defer srv.Close()

	store := newFakeStore()
	store.seed("sb-orphan", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{}, srv) // no spec for sb-orphan
	if stats.Skipped != 1 {
		t.Fatalf("expected Skipped=1, got %+v", stats)
	}
	if store.pending["sb-orphan"] {
		t.Fatalf("missing-spec rows must have their flag cleared to avoid infinite scan")
	}
}

func TestReconciler_FailoverNoneSkipsAndClears(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("import endpoint hit despite failover=none")
	}))
	defer srv.Close()

	spec := eligibleSpec()
	spec.Failover = &models.Failover{Policy: models.FailoverPolicyNone}
	store := newFakeStore()
	store.seed("sb-1", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-1": spec}, srv)
	if stats.Skipped != 1 {
		t.Fatalf("expected Skipped=1, got %+v", stats)
	}
	if store.pending["sb-1"] {
		t.Fatalf("non-recreate spec must clear the flag")
	}
}

func TestReconciler_AlreadyImportedSpecSkips(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("import endpoint hit despite mode=aocr_imported")
	}))
	defer srv.Close()

	spec := eligibleSpec()
	spec.ImageDistributionMode = models.ImageDistributionAOCRImported
	store := newFakeStore()
	store.seed("sb-1", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-1": spec}, srv)
	if stats.Skipped != 1 {
		t.Fatalf("expected Skipped=1, got %+v", stats)
	}
}

func TestReconciler_MissingDigestSkips(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("import endpoint hit despite missing digest")
	}))
	defer srv.Close()

	spec := eligibleSpec()
	spec.ImageDigest = ""
	store := newFakeStore()
	store.seed("sb-1", true)
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-1": spec}, srv)
	if stats.Skipped != 1 {
		t.Fatalf("expected Skipped=1, got %+v", stats)
	}
}

func TestReconciler_DeletedSandboxSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("import endpoint hit despite sandbox vanished")
	}))
	defer srv.Close()

	store := newFakeStore()
	store.seedDeleted("sb-gone")
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{"sb-gone": eligibleSpec()}, srv)
	if stats.Skipped != 1 {
		t.Fatalf("expected Skipped=1, got %+v", stats)
	}
}

func TestReconciler_BoundedConcurrency(t *testing.T) {
	var inFlight atomic.Int64
	var peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importedReply("ghcr.io/aerol-ai/sandbox:v1--idle-90d"))
	}))
	defer srv.Close()

	store := newFakeStore()
	specs := map[string]*models.CreateSandboxRequest{}
	for i := 0; i < 6; i++ {
		id := "sb-" + string(rune('a'+i))
		store.seed(id, true)
		specs[id] = eligibleSpec()
	}
	stats := runReconciler(t, store, specs, srv) // maxInFlight=2 in helper
	if stats.Succeeded != 6 {
		t.Fatalf("expected 6 succeeded, got %+v", stats)
	}
	if peak.Load() > 2 {
		t.Fatalf("peak concurrency %d > cap 2", peak.Load())
	}
}

func TestReconciler_EmptyListNoOp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("server should not be hit when no rows pending")
	}))
	defer srv.Close()

	store := newFakeStore()
	stats := runReconciler(t, store, map[string]*models.CreateSandboxRequest{}, srv)
	if stats.Scanned != 0 {
		t.Fatalf("scanned %d > 0 on empty store", stats.Scanned)
	}
}

func TestReconciler_NilImporterYieldsNoReconciler(t *testing.T) {
	r := NewAutoImportReconciler(nil, newFakeStore(), &fakeSpecResolver{}, slog.Default(), 0)
	if r != nil {
		t.Fatalf("expected nil reconciler when importer is nil, got %v", r)
	}
}

func TestParseUpstreamFromRegistryRef(t *testing.T) {
	cases := []struct {
		name, ref, image, host, repo, tag string
	}{
		{"prefers ref", "ghcr.io/foo/bar:v1", "", "ghcr.io", "foo/bar", "v1"},
		{"falls back to image", "", "ghcr.io/foo/bar:v1", "ghcr.io", "foo/bar", "v1"},
		{"no tag", "ghcr.io/foo/bar", "", "ghcr.io", "foo/bar", "latest"},
		{"dockerhub bare returns empty", "", "redis:7", "", "", ""},
		{"dockerhub library returns empty", "", "library/redis", "", "", ""},
		{"localhost host", "localhost:5000/foo:bar", "", "localhost:5000", "foo", "bar"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, r, tg := parseUpstreamFromRegistryRef(c.ref, c.image)
			if h != c.host || r != c.repo || tg != c.tag {
				t.Fatalf("got (%q,%q,%q) want (%q,%q,%q)", h, r, tg, c.host, c.repo, c.tag)
			}
		})
	}
}

// Auto-import reads a ref the way the pull, its credential and the tenant
// checks do (docker.ParseRegistryRepo). Each row is one ref shape: whether
// the reconciler asks AOCR for an import, and the host, repo and tag it
// sends. "before" notes what the older host rule of this file gave, where
// it differed.
func TestAutoImportRequestFromSpecRefShapes(t *testing.T) {
	const dgstHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const dgst = "sha256:" + dgstHex
	// dgstTag is the tag a digest alone is imported under.
	const dgstTag = "sha256-" + dgstHex
	upperDgst := "sha256:" + strings.ToUpper(dgstHex)
	otherDgst := "sha256:" + strings.Repeat("f", 64)
	sha512Dgst := "sha512:" + strings.Repeat("ab", 64)
	cases := []struct {
		name, ref, image string
		// digest is the spec's image_digest when set; dgst otherwise.
		digest          string
		ok              bool
		host, repo, tag string
	}{
		// Docker Hub: no host, so no import. Unchanged.
		{name: "bare name", ref: "alpine"},
		{name: "bare name with tag", ref: "alpine:3.20"},
		{name: "hub library path", ref: "library/redis"},
		{name: "hub user path", ref: "user/app:1"},
		// Docker Hub named by host: a request is built, as before. The
		// mirror does not front docker.io, so a pull of it never flags one.
		{name: "docker.io user", ref: "docker.io/user/app:1", ok: true, host: "docker.io", repo: "user/app", tag: "1"},
		// before: repo "alpine". Docker Hub's real name has "library/".
		{name: "docker.io one segment", ref: "docker.io/alpine:3.20", ok: true, host: "docker.io", repo: "library/alpine", tag: "3.20"},
		{name: "index.docker.io", ref: "index.docker.io/user/app:1", ok: true, host: "index.docker.io", repo: "user/app", tag: "1"},
		{name: "registry-1.docker.io", ref: "registry-1.docker.io/library/alpine:3.20", ok: true, host: "registry-1.docker.io", repo: "library/alpine", tag: "3.20"},
		// before: host "docker:", repo "/ghcr.io/org/app".
		{name: "docker:// prefix", ref: "docker://ghcr.io/org/app:v1", ok: true, host: "ghcr.io", repo: "org/app", tag: "v1"},
		// before: host "GHCR.IO" (AOCR lower-cases it, so the same import).
		{name: "upper-case host with dot", ref: "GHCR.IO/org/app:v1", ok: true, host: "ghcr.io", repo: "org/app", tag: "v1"},
		// Only the host is lower-cased. The repo and tag are sent as written:
		// lower-casing them would ask AOCR for another image than the one
		// the sandbox runs. before: host "GHCR.IO".
		{name: "upper-case host, repo and tag", ref: "GHCR.IO/Org/App:V1", ok: true, host: "ghcr.io", repo: "Org/App", tag: "V1"},
		// before: no host, so no import.
		{name: "upper-case host without dot", ref: "MYREG/org/app:v1", ok: true, host: "myreg", repo: "org/app", tag: "v1"},
		{name: "localhost with port", ref: "localhost:5000/app:1", ok: true, host: "localhost:5000", repo: "app", tag: "1"},
		// No tag and no digest: every engine reads the name at "latest", so
		// that is the tag sent. AOCR refuses an import with no tag.
		{name: "localhost", ref: "localhost/team/app", ok: true, host: "localhost", repo: "team/app", tag: "latest"},
		// The ":" of a port is never a tag.
		{name: "localhost with port, no tag", ref: "localhost:5000/app", ok: true, host: "localhost:5000", repo: "app", tag: "latest"},
		{name: "host and port", ref: "reg.example.com:5000/team/app:1.0", ok: true, host: "reg.example.com:5000", repo: "team/app", tag: "1.0"},
		{name: "name only", ref: "ghcr.io/org/app", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		{name: "name with latest written", ref: "ghcr.io/org/app:latest", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		{name: "docker.io one segment, no tag", ref: "docker.io/alpine", ok: true, host: "docker.io", repo: "library/alpine", tag: "latest"},
		{name: "upper-case host, no tag", ref: "MYREG/org/app", ok: true, host: "myreg", repo: "org/app", tag: "latest"},
		{name: "upper-case host with dot, no tag", ref: "GHCR.IO/Org/App", ok: true, host: "ghcr.io", repo: "Org/App", tag: "latest"},
		{name: "docker:// prefix, no tag", ref: "docker://ghcr.io/org/app", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		{name: "image only, no tag", image: "ghcr.io/org/app", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		// No engine pulls a name ending in a bare ":" or "@"; the reader
		// finds no tag and no digest in them, so they read like the name
		// alone.
		{name: "colon with no tag", ref: "ghcr.io/org/app:", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		{name: "at with no digest", ref: "ghcr.io/org/app@", ok: true, host: "ghcr.io", repo: "org/app", tag: "latest"},
		// A digest alone is sent as "sha256-" and the hex of the spec's
		// digest, the content AOCR fetches. "latest" would label the pinned
		// content with a tag the caller never named. before: no tag, which
		// AOCR refused on every sweep (and before that, repo "app@sha256"
		// and tag = the digest's hex).
		{name: "digest only", ref: "reg.example.com/app@" + dgst, ok: true, host: "reg.example.com", repo: "app", tag: dgstTag},
		{name: "docker:// prefix, digest only", ref: "docker://ghcr.io/org/app@" + dgst, ok: true, host: "ghcr.io", repo: "org/app", tag: dgstTag},
		// AOCR fetches the digest in lower case, so the tag is lower case:
		// two spellings of one digest name one copy.
		{name: "digest only, upper-case hex", ref: "reg.example.com/app@" + upperDgst, digest: upperDgst, ok: true, host: "reg.example.com", repo: "app", tag: dgstTag},
		// The ref's digest is not checked against image_digest. AOCR copies
		// the spec's digest, so the tag is made from it, not from the ref.
		{name: "digest only, the ref names another digest", ref: "reg.example.com/app@" + otherDgst, ok: true, host: "reg.example.com", repo: "app", tag: dgstTag},
		// AOCR takes only sha256 digests, so this one is still refused
		// there. It gets no tag, as before.
		{name: "digest only, not sha256", ref: "reg.example.com/app@" + sha512Dgst, digest: sha512Dgst, ok: true, host: "reg.example.com", repo: "app"},
		{name: "tag and digest, the ref names another digest", ref: "reg.example.com/app:1.0@" + otherDgst, ok: true, host: "reg.example.com", repo: "app", tag: "1.0"},
		// before: repo "app:1.0@sha256", tag = the digest's hex.
		{name: "tag and digest", ref: "reg.example.com/app:1.0@" + dgst, ok: true, host: "reg.example.com", repo: "app", tag: "1.0"},
		{name: "latest and digest", ref: "reg.example.com/app:latest@" + dgst, ok: true, host: "reg.example.com", repo: "app", tag: "latest"},
		// The mirror leaves its own host alone, so a pull of this never
		// flags an import. Read the same either way.
		{name: "AOCR mirror ref", ref: "mirror.aocr.aerol.ai/aocr/ghcr/org/app:v1", ok: true, host: "mirror.aocr.aerol.ai", repo: "aocr/ghcr/org/app", tag: "v1"},
		{name: "IPv6 host", ref: "[::1]:5000/app:1", ok: true, host: "[::1]:5000", repo: "app", tag: "1"},
		// before: host " ghcr.io", tag "v1 ".
		{name: "spaces around", ref: " ghcr.io/org/app:v1 ", ok: true, host: "ghcr.io", repo: "org/app", tag: "v1"},
		{name: "image when no ref", image: "ghcr.io/org/app:v1", ok: true, host: "ghcr.io", repo: "org/app", tag: "v1"},
		{name: "ref wins over image", ref: "library/redis", image: "ghcr.io/org/app:v1"},
		{name: "empty"},
		// Junk: never a request.
		{name: "only spaces", ref: "   "},
		{name: "host without repo", ref: "ghcr.io/"},
		{name: "docker.io without repo", ref: "docker.io/"},
		{name: "slash only", ref: "/"},
		{name: "colons only", ref: "::::"},
		// before: host "ghcr.io", repo "/app".
		{name: "empty path segment", ref: "ghcr.io//app"},
		// before: host "docker:", repo "/".
		{name: "docker:// alone", ref: "docker://"},
		// Not a registry pull. before: host "oci-archive:", "https:", "DOCKER:".
		{name: "oci-archive transport", ref: "oci-archive:/srv/app.tar"},
		{name: "https scheme", ref: "https://ghcr.io/org/app"},
		{name: "upper-case DOCKER://", ref: "DOCKER://ghcr.io/org/app"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			digest := c.digest
			if digest == "" {
				digest = dgst
			}
			req, ok := autoImportRequestFromSpec(&models.CreateSandboxRequest{
				Failover:         &models.Failover{Policy: models.FailoverPolicyRecreate},
				ImageDigest:      digest,
				Image:            c.image,
				ImageRegistryRef: c.ref,
			})
			if ok != c.ok || req.UpstreamHost != c.host || req.UpstreamRepo != c.repo || req.UpstreamTag != c.tag {
				t.Fatalf("ref %q image %q: got ok=%v (%q, %q, %q), want ok=%v (%q, %q, %q)",
					c.ref, c.image, ok, req.UpstreamHost, req.UpstreamRepo, req.UpstreamTag,
					c.ok, c.host, c.repo, c.tag)
			}
			if ok && req.UpstreamDigest != digest {
				t.Fatalf("digest %q, want %q", req.UpstreamDigest, digest)
			}
		})
	}
}
