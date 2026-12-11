package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
	"github.com/aerol-ai/microvm/pkg/models"
)

// catalogCluster records the chunk sequences a node publishes and serves back
// the last committed snapshot, standing in for the replicated FSM.
type catalogCluster struct {
	*cluster.Noop
	mu        sync.Mutex
	chunks    []cluster.ArtifactCatalogSnapshot
	snapshots int
	committed map[string]map[string]cluster.ArtifactCatalogRow // kind -> id -> row
	failing   bool                                             // refuse every publish
	readErr   error
	epochErr  error
	supersede bool              // answer every publish with ErrArtifactCatalogSuperseded
	epochs    map[string]int64  // kind\x00node -> committed epoch
	issued    map[string]int64  // kind\x00node -> last token handed out
	holders   map[string]string // kind\x00node -> who holds that token
	covered   map[string]bool   // kind -> this node claims coverage
}

func newCatalogCluster(self string) *catalogCluster {
	return &catalogCluster{
		Noop:      cluster.NewNoop(self, "http://"+self, ""),
		committed: map[string]map[string]cluster.ArtifactCatalogRow{},
		epochs:    map[string]int64{},
		covered:   map[string]bool{},
	}
}

func (c *catalogCluster) PublishArtifactCatalog(_ context.Context, chunk cluster.ArtifactCatalogSnapshot) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.supersede {
		return fmt.Errorf("%w: test", cluster.ErrArtifactCatalogSuperseded)
	}
	if c.failing {
		return errors.New("control plane unavailable")
	}
	c.chunks = append(c.chunks, chunk)
	if chunk.Withdraw {
		delete(c.committed, chunk.Kind)
		delete(c.committed, chunk.Kind+"\x00pending")
		c.covered[chunk.Kind] = false
		c.epochs[chunk.Kind+"\x00"+chunk.NodeID] = chunk.Epoch
		return nil
	}
	if chunk.First {
		c.committed[chunk.Kind+"\x00pending"] = map[string]cluster.ArtifactCatalogRow{}
	}
	pending := c.committed[chunk.Kind+"\x00pending"]
	if pending == nil {
		pending = map[string]cluster.ArtifactCatalogRow{}
		c.committed[chunk.Kind+"\x00pending"] = pending
	}
	for _, row := range chunk.Rows {
		pending[row.ID] = row
	}
	if chunk.Final {
		c.committed[chunk.Kind] = pending
		delete(c.committed, chunk.Kind+"\x00pending")
		c.epochs[chunk.Kind+"\x00"+chunk.NodeID] = chunk.Epoch
		c.covered[chunk.Kind] = true
		c.snapshots++
	}
	return nil
}

// AllocateArtifactCatalogEpoch issues a fencing token the way the authority
// does: a distinct, monotonic number per holder, and the same one back for a
// retry from a holder that already has one.
func (c *catalogCluster) AllocateArtifactCatalogEpoch(_ context.Context, kind, nodeID, holder string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epochErr != nil {
		return 0, c.epochErr
	}
	key := kind + "\x00" + nodeID
	if c.holders == nil {
		c.holders = map[string]string{}
	}
	if c.holders[key] == holder && c.issued[key] > 0 {
		return c.issued[key], nil
	}
	next := c.issued[key]
	if committed := c.epochs[key]; committed > next {
		next = committed
	}
	next++
	if c.issued == nil {
		c.issued = map[string]int64{}
	}
	c.issued[key] = next
	c.holders[key] = holder
	return next, nil
}

func (c *catalogCluster) ArtifactCatalog(_ context.Context, req cluster.ArtifactCatalogRequest) (cluster.ArtifactCatalogPage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return cluster.ArtifactCatalogPage{}, c.readErr
	}
	page := cluster.ArtifactCatalogPage{Authoritative: true}
	for id, row := range c.committed[req.Kind] {
		if row.Tenant != req.Tenant {
			continue
		}
		page.Rows = append(page.Rows, c.committed[req.Kind][id])
	}
	if c.covered[req.Kind] {
		page.Publishers = []string{c.SelfNodeID()}
	}
	return page, nil
}

// covers reports whether the node currently claims coverage of a kind — the
// thing that makes the aggregator skip it.
func (c *catalogCluster) covers(kind string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.covered[kind]
}

func (c *catalogCluster) publishedSnapshots() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshots
}

func (c *catalogCluster) rowIDs(kind string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.committed[kind]))
	for id := range c.committed[kind] {
		out = append(out, id)
	}
	return out
}

func newCatalogService(t *testing.T) (*Service, *catalogCluster) {
	t.Helper()
	st := openSealTestStore(t)
	cl := newCatalogCluster("worker-a")
	svc := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: cl}
	return svc, cl
}

// Publication was wired to a handful of call sites, so a create, a build
// finishing or a GC sweep left the catalogue advertising an inventory the
// node no longer had — and the aggregator skips a node it already covers, so
// nothing asked it again. Every inventory mutation marks the kind dirty and
// the reconciler publishes the inventory as it is now.
func TestTemplateInventoryMutationsReachTheCatalogue(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	// Create.
	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-1", Image: "alpine", Status: models.TemplateStatusPending}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 1 || got[0] != "tpl-1" {
		t.Fatalf("catalogue after create = %v, want the new template", got)
	}

	// Build status change: the row the catalogue advertises now says ready.
	if err := svc.setTemplateStatus(ctx, "tpl-1", models.TemplateStatusReady, "/rootfs.ext4", "", 1234); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	rows := cl.rowIDs(cluster.ArtifactKindTemplate)
	if len(rows) != 1 {
		t.Fatalf("catalogue = %v", rows)
	}
	cl.mu.Lock()
	payload := cl.committed[cluster.ArtifactKindTemplate]["tpl-1"].Payload
	cl.mu.Unlock()
	var published models.Template
	if err := json.Unmarshal(payload, &published); err != nil {
		t.Fatalf("decode published row: %v", err)
	}
	if published.Status != models.TemplateStatusReady {
		t.Fatalf("published status = %q; a build completing never reached the catalogue", published.Status)
	}

	// GC deletion.
	if err := svc.deleteTemplateRow(ctx, "tpl-1"); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 0 {
		t.Fatalf("catalogue after deletion = %v; the node still advertises an artifact it does not have", got)
	}
}

// An unchanged inventory must not re-enter the raft log on every tick.
func TestArtifactCatalogReconcileIsIdleWhenNothingChanged(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	svc.ReconcileArtifactCatalog(ctx)
	first := cl.publishedSnapshots()
	if first == 0 {
		t.Fatal("boot published nothing; an empty inventory is the answer that stops the fleet sweep")
	}
	svc.ReconcileArtifactCatalog(ctx)
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.publishedSnapshots(); got != first {
		t.Fatalf("published %d snapshots for an unchanged inventory, want %d", got, first)
	}
}

// A failed publication must be retried, not logged and forgotten: the node is
// already covered by its previous snapshot, so the aggregator will not ask it
// and nothing else would notice the inventory had moved on.
func TestArtifactCatalogPublishRetriesUntilItSucceeds(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	svc.ReconcileArtifactCatalog(ctx)
	committed := cl.publishedSnapshots()

	// The next publication cannot reach the control plane.
	cl.mu.Lock()
	cl.failing = true
	cl.mu.Unlock()
	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-late", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.publishedSnapshots(); got != committed {
		t.Fatalf("a failed publication committed a snapshot anyway (%d)", got)
	}

	// Transport recovers: the next pass publishes the inventory as it is now.
	cl.mu.Lock()
	cl.failing = false
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 1 || got[0] != "tpl-late" {
		t.Fatalf("catalogue after recovery = %v; the failed publication was never retried", got)
	}
}

// A publication that succeeds while the inventory moves on must not mark the
// node clean: the catalogue would then advertise the older snapshot with
// nothing scheduled to correct it.
func TestArtifactCatalogRepublishesWhenTheInventoryMovedMidPublish(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()
	svc.ReconcileArtifactCatalog(ctx)

	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-1", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	// The mutation lands while the publication of the previous inventory is
	// in flight — modelled by marking dirty again before the commit.
	revision, needed := svc.artifactCatalog.begin(cluster.ArtifactKindTemplate)
	if !needed {
		t.Fatal("the fixture no longer has anything to publish")
	}
	svc.MarkArtifactCatalogDirty(cluster.ArtifactKindTemplate)
	svc.artifactCatalog.commit(cluster.ArtifactKindTemplate, revision)

	if _, needed := svc.artifactCatalog.begin(cluster.ArtifactKindTemplate); !needed {
		t.Fatal("the node marked itself clean although its inventory moved while the publication was in flight")
	}
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 1 {
		t.Fatalf("catalogue = %v, want the current inventory", got)
	}
}

// A worker with no bundles for a tenant still answers for it: the publication
// covers the KIND, so an empty tenant does not send every list back to the
// fleet.
func TestJSBundleCatalogueCoversTenantsWithNothing(t *testing.T) {
	svc, _ := newCatalogService(t)
	bundleStore, err := jsbundle.NewStore(jsbundle.StoreConfig{Dir: filepath.Join(t.TempDir(), "bundles")})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetIsolateBundleStore(bundleStore)
	svc.cfg.EnableIsolate = true
	ctx := context.Background()

	svc.ReconcileArtifactCatalog(ctx)
	page, ok := svc.ClusterArtifactCatalog(ctx, cluster.ArtifactCatalogRequest{
		Kind:   cluster.ArtifactKindJSBundle,
		Tenant: "tenant-with-nothing",
	})
	if !ok {
		t.Fatal("catalogue read failed")
	}
	if len(page.Rows) != 0 {
		t.Fatalf("rows = %+v, want none", page.Rows)
	}
	if len(page.Publishers) != 1 {
		t.Fatalf("publishers = %v; a node that published an empty inventory has answered for this tenant", page.Publishers)
	}

	// An upload for one tenant is published with its tenancy on the row.
	tenantCtx := controlplane.ContextWithAccess(ctx, controlplane.Access{
		Identity: controlplane.Identity{OwnerRef: "tenant-a"},
	})
	created, err := svc.CreateJSBundle(tenantCtx, models.CreateJSBundleRequest{Name: "hook", Source: jsBundleSrc})
	if err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	mine, ok := svc.ClusterArtifactCatalog(ctx, cluster.ArtifactCatalogRequest{
		Kind:   cluster.ArtifactKindJSBundle,
		Tenant: "tenant-a",
	})
	if !ok || len(mine.Rows) != 1 || mine.Rows[0].ID != created.Digest {
		t.Fatalf("tenant-a catalogue = %+v ok=%v", mine.Rows, ok)
	}
	other, _ := svc.ClusterArtifactCatalog(ctx, cluster.ArtifactCatalogRequest{
		Kind:   cluster.ArtifactKindJSBundle,
		Tenant: "tenant-b",
	})
	if len(other.Rows) != 0 {
		t.Fatalf("tenant-b sees %+v; the catalogue must not disclose another tenant's digests", other.Rows)
	}
}

// Standalone mode has no control plane to publish to, and a failed read must
// not look like an empty catalogue: the caller falls back to the peer sweep.
func TestClusterArtifactCatalogFallsBackWhenUnavailable(t *testing.T) {
	st := openSealTestStore(t)
	standalone := &Service{cfg: config.Config{}, store: st}
	req := cluster.ArtifactCatalogRequest{Kind: cluster.ArtifactKindTemplate}
	if _, ok := standalone.ClusterArtifactCatalog(context.Background(), req); ok {
		t.Fatal("standalone mode reported a cluster catalogue")
	}
	standalone.ReconcileArtifactCatalog(context.Background())

	cl := newCatalogCluster("worker-a")
	cl.readErr = context.DeadlineExceeded
	clustered := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: cl}
	if _, ok := clustered.ClusterArtifactCatalog(context.Background(), req); ok {
		t.Fatal("an unreachable control plane reported a usable catalogue; the sweep must still run")
	}

	// A Noop cluster publishes nothing and reads nothing.
	noop := &Service{cfg: config.Config{EnableCluster: true}, store: st, cluster: cluster.NewNoop("node-a", "http://node-a", "")}
	noop.ReconcileArtifactCatalog(context.Background())
	if _, ok := noop.ClusterArtifactCatalog(context.Background(), req); ok {
		t.Fatal("a Noop cluster reported a catalogue")
	}
}

// An inventory that cannot be read is not an empty one: publishing an empty
// snapshot would tell the aggregator this node holds nothing.
func TestArtifactCatalogPublishSkipsWhenTheLocalListFails(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-1", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.Close(); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindTemplate {
			t.Fatal("published a template snapshot from a store that could not be read")
		}
	}
}

// An inventory larger than the catalogue's per-node cap is not published at
// all: the node stays uncovered and the aggregator keeps asking it, which is
// slower but never advertises a truncated inventory as a whole one.
func TestArtifactCatalogSkipsAnOversizedInventory(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	for i := range cluster.MaxArtifactCatalogRowsPerNode() + 1 {
		if err := svc.store.CreateTemplate(ctx, &models.Template{
			ID: fmt.Sprintf("tpl-%05d", i), Image: "alpine", Status: models.TemplateStatusReady,
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	svc.MarkArtifactCatalogDirty(cluster.ArtifactKindTemplate)
	svc.ReconcileArtifactCatalog(ctx)

	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindTemplate && len(chunk.Rows) > 0 {
			t.Fatal("an inventory over the per-node cap was published anyway")
		}
	}
}

// Rows the catalogue cannot represent are skipped without taking the rest of
// the inventory with them.
func TestArtifactCatalogSkipsUnusableRows(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	if err := svc.store.CreateTemplate(ctx, &models.Template{ID: "tpl-good", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	svc.MarkArtifactCatalogDirty(cluster.ArtifactKindTemplate)
	svc.ReconcileArtifactCatalog(ctx)
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 1 || got[0] != "tpl-good" {
		t.Fatalf("catalogue = %v, want the usable row", got)
	}

	// A nil / blank-id row never reaches the wire.
	rows, ok := svc.localArtifactRows(ctx, cluster.ArtifactKindTemplate)
	if !ok {
		t.Fatal("local inventory read failed")
	}
	for _, row := range rows {
		if row.ID == "" {
			t.Fatal("a row without an id was built for publication")
		}
	}
	if _, ok := svc.localArtifactRows(ctx, "not-a-kind"); ok {
		t.Fatal("an unknown kind reported a usable inventory")
	}
}

// A node with no bundle store publishes an empty bundle inventory rather than
// nothing: "this node holds no bundles" is what stops every tenant's list
// asking it again.
func TestArtifactCatalogPublishesEmptyBundleInventoryWithoutAStore(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()
	svc.ReconcileArtifactCatalog(ctx)

	published := false
	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindJSBundle && chunk.Final {
			published = true
		}
	}
	if !published {
		t.Fatal("a node without a bundle store published no bundle inventory at all")
	}
}

// A publisher takes its fencing token from the AUTHORITY, and stops
// publishing when it cannot get one: publishing without a token is how a
// replaced process takes ownership back.
func TestArtifactCatalogWaitsForItsFencingToken(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	cl.mu.Lock()
	cl.epochErr = errors.New("control plane unavailable")
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)
	if cl.publishedSnapshots() != 0 {
		t.Fatal("published without a fencing token from the authority")
	}

	cl.mu.Lock()
	cl.epochErr = nil
	cl.epochs[cluster.ArtifactKindTemplate+"\x00worker-a"] = 7
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)

	var epoch int64
	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindTemplate {
			epoch = chunk.Epoch
		}
	}
	if epoch != 8 {
		t.Fatalf("published under epoch %d, want the authority's 7 plus one", epoch)
	}
}

// A publication the authority refuses as superseded must retire the token and
// ask for a fresh one, not retry forever under an epoch it has moved past.
func TestArtifactCatalogReseedsAfterBeingSuperseded(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()
	svc.ReconcileArtifactCatalog(ctx)

	cl.mu.Lock()
	cl.supersede = true
	cl.epochs[cluster.ArtifactKindTemplate+"\x00worker-a"] = 42
	cl.mu.Unlock()
	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-1", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)

	cl.mu.Lock()
	cl.supersede = false
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)

	var epoch int64
	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindTemplate {
			epoch = chunk.Epoch
		}
	}
	if epoch != 43 {
		t.Fatalf("republished under epoch %d; a superseded publisher must re-seed from the authority (42) rather than reuse its stale token", epoch)
	}
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 1 || got[0] != "tpl-1" {
		t.Fatalf("catalogue = %v, want the current inventory", got)
	}
}

// Crossing the per-node cap after the node is already covered is the case
// that matters: the aggregator skips a covered node, so "peers will keep
// being asked" is false and the catalogue advertises an inventory the node
// no longer has, forever. Coverage has to be WITHDRAWN when it cannot be
// represented.
func TestArtifactCatalogWithdrawsCoverageWhenTheInventoryOverflows(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-first", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	if !cl.covers(cluster.ArtifactKindTemplate) {
		t.Fatal("the fixture never established coverage")
	}

	if err := svc.deleteTemplateRow(ctx, "tpl-first"); err != nil {
		t.Fatal(err)
	}
	for i := range cluster.MaxArtifactCatalogRowsPerNode() + 1 {
		if err := svc.createTemplateRow(ctx, &models.Template{
			ID: fmt.Sprintf("tpl-%05d", i), Image: "alpine", Status: models.TemplateStatusReady,
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	svc.ReconcileArtifactCatalog(ctx)
	svc.ReconcileArtifactCatalog(ctx)

	if cl.covers(cluster.ArtifactKindTemplate) {
		t.Fatal("the node still claims coverage with an inventory it cannot publish; the aggregator will never ask it again")
	}
	if got := cl.rowIDs(cluster.ArtifactKindTemplate); len(got) != 0 {
		t.Fatalf("catalogue still advertises %d rows from an inventory that cannot be represented", len(got))
	}
}

// The push reconciler is wired independently of the Service and writes the
// registry ref, digest and push state straight to SQLite — all of them fields
// the catalogue publishes. Without a seam, a successful push left the
// fleet-visible row saying "pending" with an empty reference, and nothing
// marked the kind dirty, so no maintenance pass repaired it.
func TestTemplatePushMetadataInvalidatesTheCatalogue(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	if err := svc.createTemplateRow(ctx, &models.Template{
		ID: "tpl-push", Image: "alpine", Status: models.TemplateStatusReady,
	}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)

	// The reconciler's own store surface, as the daemon wires it.
	pushStore := svc.TemplatePushStore(svc.store)
	if changed, err := svc.store.MarkTemplatePushPending(ctx, "tpl-push"); err != nil || !changed {
		t.Fatalf("mark pending = %v, %v", changed, err)
	}
	_, claimedAt, claimed, err := pushStore.ClaimTemplatePush(ctx, "tpl-push")
	if err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	if applied, err := pushStore.CompleteTemplatePush(ctx, "tpl-push", claimedAt, "", "aocr.example.com/tpl-push:latest", "sha256:abc"); err != nil || !applied {
		t.Fatalf("complete = %v, %v", applied, err)
	}
	svc.ReconcileArtifactCatalog(ctx)

	cl.mu.Lock()
	payload := cl.committed[cluster.ArtifactKindTemplate]["tpl-push"].Payload
	cl.mu.Unlock()
	var published models.Template
	if err := json.Unmarshal(payload, &published); err != nil {
		t.Fatalf("decode published row: %v", err)
	}
	if published.RegistryRef == "" || published.PushState != models.TemplatePushStateActive {
		t.Fatalf("published row = %+v; a successful push never reached the catalogue", published)
	}

	// The list surface a peer would read agrees.
	rows, err := svc.ListTemplates(ctx)
	if err != nil || len(rows) != 1 || rows[0].RegistryRef != published.RegistryRef {
		t.Fatalf("local rows = %+v err=%v", rows, err)
	}
}

// The withdrawal is a publication like any other: when the authority refuses
// it the node must re-seed its token and stay dirty, not believe its coverage
// is gone.
func TestArtifactCatalogWithdrawalIsRetriedAndReseeds(t *testing.T) {
	svc, cl := newCatalogService(t)
	ctx := context.Background()

	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-first", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}
	svc.ReconcileArtifactCatalog(ctx)
	for i := range cluster.MaxArtifactCatalogRowsPerNode() + 1 {
		if err := svc.createTemplateRow(ctx, &models.Template{
			ID: fmt.Sprintf("tpl-%05d", i), Image: "alpine", Status: models.TemplateStatusReady,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// The withdrawal cannot reach the control plane.
	cl.mu.Lock()
	cl.failing = true
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)
	if !cl.covers(cluster.ArtifactKindTemplate) {
		t.Fatal("coverage was dropped locally although the withdrawal never landed")
	}

	// The authority says the publisher is superseded: the token is retired.
	cl.mu.Lock()
	cl.failing = false
	cl.supersede = true
	cl.epochs[cluster.ArtifactKindTemplate+"\x00worker-a"] = 11
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)

	cl.mu.Lock()
	cl.supersede = false
	cl.mu.Unlock()
	svc.ReconcileArtifactCatalog(ctx)

	if cl.covers(cluster.ArtifactKindTemplate) {
		t.Fatal("the retried withdrawal never removed the stale coverage")
	}
	var lastEpoch int64
	for _, chunk := range cl.chunks {
		if chunk.Kind == cluster.ArtifactKindTemplate && chunk.Withdraw {
			lastEpoch = chunk.Epoch
		}
	}
	if lastEpoch != 12 {
		t.Fatalf("withdrew under epoch %d, want the authority's 11 plus one", lastEpoch)
	}
}

// The push seam forwards reads untouched, passes failures through, and is
// inert without a service.
func TestTemplatePushStoreSeamBehaviour(t *testing.T) {
	svc, _ := newCatalogService(t)
	ctx := context.Background()
	if err := svc.createTemplateRow(ctx, &models.Template{ID: "tpl-seam", Image: "alpine", Status: models.TemplateStatusReady}); err != nil {
		t.Fatal(err)
	}

	seam := svc.TemplatePushStore(svc.store)
	if _, err := seam.ListTemplatesPendingPush(ctx); err != nil {
		t.Fatalf("pending-push read through the seam: %v", err)
	}
	// A write that matches nothing is reported as such, not as a success.
	if _, _, claimed, err := seam.ClaimTemplatePush(ctx, "tpl-missing"); err != nil || claimed {
		t.Fatalf("claim of a missing row = %v, %v", claimed, err)
	}
	if applied, err := seam.ReleaseTemplatePush(ctx, "tpl-missing", time.Now(), models.TemplatePushStateError, "x"); err != nil || applied {
		t.Fatalf("release of a missing row = %v, %v", applied, err)
	}
	if applied, err := seam.CompleteTemplatePush(ctx, "tpl-missing", time.Now(), "", "ref", "sha256:x"); err != nil || applied {
		t.Fatalf("completion of a missing row = %v, %v", applied, err)
	}
	if changed, err := svc.store.MarkTemplatePushPending(ctx, "tpl-seam"); err != nil || !changed {
		t.Fatalf("mark pending = %v, %v", changed, err)
	}
	_, claimedAt, claimed, err := seam.ClaimTemplatePush(ctx, "tpl-seam")
	if err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	if applied, err := seam.ReleaseTemplatePush(ctx, "tpl-seam", claimedAt, models.TemplatePushStateError, "registry 502"); err != nil || !applied {
		t.Fatalf("release = %v, %v", applied, err)
	}

	var none *Service
	if got := none.TemplatePushStore(svc.store); got == nil {
		t.Fatal("a nil service must hand back the inner store rather than a nil seam")
	}
	if got := svc.TemplatePushStore(nil); got != nil {
		t.Fatal("wrapping a nil store produced a seam")
	}
}

// The publisher's identity has to distinguish a RETRY from a re-seed. A
// retry after a lost response must be answered with the token already
// issued — otherwise every lost response burns an epoch and the publisher's
// own in-flight chunks are fenced by its own retry. A re-seed after the
// authority refused the token must NOT be, or the publisher is handed back
// the number it was just refused and loops forever.
func TestArtifactCatalogHolderIdentityDistinguishesRetryFromReseed(t *testing.T) {
	svc, _ := newCatalogService(t)

	first := svc.artifactCatalogHolder(cluster.ArtifactKindTemplate)
	if first == "" {
		t.Fatal("no holder identity")
	}
	if again := svc.artifactCatalogHolder(cluster.ArtifactKindTemplate); again != first {
		t.Fatalf("holder changed between calls (%q -> %q); a retry would be issued a second token", first, again)
	}

	// A different kind is a different identity: the two catalogues are
	// fenced independently.
	if other := svc.artifactCatalogHolder(cluster.ArtifactKindJSBundle); other == first {
		t.Fatalf("both kinds published under holder %q; one kind's re-seed would re-token the other", other)
	}

	svc.artifactCatalog.retireEpoch(cluster.ArtifactKindTemplate)
	if reseed := svc.artifactCatalogHolder(cluster.ArtifactKindTemplate); reseed == first {
		t.Fatalf("holder is still %q after the authority refused the token; the re-seed is answered with the refused epoch", reseed)
	}
	// The untouched kind's retry stays idempotent.
	if other := svc.artifactCatalogHolder(cluster.ArtifactKindJSBundle); other != svc.artifactCatalogHolder(cluster.ArtifactKindJSBundle) {
		t.Fatal("the other kind's identity moved when this kind re-seeded")
	}
}

// A bundle listed right after it was uploaded must be in the list. In cluster
// mode the leader answers GET /v1/js-bundles for every worker that has
// published from the replicated catalogue, without asking the worker, and the
// maintenance tick republishes only every 30s, so a fresh upload was missing
// from the list (UC-105, UC-168) and a deleted one stayed in it. Upload and
// delete now publish before they return, as CreateTemplate does (#496).
func TestJSBundleUploadAndDeletePublishTheCatalogueBeforeReturning(t *testing.T) {
	svc, cl := newCatalogService(t)
	bundleStore, err := jsbundle.NewStore(jsbundle.StoreConfig{Dir: filepath.Join(t.TempDir(), "bundles")})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetIsolateBundleStore(bundleStore)
	svc.cfg.EnableIsolate = true
	ctx := context.Background()
	// The boot publish: from here on the aggregator answers for this node
	// from the catalogue alone.
	svc.ReconcileArtifactCatalog(ctx)

	created, err := svc.CreateJSBundle(ctx, models.CreateJSBundleRequest{Name: "fresh", Source: jsBundleSrc})
	if err != nil {
		t.Fatal(err)
	}
	if got := cl.rowIDs(cluster.ArtifactKindJSBundle); len(got) != 1 || got[0] != created.Digest {
		t.Fatalf("catalogue right after upload = %v, want [%s]: a list through the leader would miss it", got, created.Digest)
	}

	if err := svc.DeleteJSBundle(ctx, created.ModuleRef); err != nil {
		t.Fatal(err)
	}
	if got := cl.rowIDs(cluster.ArtifactKindJSBundle); len(got) != 0 {
		t.Fatalf("catalogue right after delete = %v, want none: a list through the leader would still show it", got)
	}

	// A publish failure must not fail the upload; the tick retries it.
	cl.mu.Lock()
	cl.failing = true
	cl.mu.Unlock()
	if _, err := svc.CreateJSBundle(ctx, models.CreateJSBundleRequest{Name: "later", Source: jsBundleSrc + "\n"}); err != nil {
		t.Fatalf("a catalogue publish failure failed the upload: %v", err)
	}
}
