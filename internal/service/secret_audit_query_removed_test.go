package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// deniedMembersCluster is stubMembersCluster with a deny set: the node ids
// the cluster deleted (a decommission, or `aerolvm delete node`).
type deniedMembersCluster struct {
	*stubMembersCluster
	denied map[string]bool
}

func (c *deniedMembersCluster) IsNodeDenied(id string) bool { return c.denied[id] }

// A moved sandbox keeps its old worker in AuditNodeIDs for good. Once that
// worker is deleted it never answers again: the page lists it under removed
// with a hint to read the export, apart from a node that is only down
// (missing, worth a retry). Either keeps the page partial.
func TestListSecretAuditMarksRemovedNodes(t *testing.T) {
	members := []cluster.Member{
		{NodeID: "node-self", APIURL: "http://self", Alive: true},
		{NodeID: "node-new", InternalURL: "https://new", Alive: true},
		{NodeID: "node-down", InternalURL: "https://down", Alive: false},
	}
	for _, tc := range []struct {
		name        string
		auditNodes  []string
		denied      map[string]bool
		wantMissing []string
		wantRemoved []string
		wantPartial bool
	}{
		{name: "moved: the old worker was deleted",
			auditNodes: []string{"node-old", "node-new"}, denied: map[string]bool{"node-old": true},
			wantRemoved: []string{"node-old"}, wantPartial: true},
		{name: "one deleted, one only down",
			auditNodes: []string{"node-old", "node-gone", "node-new", "node-down"}, denied: map[string]bool{"node-old": true, "node-gone": true},
			wantMissing: []string{"node-down"}, wantRemoved: []string{"node-gone", "node-old"}, wantPartial: true},
		{name: "not in the deny set: still missing, as before",
			auditNodes:  []string{"node-old", "node-new"},
			wantMissing: []string{"node-old"}, wantPartial: true},
		{name: "every node answered",
			auditNodes: []string{"node-self", "node-new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "state.db")
			st, err := storepkg.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			s := &Service{
				cfg:   config.Config{DBPath: dbPath},
				store: st,
				cluster: &deniedMembersCluster{
					stubMembersCluster: &stubMembersCluster{
						Noop:      cluster.NewNoop("node-self", "http://self", ""),
						members:   members,
						placement: cluster.Placement{SandboxID: "sb-moved", OwnerNodeID: "node-new", AuditNodeIDs: tc.auditNodes},
					},
					denied: tc.denied,
				},
				testAuditFetcher: &fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{
					"node-new": {Events: []cluster.AuditEventDTO{{Time: time.Unix(5, 0).UTC(), SandboxID: "sb-moved", EventID: "after-move"}}},
				}},
			}
			t.Cleanup(s.CloseSecretAuditSink)
			// An export is set up: the hint points at it.
			setAuditExporter(s, &maliciousOffsetExporter{})

			page, err := s.ListSecretAudit(context.Background(), "sb-moved", SecretAuditQuery{Limit: 10})
			if err != nil {
				t.Fatal(err)
			}
			cov := page.Coverage
			if !slices.Equal(cov.Missing, tc.wantMissing) || !slices.Equal(cov.Removed, tc.wantRemoved) || cov.Partial != tc.wantPartial {
				t.Fatalf("coverage = %+v, want missing %v removed %v partial %v", cov, tc.wantMissing, tc.wantRemoved, tc.wantPartial)
			}
			if len(tc.wantRemoved) > 0 != (cov.Hint != "") {
				t.Fatalf("hint %q with removed %v", cov.Hint, cov.Removed)
			}
			if cov.Hint != "" && (!strings.Contains(cov.Hint, "audit export") || !strings.Contains(cov.Hint, "aerolvm audit search") || !strings.Contains(cov.Hint, "--sandbox sb-moved")) {
				t.Fatalf("hint %q does not say where the records are", cov.Hint)
			}
			raw, err := json.Marshal(cov)
			if err != nil {
				t.Fatal(err)
			}
			// A page with nothing removed reads exactly as before.
			if len(tc.wantRemoved) == 0 && (strings.Contains(string(raw), `"removed"`) || strings.Contains(string(raw), `"hint"`)) {
				t.Fatalf("coverage JSON %s grew fields with nothing removed", raw)
			}
		})
	}
}

// namedBackend is an export connector that only has a name.
type namedBackend string

func (b namedBackend) Name() string                                  { return string(b) }
func (namedBackend) Export(context.Context, auditexport.Batch) error { return nil }
func (namedBackend) Healthy(context.Context) error                   { return nil }

// The hint speaks for this node only, so each sentence must hold whatever
// the removed nodes did: it never claims the records are lost, nor that
// they are in an export, outright. A connector that keeps records on the
// node (stdout, file) or a noop exporter is no off-node export.
func TestSecretAuditRemovedHint(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ex      controlplane.AuditExporter
		backend auditexport.Backend
		offNode bool
	}{
		{name: "no exporter"},
		{name: "the noop exporter", ex: controlplane.Noop().AuditExporter},
		{name: "a file connector: on this node", ex: &maliciousOffsetExporter{}, backend: namedBackend(auditexport.BackendFile)},
		{name: "a stdout connector: on this node", ex: &maliciousOffsetExporter{}, backend: namedBackend(auditexport.BackendStdout)},
		{name: "an s3 connector", ex: &maliciousOffsetExporter{}, backend: namedBackend(auditexport.BackendS3), offNode: true},
		{name: "a webhook connector", ex: &maliciousOffsetExporter{}, backend: namedBackend(auditexport.BackendWebhook), offNode: true},
		{name: "a programmatic exporter (a managed build)", ex: &maliciousOffsetExporter{}, offNode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{auditBackend: tc.backend}
			setAuditExporter(s, tc.ex)
			hint := s.secretAuditRemovedHint("sb-1")
			if !strings.Contains(hint, "aerolvm audit search --export <your export> --since <start> --sandbox sb-1") ||
				!strings.Contains(hint, "if ") || strings.Contains(hint, "no audit export is set up") {
				t.Fatalf("hint = %q: it must point at the search and hold either way", hint)
			}
			if got := !strings.Contains(hint, "this node has no off-node audit export"); got != tc.offNode {
				t.Fatalf("hint = %q: off-node export %v, want %v", hint, got, tc.offNode)
			}
			if !tc.offNode && !strings.Contains(hint, "if not, they were lost with them") {
				t.Fatalf("hint = %q: does not say the records may be gone", hint)
			}
		})
	}
}
