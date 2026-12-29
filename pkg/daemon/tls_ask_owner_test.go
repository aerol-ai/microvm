package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// stubOwnerCluster embeds *cluster.Noop for the rest of cluster.Client and
// answers OwnerOf from a map, as a server's FSM would.
type stubOwnerCluster struct {
	*cluster.Noop
	names  map[string]string // the FSM's custom-domain index
	owners map[string]cluster.OwnerInfo
	errs   map[string]error
	calls  int
}

func (s *stubOwnerCluster) ResolveCustomDomain(hostname string) (string, bool) {
	id, ok := s.names[hostname]
	return id, ok
}

func (s *stubOwnerCluster) OwnerOf(sandboxID string) (cluster.OwnerInfo, error) {
	s.calls++
	if err := s.errs[sandboxID]; err != nil {
		return cluster.OwnerInfo{}, err
	}
	o, ok := s.owners[sandboxID]
	if !ok {
		return cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
	}
	return o, nil
}

// The ask's owner check is on only where it is needed and cheap (#2624):
// cluster mode on a server, which reads the FSM in memory. Cluster mode
// off (single node) and agent nodes (worker or ingress without the server
// role) get none, so their asks answer as before.
func TestTLSAskOwnerWiring(t *testing.T) {
	stub := func() *stubOwnerCluster {
		return &stubOwnerCluster{Noop: cluster.NewNoop("n1", "http://n1", "")}
	}
	for _, tc := range []struct {
		name    string
		cluster bool
		role    string
		want    bool
	}{
		{"single node", false, "", false},
		{"single node, mixed role set", false, config.NodeRoleMixed, false},
		{"cluster, mixed node", true, config.NodeRoleMixed, true},
		{"cluster, server", true, config.NodeRoleServer, true},
		{"cluster, server and worker", true, "server,worker", true},
		{"cluster, worker agent", true, config.NodeRoleWorker, false},
		{"cluster, ingress agent", true, config.NodeRoleIngress, false},
		{"cluster, worker and ingress agent", true, "worker,ingress", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := stub()
			got := tlsAskOwner(config.Config{EnableCluster: tc.cluster, NodeRole: tc.role}, cl)
			if (got != nil) != tc.want {
				t.Fatalf("owner check wired = %v, want %v", got != nil, tc.want)
			}
		})
	}
	if got := tlsAskOwner(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, nil); got != nil {
		t.Fatal("owner check wired with no cluster client")
	}
}

// clusterSandboxOwner reads the placement's owner: this node's is true,
// another node's is false, and no placement or an orphaned one is an
// error, which the ask turns into a 503 without caching it.
func TestClusterSandboxOwner(t *testing.T) {
	cl := &stubOwnerCluster{
		Noop: cluster.NewNoop("n1", "http://n1", ""),
		owners: map[string]cluster.OwnerInfo{
			"sb-here":  {NodeID: "n1", IsSelf: true},
			"sb-there": {NodeID: "n2"},
		},
		errs: map[string]error{"sb-orphan": cluster.ErrOrphaned},
	}
	owner := tlsAskOwner(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, cl)
	for _, tc := range []struct {
		id      string
		want    bool
		wantErr error
	}{
		{"sb-here", true, nil},
		{"sb-there", false, nil},
		{"sb-new", false, cluster.ErrUnknownSandbox},
		{"sb-orphan", false, cluster.ErrOrphaned},
	} {
		got, err := owner.OwnsSandbox(tc.id)
		if got != tc.want || !errors.Is(err, tc.wantErr) {
			t.Fatalf("OwnsSandbox(%s) = %v, %v; want %v, %v", tc.id, got, err, tc.want, tc.wantErr)
		}
	}
	if cl.calls != 4 {
		t.Fatalf("OwnerOf called %d times, want 4", cl.calls)
	}
}

// The daemon's ask handler gets the owner check through tlsAskDeps: on a
// server in cluster mode a name another node owns is refused and this
// node's own name passes; with cluster mode off both pass, as before.
func TestTLSAskDepsWireTheOwnerCheck(t *testing.T) {
	newCluster := func() *stubOwnerCluster {
		return &stubOwnerCluster{
			Noop:  cluster.NewNoop("n1", "http://n1", ""),
			names: map[string]string{"here.acme.com": "sb-here", "there.acme.com": "sb-there"},
			owners: map[string]cluster.OwnerInfo{
				"sb-here":  {NodeID: "n1", IsSelf: true},
				"sb-there": {NodeID: "n2"},
			},
		}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want map[string]int
	}{
		{"cluster server", config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer},
			map[string]int{"here.acme.com": http.StatusOK, "there.acme.com": http.StatusForbidden}},
		{"single node", config.Config{},
			map[string]int{"here.acme.com": http.StatusOK, "there.acme.com": http.StatusOK}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := ingressproxy.NewTLSAskHandler(tlsAskDeps(tc.cfg, newCluster(), nil, logger, nil, nopIssuanceObserver{}))
			for host, want := range tc.want {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, ingressproxy.TLSAskPath+"?domain="+url.QueryEscape(host), nil))
				if w.Code != want {
					t.Fatalf("%s: got %d, want %d", host, w.Code, want)
				}
			}
		})
	}
}

type nopIssuanceObserver struct{}

func (nopIssuanceObserver) Started(string) {}

// An agent (a worker or ingress node without the server role) gets no
// owner check, and needs none (#2624): its ask already refuses a name whose
// sandbox runs elsewhere. Its resolver asks the cluster first, and an
// agent's cluster client answers no name (cluster.Agent.ResolveCustomDomain
// keeps no index and calls no server). So the name resolves from this
// node's store alone, whose custom-domain rows belong to sandboxes in this
// node's own sandboxes table: the owner writes them (an attach is sent to
// the owner; a create, a move-in or a failover recreate writes them on the
// node that builds the sandbox), and they go with the sandbox row.
func TestTLSAskOnAnAgentRefusesForeignNames(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{ID: "sb-local", Image: "ubuntu:22.04", Status: models.SandboxStatusStarted,
		Runtime: models.RuntimeGvisor, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("store.Create: %v", err)
	}
	if err := st.AddCustomDomain(ctx, "sb-local", "here.acme.com", 0); err != nil {
		t.Fatalf("AddCustomDomain: %v", err)
	}

	// The agent's own client: it is never asked for an owner (no check is
	// wired), only to resolve, and it answers no name.
	agent := &cluster.Agent{}
	if id, ok := agent.ResolveCustomDomain("there.acme.com"); ok {
		t.Errorf("an agent resolved a name from the cluster: %q", id)
	}
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress, "worker,ingress"} {
		t.Run(role, func(t *testing.T) {
			cfg := config.Config{EnableCluster: true, NodeRole: role}
			deps := tlsAskDeps(cfg, agent, st, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nopIssuanceObserver{})
			if deps.Owner != nil {
				t.Fatal("an agent got the owner check")
			}
			h := ingressproxy.NewTLSAskHandler(deps)
			for host, want := range map[string]int{
				"here.acme.com":  http.StatusOK,        // this node runs sb-local
				"there.acme.com": http.StatusForbidden, // bound in the cluster, runs elsewhere
			} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, ingressproxy.TLSAskPath+"?domain="+url.QueryEscape(host), nil))
				if w.Code != want {
					t.Fatalf("%s: got %d, want %d", host, w.Code, want)
				}
			}
		})
	}
}
