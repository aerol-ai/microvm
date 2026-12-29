package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress/inspect"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The three node shapes of plans/managed-sandbox-plane.md Phase 4a.
func sharedRingCfg() config.Config {
	return config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}
}

func controlRingCfg() config.Config {
	return config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "127.0.0.1:7443", ClusterNoSandboxRoutes: true}
}

func dataRingCfg() config.Config {
	return config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true}
}

// labSharedRingCfg is a lab's orchestrator node on the opt-out
// (SB_CLUSTER_INSECURE_SHARED_RING): a link listener and one shared ring.
func labSharedRingCfg() config.Config {
	return config.Config{EnableCluster: true, NodeRole: config.NodeRoleMixed, ClusterLinkListenAddr: "127.0.0.1:7443", ClusterInsecureSharedRing: true}
}

// TestHealthShowsTheLabRing: /health names a lab's shared-ring
// orchestrator node, and nothing else, without degrading it.
func TestHealthShowsTheLabRing(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want string
	}{
		{"lab opt-out", labSharedRingCfg(), KeyRingInsecureShared},
		{"split orchestrator", controlRingCfg(), ""},
		{"single node", config.Config{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			svc.docker = &fakeCapacityRuntime{}
			svc.cfg.EnableCluster = tc.cfg.EnableCluster
			svc.cfg.NodeRole = tc.cfg.NodeRole
			svc.cfg.ClusterLinkListenAddr = tc.cfg.ClusterLinkListenAddr
			svc.cfg.ClusterNoSandboxRoutes = tc.cfg.ClusterNoSandboxRoutes
			svc.cfg.ClusterInsecureSharedRing = tc.cfg.ClusterInsecureSharedRing
			h, err := svc.Health(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if h.KeyRing != tc.want {
				t.Fatalf("key_ring = %q, want %q", h.KeyRing, tc.want)
			}
			raw, _ := json.Marshal(h)
			if strings.Contains(string(raw), `"key_ring"`) != (tc.want != "") {
				t.Fatalf("health JSON = %s", raw)
			}
		})
	}
}

func TestKeyRingAccessors(t *testing.T) {
	c := newTestCipher(t)
	for _, tc := range []struct {
		name                  string
		cfg                   config.Config
		data, control, shared bool
	}{
		{"single node", config.Config{}, true, true, true},
		{"flat server", sharedRingCfg(), true, true, true},
		{"flat worker", config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker}, true, true, true},
		{"split orchestrator", controlRingCfg(), false, true, false},
		// Routes on are never read as leave to hold the data ring (config
		// refuses this node at start; here, the accessors still hold).
		{"link listener with routes on", config.Config{EnableCluster: true, NodeRole: config.NodeRoleMixed, ClusterLinkListenAddr: "127.0.0.1:7443"}, false, true, false},
		{"link listener on the lab opt-out", labSharedRingCfg(), true, true, true},
		{"remote gateway or worker", dataRingCfg(), true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{cfg: tc.cfg, cipher: c}
			if (s.dataRing() == c) != tc.data || (s.controlRing() == c) != tc.control || (s.sharedRing() == c) != tc.shared {
				t.Fatalf("data %v control %v shared %v", s.dataRing() != nil, s.controlRing() != nil, s.sharedRing() != nil)
			}
			if (DataRingFor(tc.cfg, c) == c) != tc.data {
				t.Fatal("DataRingFor disagrees with dataRing")
			}
			// No key at all: every accessor is nil, as s.cipher was.
			none := &Service{cfg: tc.cfg}
			if none.dataRing() != nil || none.controlRing() != nil || none.sharedRing() != nil {
				t.Fatal("a ring from no key")
			}
		})
	}
	var nilSvc *Service
	if nilSvc.keyRing() != config.KeyRingShared || nilSvc.dataRing() != nil || nilSvc.controlRing() != nil || nilSvc.sharedRing() != nil {
		t.Fatal("nil service")
	}
}

// ringUse is one reviewed function that asks for a key ring, by which
// accessor, how many times, and why that ring.
type ringUse struct {
	ring  string
	calls int
	why   string
}

// reviewedRingUses is the Phase 4a classification of every user of the
// node's key ring (key_rings.go). A new user fails TestKeyRingCallSites
// until it is listed here with the ring it seals with.
var reviewedRingUses = map[string]ringUse{
	"New":                             {"data", 2, "the store's toolbox tokens; the local cluster-secret provider"},
	"Service.ConfigureSecretProvider": {"data", 1, "a key store provider's local half for cluster secrets"},
	"Service.sealRegistry":            {"data", 1, "registry credentials"},
	"Service.UnsealRegistry":          {"data", 1, "registry credentials"},
	"Service.sealEnv":                 {"data", 1, "sandbox env"},
	"Service.loadEnv":                 {"data", 1, "sandbox env"},
	"Service.sealMounts":              {"data", 1, "mount credentials"},
	"Service.loadMounts":              {"data", 1, "mount credentials"},
	"Service.specFromSandbox":         {"data", 1, "replays env and mounts on the owner"},
	"Service.loadEgressCA":            {"data", 1, "the egress inspection CA key signs for sandbox traffic"},
	"Service.createEgressCA":          {"data", 1, "the egress inspection CA key signs for sandbox traffic"},
	"Service.RequestDigests":          {"data", 1, "keyed digests of requests (facade idempotency, the audit exec digest)"},
	"Service.CreateRequestDigests":    {"data", 1, "create idempotency digests"},
	"Service.putClusterSecretsForRecipientsAndIncarnation": {"data", 1, "cluster_secrets"},
	"Service.putMovedIn":               {"data", 1, "the moved-in record holds the toolbox token"},
	"Service.loadMovedIn":              {"data", 1, "the moved-in record holds the toolbox token"},
	"Service.ExportMove":               {"data", 1, "move bundles go worker to worker"},
	"Service.ImportMove":               {"data", 1, "move bundles go worker to worker"},
	"Service.IssueSandboxToken":        {"data", 1, "ring-signed sandbox tokens are made and checked on the data side"},
	"Service.signSandboxToken":         {"data", 1, "ring-signed sandbox tokens are made and checked on the data side"},
	"Service.sandboxTokenKeys":         {"data", 1, "ring-signed sandbox tokens are made and checked on the data side"},
	"Service.UseGatewaySignerSecret":   {"data", 1, "the gateway signer Secret: only gateways and workers hold the data ring"},
	"Service.openServerKeys":           {"control", 1, "the server signing seed: servers only"},
	"Service.UpkeepServerSigning":      {"control", 1, "the server signing seed: servers only"},
	"Service.writeServerSigningRecord": {"control", 1, "the server signing seed: servers only"},
	"Service.StartServerSigning":       {"control", 1, "the server signing seed: servers only"},
	"Service.RenewAPIToken":            {"control", 1, "the enrollment credential's successor secret: the control cell's servers make it, every one the same"},
	"Service.newIdentityKeyRecord":     {"shared", 1, "ring-sealed cloud-identity keys are opened by whichever node signs"},
	"Service.openIdentityKey":          {"shared", 1, "ring-sealed cloud-identity keys are opened by whichever node signs"},
	"Service.resealIdentityKeys":       {"shared", 1, "ring-sealed cloud-identity keys are opened by whichever node signs"},
}

// ringUpkeep is one reviewed function that acts on s.cipher itself: how
// many times it names it, and why.
type ringUpkeep struct {
	uses int
	why  string
}

// reviewedRingUpkeep are the functions that act on s.cipher itself:
// whichever ring this node holds, never a choice between rings. Listed one
// by one, not by file, so a new seal added to an upkeep file is not
// exempt with it (Phase 4a review P3-2), and with how many times each
// names s.cipher, so a new seal, or a copy of s.cipher handed out, inside
// a listed function is not exempt with it either (#1955 review R2-P3-3).
// Several reseal data rows with s.cipher: safe because a control node
// holds no data rows (TestControlNodeSealsNoData) and a data node holds
// no control rows.
var reviewedRingUpkeep = map[string]ringUpkeep{
	// key_rings.go: the accessors.
	"Service.dataRing":    {1, "the data ring accessor"},
	"Service.controlRing": {1, "the control ring accessor"},
	"Service.sharedRing":  {1, "the shared ring accessor"},
	// key_rotation.go: the ring file and the reseal sweep.
	"Service.applyWrappedRing":          {2, "loads a re-read wrapped ring into this node's cipher"},
	"Service.reloadKeyRingFile":         {1, "loads a re-read ring file into this node's cipher"},
	"Service.noteServerKeyRing":         {3, "records this node's ring for the rotation steps"},
	"Service.invalidateResealRows":      {2, "drops the reseal counts when this node's ring changes"},
	"Service.ResealServerKeyRows":       {5, "reseals this node's rows onto its current key"},
	"Service.resealColumn":              {1, "reseals one column's rows onto this node's current key"},
	"Service.resealEgressCA":            {1, "reseals the egress CA key onto this node's current key"},
	"Service.resealLocalClusterSecrets": {1, "reseals local cluster_secrets onto this node's current key"},
	// key_custody.go: wrapped custody's lease, revoke and recovery.
	"Service.StartKeyCustody": {1, "starts this node's key-store lease"},
	"Service.revokeKey":       {1, "drops this node's key when the key store revokes it"},
	"Service.recoverKey":      {1, "puts this node's key back after the key store recovers"},
	"Service.SweepKeys":       {3, "rewraps this node's rows' data keys onto the key store's current version, and checks each rewrap landed there"},
	// The same classify as the sweep, on a row this node just stored.
	"Service.noteLandedSecretRow": {1, "tells whether a row this node just stored is under the key the sweep moves to"},
}

// ringAccessors are the three ring accessors, which name one another and
// DataRingFor. Only they are exempt by name, not all of key_rings.go: a new
// seal there is a ring use like any other (#1966 review R3-P3-8).
var ringAccessors = map[string]bool{
	"Service.dataRing":    true,
	"Service.controlRing": true,
	"Service.sharedRing":  true,
}

// TestKeyRingCallSites: every s.cipher use is either ring upkeep or goes
// through dataRing, controlRing or sharedRing, as reviewedRingUses lists.
func TestKeyRingCallSites(t *testing.T) {
	got := map[string]ringUse{}
	direct := map[string]int{}
	upkeep := map[string]int{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				key = receiverName(fn.Recv.List[0].Type) + "." + key
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ring := ""
				switch x := n.(type) {
				case *ast.SelectorExpr:
					switch x.Sel.Name {
					case "cipher":
						if _, ok := reviewedRingUpkeep[key]; ok {
							upkeep[key]++
						} else {
							direct[name+": "+key]++
						}
					// Named, called or not: a method value
					// (ring := s.controlRing) asks for that ring too
					// (#1955 review R2-P3-3).
					case "dataRing":
						ring = "data"
					case "controlRing":
						ring = "control"
					case "sharedRing":
						ring = "shared"
					}
				case *ast.Ident:
					if x.Name == "DataRingFor" {
						ring = "data"
					}
				}
				if ring == "" || ringAccessors[key] {
					return true
				}
				u := got[key]
				if u.ring != "" && u.ring != ring {
					t.Errorf("%s asks for both the %s and the %s ring", key, u.ring, ring)
				}
				u.ring = ring
				u.calls++
				got[key] = u
				return true
			})
		}
	}
	for fn, n := range direct {
		t.Errorf("unclassified s.cipher use in %s (%d): ask for dataRing, controlRing or sharedRing (key_rings.go) and add it to reviewedRingUses", fn, n)
	}
	for fn, u := range reviewedRingUpkeep {
		switch n := upkeep[fn]; {
		case n == 0:
			t.Errorf("%s no longer uses s.cipher; drop it from reviewedRingUpkeep", fn)
		case n != u.uses:
			t.Errorf("%s names s.cipher %d time(s), reviewed as %d (%s): a new seal there, or s.cipher handed out from there, needs its own review", fn, n, u.uses, u.why)
		}
	}
	for fn, u := range got {
		r, ok := reviewedRingUses[fn]
		switch {
		case !ok:
			t.Errorf("unreviewed %s ring use in %s (%d use(s)): add it to reviewedRingUses with why it seals with that ring", u.ring, fn, u.calls)
		case r.ring != u.ring || r.calls != u.calls:
			t.Errorf("%s asks for the %s ring %d time(s), reviewed as %s × %d (%s)", fn, u.ring, u.calls, r.ring, r.calls, r.why)
		}
	}
	for fn := range reviewedRingUses {
		if _, ok := got[fn]; !ok {
			t.Errorf("%s no longer asks for a ring; drop it from reviewedRingUses", fn)
		}
	}
}

// TestKeyRingsOpenSingleRingRows is the migration test from a single-ring
// cell: rows sealed with one ring, the way every release before Phase 4a
// sealed them, still open on a single node and a flat cluster; a node that
// keeps the same key as its data ring opens the data rows and nothing of
// the control side; a control node with the same key bytes opens the
// control row and none of the customer's data.
func TestKeyRingsOpenSingleRingRows(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cipher := newTestCipher(t)
	st, err := storepkg.OpenWithSecretCipher(filepath.Join(dir, "state.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// The rows, sealed as before.
	const id, inc = "sb-old", "inc-old"
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted, ToolboxToken: "old-toolbox-token",
		CPU: 1, MemoryMB: 256, DiskGB: 1, CreatedAt: now, UpdatedAt: now, LastActiveAt: now, AuditIncarnationID: inc}); err != nil {
		t.Fatal(err)
	}
	mustSeal := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	envJSON, _ := json.Marshal(map[string]string{"API_KEY": "old-env"})
	if err := st.PutEnv(ctx, id, mustSeal(cipher.EncryptWithAAD(envJSON, secrets.EnvAAD(id, inc)))); err != nil {
		t.Fatal(err)
	}
	regJSON, _ := json.Marshal(models.RegistryAuth{Server: "registry.example", Username: "u", Password: "old-registry"})
	sealedRegistry := mustSeal(cipher.Encrypt(regJSON))
	mountJSON, _ := json.Marshal(models.MountSpecFile{Mounts: []models.MountSpec{{Target: "/data", Credentials: map[string]string{"secret": "old-mount"}}}})
	if err := st.PutMounts(ctx, id, mustSeal(cipher.Encrypt(mountJSON))); err != nil {
		t.Fatal(err)
	}
	movedJSON, _ := json.Marshal(movedInRecord{})
	if err := st.PutMovedInRow(ctx, id, mustSeal(cipher.EncryptWithAAD(movedJSON, movedInAAD(id))), now); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := inspect.GenerateCA("old CA", now)
	if err != nil {
		t.Fatal(err)
	}
	caJSON, _ := json.Marshal(egressCARecord{CertPEM: string(certPEM), SealedKey: mustSeal(cipher.Encrypt(keyPEM))})
	if err := os.MkdirAll(filepath.Join(dir, "egress-ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "egress-ca", "ca.json"), caJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	oldDigests, err := cipher.Digests("idempotency-key/v1/create-request/v1", []byte("create"))
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, secrets.ServerSeedSize)
	signing := newSigningServer("srv-1")
	signing.rec = &cluster.ServerSigning{Sealed: mustSeal(cipher.EncryptWithAAD(seed, serverSigningAAD)), SinceUnixNano: now.UnixNano()}
	idKey, err := cloudidentity.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idRec, err := cloudidentity.NewKeyRecord(idKey, now, cipher.EncryptWithAAD)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name                  string
		cfg                   config.Config
		data, control, shared bool
	}{
		{"single node", config.Config{}, true, true, true},
		{"flat cluster", sharedRingCfg(), true, true, true},
		{"data plane keeping the ring as its data ring", dataRingCfg(), true, false, false},
		{"orchestrator holding the same key bytes", controlRingCfg(), false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.DBPath = filepath.Join(dir, "state.db")
			s := New(cfg, nil, st, nil, nil, nil, cipher, nil, nil)
			// New starts the audit sink in dir/audit. Its writer keeps
			// running until closed, and every wake opens the flock file
			// there with O_CREATE. Close it in the subtest's cleanup: that
			// runs before the parent's TempDir cleanup, so no write lands
			// inside RemoveAll ("unlinkat .../audit: directory not empty").
			t.Cleanup(s.CloseSecretAuditSink)
			s.AttachCluster(signing)
			opens := func(what string, want bool, err error) {
				t.Helper()
				if (err == nil) != want {
					t.Fatalf("%s: opened %v, want %v (%v)", what, err == nil, want, err)
				}
			}
			env, err := s.loadEnv(ctx, id, inc)
			opens("env", tc.data, err)
			if tc.data && env["API_KEY"] != "old-env" {
				t.Fatalf("env = %v", env)
			}
			auth, err := s.UnsealRegistry(ctx, id, sealedRegistry)
			opens("registry", tc.data, err)
			if tc.data && auth.Password != "old-registry" {
				t.Fatalf("registry = %+v", auth)
			}
			mounts, err := s.loadMounts(ctx, id)
			opens("mounts", tc.data, err)
			if tc.data && mounts[0].Credentials["secret"] != "old-mount" {
				t.Fatalf("mounts = %+v", mounts)
			}
			_, _, _, err = s.loadMovedIn(ctx, id)
			opens("moved-in row", tc.data, err)
			sb, err := st.Get(ctx, id)
			opens("toolbox token", tc.data, err)
			if tc.data && sb.ToolboxToken != "old-toolbox-token" {
				t.Fatalf("toolbox token = %q", sb.ToolboxToken)
			}
			_, ok, err := s.loadEgressCA()
			opens("egress CA", tc.data, err)
			if tc.data && !ok {
				t.Fatal("no egress CA")
			}
			digests, err := s.RequestDigests("idempotency-key/v1/create-request/v1", []byte("create"))
			opens("keyed digest", tc.data, err)
			if tc.data && (len(digests) != len(oldDigests) || digests[0].String() != oldDigests[0].String()) {
				t.Fatalf("a keyed digest changed: %v vs %v", digests, oldDigests)
			}
			if (s.provider() != nil) != tc.data {
				t.Fatalf("cluster-secret provider present %v", s.provider() != nil)
			}
			keys, err := s.openServerKeys()
			opens("server signing seed", tc.control, err)
			if tc.control && keys == nil {
				t.Fatal("no server keys")
			}
			_, err = s.openIdentityKey(idRec)
			opens("ring-sealed identity key", tc.shared, err)
		})
	}
}

// TestControlNodeSealsNoData: a control node fails closed on every write of
// the customer's data, so nothing of the customer's is ever sealed under
// Aerol's ring; a data node does the same for the signing seed.
func TestControlNodeSealsNoData(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := storepkg.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cipher := newTestCipher(t)
	cfg := controlRingCfg()
	cfg.DBPath = filepath.Join(dir, "state.db")
	s := New(cfg, nil, st, nil, nil, nil, cipher, nil, nil)
	// Registered after TempDir, so it runs first: see
	// TestKeyRingsOpenSingleRingRows.
	t.Cleanup(s.CloseSecretAuditSink)
	if err := s.ConfigureSecretProvider(ctx); err != nil || s.provider() != nil {
		t.Fatalf("control node provider = %v, %v", s.provider(), err)
	}
	if _, err := s.sealEnv("sb-1", "inc-1", map[string]string{"K": "V"}); err == nil {
		t.Fatal("a control node sealed env")
	}
	if _, err := s.sealRegistry(&models.RegistryAuth{Server: "r", Username: "u", Password: "p"}); err == nil {
		t.Fatal("a control node sealed registry credentials")
	}
	if _, err := s.sealMounts([]models.MountSpec{{Target: "/data"}}); err == nil {
		t.Fatal("a control node sealed mounts")
	}
	if err := s.putMovedIn(ctx, "sb-1", movedInRecord{}); err == nil {
		t.Fatal("a control node sealed a moved-in row")
	}
	if _, err := s.createEgressCA(); err == nil {
		t.Fatal("a control node sealed an egress CA key")
	}
	if _, err := s.RequestDigests("p", []byte("x")); err == nil {
		t.Fatal("a control node made a keyed digest")
	}
	if _, err := s.CreateRequestDigests("v1", []byte("x")); err == nil || !strings.Contains(err.Error(), "never holds") {
		t.Fatalf("a control node's create digests = %v", err)
	}
	if _, err := s.putClusterSecretsForRecipientsAndIncarnation(ctx, "sb-1", models.CreateSandboxRequest{Env: map[string]string{"K": "V"}}, []string{"w-1"}, "inc-1"); err == nil {
		t.Fatal("a control node sealed cluster secrets")
	}
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{ID: "sb-toolbox", Image: "alpine:3.20", Status: models.SandboxStatusStarted, ToolboxToken: "t",
		CPU: 1, MemoryMB: 256, DiskGB: 1, CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err == nil {
		t.Fatal("a control node's store sealed a toolbox token")
	}
	seedTokenSandbox(t, st, "sb-tok", "team:payments", models.SandboxStatusStarted)
	if _, err := s.IssueSandboxToken(teamCtx("payments"), "sb-tok", models.CreateSandboxTokenRequest{ExpiresIn: "5m"}); !errors.Is(err, ErrSandboxTokensUnavailable) {
		t.Fatalf("a control node's sandbox token = %v", err)
	}
	if src := s.sandboxTokenKeys().(tokenKeySource); src.ring != nil {
		t.Fatal("a control node checks ring-signed tokens")
	}
	// A data node opens no signing seed, even handed a server's record.
	d := &Service{cfg: dataRingCfg(), cipher: cipher}
	signing := newSigningServer("srv-1")
	signing.rec = &cluster.ServerSigning{Sealed: []byte("sealed")}
	d.AttachCluster(signing)
	if _, err := d.openServerKeys(); !errors.Is(err, ErrSandboxTokensUnavailable) {
		t.Fatalf("a data node's server keys = %v", err)
	}
	if _, err := d.StartServerSigning(ctx); !errors.Is(err, ErrSandboxTokensUnavailable) {
		t.Fatalf("a data node started server signing: %v", err)
	}
	if err := d.UpkeepServerSigning(ctx); err != nil || signing.writes != 0 {
		t.Fatalf("a data node's upkeep wrote: %v (%d)", err, signing.writes)
	}
}

// TestSplitCellTokens: with two rings and nothing shared, the server
// record still seals its seed with the control ring alone (it gates cloud
// identity and the SSH bridge), but no sandbox token comes from it. A
// remote cell's server refuses to sign one; its worker issues none without
// a gateway, neither with its data ring nor through a server, before or
// after servers sign; and a token a server key signed checks on no node
// of the cell (the hard cut, gateway_signing.go).
func TestSplitCellTokens(t *testing.T) {
	server, worker, srv, _, st := signingPair(t)
	server.useConfig(controlRingCfg())
	worker.cfg = dataRingCfg()
	worker.cipher = newTestCipher(t) // the customer's own ring
	ctx := teamCtx("payments")
	seedTokenSandbox(t, st, "sb-1", "team:payments", models.SandboxStatusStarted)
	srv.placements["sb-1"] = cluster.Placement{SandboxID: "sb-1", OwnerNodeID: "wkr-1", OwnerRef: "team:payments"}
	base := time.Unix(1_800_000_000, 0)
	setSandboxTokenClock(t, base)
	noToken := func(when string) {
		t.Helper()
		if tok, err := worker.IssueSandboxToken(ctx, "sb-1", models.CreateSandboxTokenRequest{ExpiresIn: "30m"}); !errors.Is(err, ErrSandboxTokensUnavailable) || !errors.Is(err, ErrGatewaySigningOff) {
			t.Fatalf("%s: the worker issued %+v with no gateway: %v", when, tok, err)
		}
	}

	noToken("before servers sign")
	turnOnServerSigning(t, server, base.Add(time.Minute))
	if seed, err := server.cipher.DecryptWithAAD(srv.rec.Sealed, serverSigningAAD); err != nil || len(seed) != secrets.ServerSeedSize {
		t.Fatalf("the seed is not sealed with the control ring: %v", err)
	}
	if _, err := worker.cipher.DecryptWithAAD(srv.rec.Sealed, serverSigningAAD); err == nil {
		t.Fatal("the data ring opens the signing seed")
	}
	worker.serverSigning.mirror = nil
	noToken("after servers sign")

	id, err := sandboxtoken.NewTokenID()
	if err != nil {
		t.Fatal(err)
	}
	claims := sandboxtoken.Claims{TokenID: id, SandboxID: "sb-1", Owner: "team:payments", IssuedAt: base.Unix(), ExpiresAt: base.Add(10 * time.Minute).Unix()}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.SignSandboxTokenFor(context.Background(), "wkr-1", false, raw); !errors.Is(err, ErrSignedAtGateways) {
		t.Fatalf("a remote cell's server signed: %v", err)
	}
	k, err := server.openServerKeys()
	if err != nil || k == nil {
		t.Fatalf("the server's keys: %v", err)
	}
	token, _, err := sandboxtoken.Sign(k, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.VerifySandboxToken(token); !errors.Is(err, sandboxtoken.ErrInvalidSignature) {
		t.Fatalf("the worker checked a server's token: %v", err)
	}
}

// TestSplitCellIdentityKeys: neither side of a split cell seals a
// cloud-identity key with its ring, since the other side could not open
// it; servers seal them for servers once they sign.
func TestSplitCellIdentityKeys(t *testing.T) {
	for _, cfg := range []config.Config{controlRingCfg(), dataRingCfg()} {
		s := &Service{cfg: cfg, cipher: newTestCipher(t)}
		if _, err := s.newIdentityKeyRecord(); !errors.Is(err, ErrIdentityUnavailable) || !strings.Contains(err.Error(), "servers only") {
			t.Fatalf("%s node made a ring-sealed key: %v", cfg.KeyRing(), err)
		}
		if err := s.resealIdentityKeys(context.Background(), func(uint32, bool) { t.Fatal("counted") }, func() { t.Fatal("unopenable") }); err != nil {
			t.Fatalf("%s node reseal = %v", cfg.KeyRing(), err)
		}
	}
	// A shared ring with no key still says so, as before.
	if _, err := (&Service{}).newIdentityKeyRecord(); !errors.Is(err, ErrIdentityUnavailable) || !strings.Contains(err.Error(), "no server key") {
		t.Fatalf("no key = %v", err)
	}
}

// TestSealedBindingAcrossTheSplit is ER6 item 12 (O6): a v4 cluster-secret
// envelope sealed for sandbox A does not open as sandbox B's, whether its
// header is left alone or rewritten to B's binding, with one shared ring
// and with the split data ring. The control ring opens none of it.
func TestSealedBindingAcrossTheSplit(t *testing.T) {
	binding := func(sb, inc string) secrets.SealBinding {
		return secrets.SealBinding{SandboxID: sb, IncarnationID: inc, Ref: secrets.FormatRef(sb, inc, secrets.RefVersion), Version: secrets.RefVersion, Generation: 1}
	}
	a, b := binding("sb-a", "inc-a"), binding("sb-b", "inc-b")
	bag := secrets.Secrets{Env: map[string]string{"TOKEN": "for-a-only"}}
	for _, tc := range []struct {
		name string
		node *Service
		// other is a node of the cell's other side, or nil.
		other *Service
	}{
		{"one shared ring", &Service{cfg: sharedRingCfg(), cipher: newTestCipher(t)}, nil},
		{"split data ring", &Service{cfg: dataRingCfg(), cipher: newTestCipher(t)}, &Service{cfg: controlRingCfg(), cipher: newTestCipher(t)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring := tc.node.dataRing()
			sealed, err := secrets.SealEnvelopeBound(ring, bag, []string{"w-1"}, a)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := secrets.OpenEnvelopeBound(ring, sealed, "w-1", a); err != nil || got.Env["TOKEN"] != "for-a-only" {
				t.Fatalf("A's own open = %+v %v", got, err)
			}
			if _, err := secrets.OpenEnvelopeBound(ring, sealed, "w-1", b); !errors.Is(err, secrets.ErrDecryptFailed) {
				t.Fatalf("A's envelope opened as B's: %v", err)
			}
			// Relabel the header to B: the AAD still binds A.
			var env map[string]any
			if err := json.Unmarshal(sealed, &env); err != nil {
				t.Fatal(err)
			}
			env["sandbox_id"], env["incarnation_id"], env["ref"] = b.SandboxID, b.IncarnationID, b.Ref
			relabeled, _ := json.Marshal(env)
			if _, err := secrets.OpenEnvelopeBound(ring, relabeled, "w-1", b); !errors.Is(err, secrets.ErrDecryptFailed) {
				t.Fatalf("a relabeled envelope opened as B's: %v", err)
			}
			if tc.other != nil {
				if tc.other.dataRing() != nil {
					t.Fatal("the control node has a data ring")
				}
				if _, err := secrets.OpenEnvelopeBound(tc.other.controlRing(), sealed, "w-1", a); err == nil {
					t.Fatal("the control ring opened the customer's envelope")
				}
			}
		})
	}
}

// TestHealthShowsNoRolePinsLab: /health names a remote node on the lab
// no-pins switch, and nothing else, without degrading it.
func TestHealthShowsNoRolePinsLab(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cluster bool
		lab     bool
		want    string
	}{
		{"lab no-pins switch", true, true, RolePinsInsecureNone},
		{"pinned remote node", true, false, ""},
		{"single node", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			svc.docker = &fakeCapacityRuntime{}
			svc.cfg.EnableCluster = tc.cluster
			svc.cfg.ClusterInsecureNoRolePins = tc.lab
			h, err := svc.Health(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if h.RolePins != tc.want {
				t.Fatalf("role_pins = %q, want %q", h.RolePins, tc.want)
			}
			raw, _ := json.Marshal(h)
			if strings.Contains(string(raw), `"role_pins"`) != (tc.want != "") {
				t.Fatalf("health JSON = %s", raw)
			}
		})
	}
}
