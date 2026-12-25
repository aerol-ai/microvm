package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"expvar"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
)

const approvedTestCell = "cell-a"

// helmIdentityFile is the file the chart mounts (SB_IDENTITY_FILE).
const helmIdentityFile = "version: 1\nissuers:\n  - name: corp\n    display_name: Helm\n    url: https://idp.example.com\n    audiences: [cli]\n"

func identityDoc(display string) []byte {
	return []byte(strings.Replace(helmIdentityFile, "Helm", display, 1))
}

// workerView is a worker's cluster: it must never read the cell's file.
type workerView struct {
	*cellIDView
	t *testing.T
}

func (w *workerView) FetchSignInCurrent(context.Context) (*cluster.SignInFile, error) {
	w.t.Errorf("a worker read the approved identity file from the cell")
	return nil, errLinkDown
}

// approvedNode is a gateway or worker that takes approved files, with its
// watcher held for the first answer, as pkg/daemon wires it.
type approvedNode struct {
	svc  *Service
	w    *identity.Watcher
	a    *approvedIdentity
	logs *bytes.Buffer
}

func (n *approvedNode) pass(ctx context.Context) {
	n.svc.gatewayMirror().refresh()
	n.svc.approvedIdentityPass(ctx, n.a)
}

// helmPath writes the Helm file for one node.
func helmPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "identity.yaml")
	if err := os.WriteFile(p, []byte(helmIdentityFile), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (rc *remoteCell) approvedNode(svc *Service, path string) *approvedNode {
	rc.t.Helper()
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	svc.cfg.IdentityEnabled = true
	w := identity.NewWatcher(path, nil)
	w.Hold()
	a := svc.useApprovedIdentityFiles(w)
	if a == nil {
		rc.t.Fatal("a split cell's data node does not take approved files")
	}
	return &approvedNode{svc: svc, w: w, a: a, logs: &logs}
}

// approvedGateway starts a signer gateway that knows its cell id and
// takes approved files.
func (rc *remoteCell) approvedGateway(id string) *approvedNode {
	rc.t.Helper()
	g := rc.gateway(id)
	g.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop(id, "http://"+id, ""), st: rc.st}, cells: []string{approvedTestCell}})
	g.gatewaySigningPass(context.Background()) // the signer reads the Secret: approval key and floor
	return rc.approvedNode(g, helmPath(rc.t))
}

// approvedWorker is the cell's worker, restarted: a new mirror, held.
func (rc *remoteCell) approvedWorker() *approvedNode {
	rc.t.Helper()
	rc.worker.gatewaySigning = gatewaySigningState{}
	rc.worker.AttachCluster(&workerView{cellIDView: &cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}, cells: []string{approvedTestCell}}, t: rc.t})
	return rc.approvedNode(rc.worker, helmPath(rc.t))
}

// approvedFile is version of content as the cell stores it, approved by
// key (a gateway's approval key) for cell.
func approvedFile(t *testing.T, key ed25519.PrivateKey, cell string, base uint64, baseContent []byte, version uint64, content []byte) *cluster.SignInFile {
	t.Helper()
	a := identity.SignInApproval{Source: identity.SignInFromConsole, Cell: cell, ProposalID: "sip_1", BaseVersion: base,
		Version: version, ContentSHA256: sha256.Sum256(content), Approver: "oidc:corp:admin", ApprovedAt: time.Unix(1_800_000_000, 0)}
	if base > 0 {
		a.BaseSHA256 = sha256.Sum256(baseContent)
	}
	signed, err := identity.SignSignInApproval(key, a)
	if err != nil {
		t.Fatal(err)
	}
	sum := a.ContentSHA256
	return &cluster.SignInFile{Version: version, Content: content, ContentSHA256: sum[:], Approval: signed}
}

func approvalKeyOf(t *testing.T, g *Service) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := g.gatewaySigner().ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func (st *cellState) setSignIn(f *cluster.SignInFile) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.signIn = f
}

// inForce is the display name of the node's file in force, "" for none.
func inForce(n *approvedNode) string {
	c := n.w.Current()
	if c == nil {
		return ""
	}
	return c.Issuers[0].DisplayName
}

// A split cell's gateway and worker hold nothing in force until a source
// first answers. The answer "none" puts the Helm file in force; an
// approved version that checks is used; anything else keeps them waiting,
// so the Helm file is never used unchecked. The worker reads only the
// gateways, never the cell.
func TestApprovedIdentityFirstAnswer(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// cell sets what the cell serves, with the gateway's approval key.
		cell func(t *testing.T, key ed25519.PrivateKey) *cluster.SignInFile
		// want is the file in force after the passes, on the gateway and
		// on the worker: "Helm", a version's name, or "" (still waiting).
		want string
	}{
		{name: "the cell holds none", cell: func(*testing.T, ed25519.PrivateKey) *cluster.SignInFile { return nil }, want: "Helm"},
		{name: "the cell holds an approved version", want: "One", cell: func(t *testing.T, key ed25519.PrivateKey) *cluster.SignInFile {
			return approvedFile(t, key, approvedTestCell, 0, nil, 1, identityDoc("One"))
		}},
		{name: "a version no gateway approved", cell: func(t *testing.T, _ ed25519.PrivateKey) *cluster.SignInFile {
			_, stranger, _ := ed25519.GenerateKey(nil)
			return approvedFile(t, stranger, approvedTestCell, 0, nil, 1, identityDoc("Forged"))
		}},
		{name: "a version approved for another cell", cell: func(t *testing.T, key ed25519.PrivateKey) *cluster.SignInFile {
			return approvedFile(t, key, "cell-b", 0, nil, 1, identityDoc("Elsewhere"))
		}},
		{name: "bytes other than the ones approved", cell: func(t *testing.T, key ed25519.PrivateKey) *cluster.SignInFile {
			f := approvedFile(t, key, approvedTestCell, 0, nil, 1, identityDoc("One"))
			f.Content = identityDoc("Swapped")
			return f
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			gw := rc.approvedGateway("gw-1")
			rc.st.setGateways(gw.svc)
			rc.st.setSignIn(tc.cell(t, approvalKeyOf(t, gw.svc)))
			wk := rc.approvedWorker()
			if inForce(gw) != "" || inForce(wk) != "" || !gw.w.Waiting() || !wk.w.Waiting() {
				t.Fatal("a file is in force before any answer")
			}
			// The worker first: its gateway does not know yet, so it waits.
			wk.pass(ctx)
			if !wk.w.Waiting() {
				t.Fatal("the worker took an answer from a gateway that had none")
			}
			gw.pass(ctx)
			wk.pass(ctx)
			if got := inForce(gw); got != tc.want {
				t.Fatalf("gateway: %q in force, want %q", got, tc.want)
			}
			if got := inForce(wk); got != tc.want {
				t.Fatalf("worker: %q in force, want %q", got, tc.want)
			}
			if tc.want == "" && !strings.Contains(gw.logs.String(), "refused an identity file") {
				t.Fatalf("the gateway did not log the refusal:\n%s", gw.logs.String())
			}
		})
	}
}

// The worker asks for the version it uses, and gets the file only when
// the gateway uses a newer one; a later version, made on the one held,
// reaches the gateway from the cell and the worker from the gateway.
func TestApprovedIdentityNextVersion(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	gw := rc.approvedGateway("gw-1")
	rc.st.setGateways(gw.svc)
	key := approvalKeyOf(t, gw.svc)
	v1, v2 := identityDoc("One"), identityDoc("Two")
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
	wk := rc.approvedWorker()
	gw.pass(ctx)
	wk.pass(ctx)
	if inForce(wk) != "One" {
		t.Fatalf("worker: %q", inForce(wk))
	}
	if f := gw.svc.approvedForFeed(1); f == nil || f.Version != 1 || len(f.Content) != 0 {
		t.Fatalf("a reader at version 1 was sent %+v", f)
	}
	if f := gw.svc.approvedForFeed(0); f == nil || f.Version != 1 || !bytes.Equal(f.Content, v1) || len(f.Approval) == 0 {
		t.Fatalf("a reader at version 0 was sent %+v", f)
	}
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 1, v1, 2, v2))
	wk.pass(ctx) // the gateway has not read it yet
	if inForce(wk) != "One" {
		t.Fatal("the worker moved before its gateway")
	}
	gw.svc.gatewaySigningPass(ctx) // the signing pass reads the cell too
	wk.svc.gatewaySigningPass(ctx)
	if inForce(gw) != "Two" || inForce(wk) != "Two" {
		t.Fatalf("after version 2: gateway %q, worker %q", inForce(gw), inForce(wk))
	}
	rc.st.mu.Lock()
	asks := append([]uint64(nil), rc.st.signInAsks...)
	rc.st.mu.Unlock()
	if len(asks) == 0 || asks[len(asks)-1] != 1 {
		t.Fatalf("the worker's asks: %v; its last read should name version 1", asks)
	}
	// The cell going back is refused, and the gateway keeps version 2.
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
	before := mapCount(approvalRefusedMetric(), identity.ApprovalRefusedOlder)
	gw.pass(ctx)
	if inForce(gw) != "Two" || mapCount(approvalRefusedMetric(), identity.ApprovalRefusedOlder) != before+1 {
		t.Fatalf("after the cell went back: %q", inForce(gw))
	}
}

// Every gateway restarts during a link cut: none can read the cell, none
// knows, so every node keeps waiting (OIDC 503; pkg/daemon shows API
// tokens still pass), and says what it waits on. One gateway that knows
// is enough for the rest; the link's return is enough for all.
func TestApprovedIdentityRestartsDuringACut(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// survivor: one gateway kept running through the cut.
		survivor bool
		want     string
	}{
		{name: "every gateway restarts", want: ""},
		{name: "one gateway kept running", survivor: true, want: "One"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			old := rc.approvedGateway("gw-0")
			rc.st.setGateways(old.svc)
			rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, old.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
			old.pass(ctx)
			if inForce(old) != "One" {
				t.Fatalf("before the cut: %q", inForce(old))
			}
			rc.st.setLinkDown(true)
			gw := rc.approvedGateway("gw-1")
			// The fake reads the first gateway listed; cluster.Agent
			// shuffles them on every read and skips itself, so a reader
			// reaches the one that knows within a few reads.
			gws := []*Service{gw.svc}
			if tc.survivor {
				gws = []*Service{old.svc, gw.svc}
			}
			rc.st.setGateways(gws...)
			wk := rc.approvedWorker()
			for range 3 {
				gw.pass(ctx)
				wk.pass(ctx)
			}
			if inForce(gw) != tc.want || inForce(wk) != tc.want {
				t.Fatalf("during the cut: gateway %q, worker %q, want %q", inForce(gw), inForce(wk), tc.want)
			}
			if tc.want != "" {
				return
			}
			if !gw.w.Waiting() || !wk.w.Waiting() {
				t.Fatal("a node stopped waiting with no answer")
			}
			gw.svc.logApprovedWait(gw.a)
			wk.svc.logApprovedWait(wk.a)
			if !strings.Contains(gw.logs.String(), "source=\"the cell and the other gateways\"") ||
				!strings.Contains(gw.logs.String(), "the link is down") ||
				!strings.Contains(wk.logs.String(), "source=\"the gateways\"") {
				t.Fatalf("the wait's log lines:\ngateway: %s\nworker: %s", gw.logs.String(), wk.logs.String())
			}
			rc.st.setLinkDown(false)
			gw.pass(ctx)
			wk.pass(ctx)
			if inForce(gw) != "One" || inForce(wk) != "One" {
				t.Fatalf("after the cut: gateway %q, worker %q", inForce(gw), inForce(wk))
			}
		})
	}
}

// A gateway takes "the cell holds none" only while its Secret's floor
// names no approval either; a floor above what the cell serves is
// refused, and a version at the floor is used.
func TestApprovedIdentityFloor(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	gw := rc.approvedGateway("gw-1")
	rc.st.setGateways(gw.svc)
	key := approvalKeyOf(t, gw.svc)
	v1, v2 := identityDoc("One"), identityDoc("Two")
	f2 := approvedFile(t, key, approvedTestCell, 1, v1, 2, v2)
	// The Secret names version 2, as a gateway that approved it writes.
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := l.State
	next.Generation++
	next.Identity = &gatewaysigner.IdentityFloor{Version: 2, ContentSHA256: f2.ContentSHA256, Approval: f2.Approval}
	if _, err := store.Save(ctx, l, next); err != nil {
		t.Fatal(err)
	}
	gw.svc.gatewaySigningPass(ctx) // the signer reads the floor
	if f, ok := gw.svc.gatewaySigner().IdentityFloor(); !ok || f.Version != 2 {
		t.Fatalf("floor %+v, %v", f, ok)
	}
	gw.pass(ctx) // the cell holds none; the signing pass above saw it too
	if !gw.w.Waiting() || !strings.Contains(gw.logs.String(), "names approved version") {
		t.Fatalf("a gateway took none below its floor:\n%s", gw.logs.String())
	}
	before := mapCount(approvalRefusedMetric(), identity.ApprovalRefusedBelowFloor)
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
	gw.pass(ctx)
	if !gw.w.Waiting() || mapCount(approvalRefusedMetric(), identity.ApprovalRefusedBelowFloor) != before+1 {
		t.Fatal("a version below the floor was used")
	}
	rc.st.setSignIn(f2)
	gw.pass(ctx)
	if inForce(gw) != "Two" {
		t.Fatalf("the floor's version: %q", inForce(gw))
	}
}

// Only a split cell's gateway or worker with sign-in identity on takes
// approved files: every other node, and a second call, changes nothing,
// and a gateway that takes none sends none on its feed.
func TestApprovedIdentityOnlyOnASplitCell(t *testing.T) {
	sink := identity.NewWatcher("", nil)
	for _, tc := range []struct {
		name string
		cfg  config.Config
	}{
		{"single node", config.Config{IdentityEnabled: true}},
		{"flat cluster", config.Config{EnableCluster: true, IdentityEnabled: true}},
		{"identity off", config.Config{EnableCluster: true, ClusterOrchestratorRemote: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{cfg: tc.cfg}
			if s.TakesApprovedIdentityFiles() || s.UseApprovedIdentityFiles(context.Background(), sink) {
				t.Fatal("this node takes approved files")
			}
			if s.approvedForFeed(0) != nil {
				t.Fatal("a feed answer from a node that takes none")
			}
			s.passApprovedIdentity(context.Background())
		})
	}
	rc := newRemoteCell(t)
	gw := rc.approvedGateway("gw-1")
	if gw.svc.useApprovedIdentityFiles(sink) != nil || gw.svc.UseApprovedIdentityFiles(context.Background(), nil) {
		t.Fatal("a second call took over")
	}
	if a, _, _ := gw.svc.GatewayKeysFromSigner(nil, nil); a.SignIn != nil {
		t.Fatal("a reader that did not ask got the file")
	}
	zero := uint64(0)
	if a, _, _ := gw.svc.GatewayKeysFromSigner(nil, &zero); a.SignIn != nil {
		t.Fatal("a gateway that does not know yet answered")
	}
}

// The wait reads the sources every approvedIdentityRetry until one
// answers, logs what it waits on, and stops once a file is in force.
func TestApprovedIdentityWaitLoop(t *testing.T) {
	old := approvedIdentityRetry
	approvedIdentityRetry = time.Millisecond
	t.Cleanup(func() { approvedIdentityRetry = old })
	rc := newRemoteCell(t)
	rc.st.setLinkDown(true)
	gw := rc.gateway("gw-1")
	gw.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), st: rc.st}, cells: []string{approvedTestCell}})
	rc.st.setGateways(gw)
	// The boot's first signing pass: with an empty Secret and the link
	// down, the signer writes no state, so the floor is not known yet.
	gw.gatewaySigningPass(context.Background())
	logs := &lockedLog{}
	gw.logger = slog.New(slog.NewTextHandler(logs, nil))
	gw.cfg.IdentityEnabled = true
	w := identity.NewWatcher(helmPath(t), nil)
	w.Hold()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !gw.UseApprovedIdentityFiles(ctx, w) {
		t.Fatal("not wired")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "waiting for the first answer") {
		if time.Now().After(deadline) {
			t.Fatalf("no wait line:\n%s", logs.String())
		}
		time.Sleep(time.Millisecond)
	}
	rc.st.setLinkDown(false)
	// The cell now answers "none", but the floor is still unknown: the
	// wait goes on until the next signing pass reads the Secret.
	time.Sleep(20 * time.Millisecond)
	if !w.Waiting() || !strings.Contains(logs.String(), "has not read its signing Secret yet") {
		t.Fatalf("a gateway that never read its Secret took none:\n%s", logs.String())
	}
	gw.gatewaySigningPass(context.Background())
	for w.Waiting() {
		if time.Now().After(deadline) {
			t.Fatal("the wait did not end once the cell answered")
		}
		time.Sleep(time.Millisecond)
	}
	if w.Current() == nil || w.Current().Issuers[0].DisplayName != "Helm" {
		t.Fatalf("in force: %v", w.Current())
	}
	if n := strings.Count(logs.String(), "waiting for the first answer"); n != 1 {
		t.Fatalf("the wait was logged %d times in under a minute", n)
	}
}

// Two gateways can answer different versions between two passes (one
// lags the cell): the mirror keeps the highest until the pass takes it,
// so a lagging gateway never holds a node back a pass. After the take a
// lower answer is kept again, for the next pass to judge.
func TestGatewayMirrorKeepsTheHighestSignIn(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	var next *cluster.SignInFile
	m := &gatewayKeyMirror{now: func() time.Time { return now },
		gateways: func(context.Context, cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
			return cluster.GatewayKeysAnswer{SignIn: next}, nil
		}}
	for _, v := range []uint64{3, 2} {
		next = &cluster.SignInFile{Version: v, Approval: []byte("a")}
		m.refresh()
	}
	if f := m.takeSignIn(); f == nil || f.Version != 3 {
		t.Fatalf("after answers 3 then 2: %+v, want 3", f)
	}
	if f := m.takeSignIn(); f != nil {
		t.Fatalf("a second take: %+v, want none", f)
	}
	m.refresh()
	if f := m.takeSignIn(); f == nil || f.Version != 2 {
		t.Fatalf("after the take, answer 2: %+v", f)
	}
}

// approvalRefusedMetric is aerolvm_identity_approval_refused_total.
func approvalRefusedMetric() *expvar.Map {
	m, _ := expvar.Get("aerolvm_identity_approval_refused_total").(*expvar.Map)
	return m
}

// setSecretFloor writes version's floor into the gateways' Secret, as the
// gateway that approved it writes it, and has gw's signer read it.
func (rc *remoteCell) setSecretFloor(gw *approvedNode, f *cluster.SignInFile) {
	rc.t.Helper()
	ctx := context.Background()
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		rc.t.Fatal(err)
	}
	l, err := store.Load(ctx)
	if err != nil {
		rc.t.Fatal(err)
	}
	next := l.State
	next.Generation++
	next.Identity = &gatewaysigner.IdentityFloor{Version: f.Version, ContentSHA256: f.ContentSHA256, Approval: f.Approval}
	if _, err := store.Save(ctx, l, next); err != nil {
		rc.t.Fatal(err)
	}
	// Another gateway approved it; its write has not reached the cell,
	// and this gateway's own sends get no answer either.
	rc.st.mu.Lock()
	rc.st.signInPublishErr = errLinkDown
	rc.st.mu.Unlock()
	gw.svc.gatewaySigningPass(ctx)
	if got, ok := gw.svc.gatewaySigner().IdentityFloor(); !ok || got.Version != f.Version {
		rc.t.Fatalf("the gateway read floor %+v, %v; want version %d", got, ok, f.Version)
	}
}

// A gateway answers a worker only once it uses the version its Secret's
// floor names, or a later one. A worker has no floor, so a gateway that
// lags behind an approval (it took "none" or version 1 before version 2
// was approved, and the cell has not served 2 yet, or went back) would
// otherwise hand a restarted worker the Helm file or version 1.
func TestApprovedForFeedFollowsTheFloor(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// cellV1: the cell served version 1 before the floor moved;
		// cellV2: it serves version 2 after.
		cellV1, cellV2 bool
		want           string
	}{
		{name: "lagging, holding the Helm file"},
		{name: "lagging, holding version 1", cellV1: true},
		{name: "holding the floor", cellV1: true, cellV2: true, want: "Two"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			gw := rc.approvedGateway("gw-1")
			rc.st.setGateways(gw.svc)
			key := approvalKeyOf(t, gw.svc)
			v1, v2 := identityDoc("One"), identityDoc("Two")
			if tc.cellV1 {
				rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
			}
			gw.pass(ctx)
			if gw.w.Waiting() {
				t.Fatal("the gateway waits before the approval")
			}
			f2 := approvedFile(t, key, approvedTestCell, 1, v1, 2, v2)
			rc.setSecretFloor(gw, f2)
			if tc.cellV2 {
				rc.st.setSignIn(f2)
			}
			gw.pass(ctx)
			got := gw.svc.approvedForFeed(0)
			switch {
			case tc.want == "" && got != nil:
				t.Fatalf("a gateway below its floor answered %+v", got)
			case tc.want != "" && (got == nil || got.Version != 2 || len(got.Approval) == 0):
				t.Fatalf("a gateway at its floor answered %+v, want version 2", got)
			}
			wk := rc.approvedWorker()
			wk.pass(ctx)
			if inForce(wk) != tc.want || wk.w.Waiting() != (tc.want == "") {
				t.Fatalf("a restarted worker: %q, waiting %v; want %q", inForce(wk), wk.w.Waiting(), tc.want)
			}
		})
	}
}

// A gateway that used its floor's version and then lost its read of the
// Secret answers workers nothing until it reads the Secret again. The
// signer drops what it read when the Secret comes back empty or rolled
// back, and its rewrite has not landed (gatewaysigner drop()); the floor
// may have moved meanwhile, so the version it holds is no answer.
// (#2209 review P3-A.)
func TestApprovedForFeedWithTheFloorUnread(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	gw := rc.approvedGateway("gw-1")
	rc.st.setGateways(gw.svc)
	key := approvalKeyOf(t, gw.svc)
	v1, v2 := identityDoc("One"), identityDoc("Two")
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
	gw.pass(ctx)
	f2 := approvedFile(t, key, approvedTestCell, 1, v1, 2, v2)
	rc.setSecretFloor(gw, f2)
	rc.st.setSignIn(f2)
	gw.pass(ctx)
	if got := gw.svc.approvedForFeed(0); got == nil || got.Version != 2 {
		t.Fatalf("at its floor the gateway answered %+v, want version 2", got)
	}
	// The Secret comes back empty, and the gateway's rewrite of it fails.
	rc.secret.set(func(s *signerSecret) { s.data, s.putDown = nil, true })
	gw.svc.gatewaySigningPass(ctx)
	if _, read := gw.svc.gatewaySigner().IdentityFloor(); read {
		t.Fatal("the gateway still reads a floor from an empty Secret it could not write")
	}
	if got := gw.svc.approvedForFeed(0); got != nil {
		t.Fatalf("with its floor unread the gateway answered %+v", got)
	}
	wk := rc.approvedWorker()
	wk.pass(ctx)
	if !wk.w.Waiting() {
		t.Fatalf("a restarted worker took %q from a gateway with no floor read", inForce(wk))
	}
}

// The wait line repeats about once a minute while a node waits, not only
// once, so a long 503 keeps its reason in the log. (#2209 review P3-B.)
func TestApprovedIdentityWaitLogRepeats(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	logs := &lockedLog{}
	gw.logger = slog.New(slog.NewTextHandler(logs, nil))
	start := time.Unix(1_900_000_000, 0)
	now := start
	m := gw.gatewayMirror()
	m.mu.Lock()
	m.now = func() time.Time { return now }
	m.mu.Unlock()
	a := &approvedIdentity{source: "cell, gateways", waitSince: start, lastErr: "cell: the link is down"}
	for _, step := range []struct {
		at   time.Duration
		want int
	}{
		{0, 1},
		{30 * time.Second, 1},
		{approvedWaitLogEvery - time.Second, 1},
		{approvedWaitLogEvery, 2},
		{approvedWaitLogEvery + 30*time.Second, 2},
		{2*approvedWaitLogEvery + time.Second, 3},
	} {
		now = start.Add(step.at)
		gw.logApprovedWait(a)
		if got := strings.Count(logs.String(), "waiting for the first answer"); got != step.want {
			t.Fatalf("at %s: %d wait lines, want %d:\n%s", step.at, got, step.want, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "waited=2m1s") || !strings.Contains(logs.String(), `last_error="cell: the link is down"`) {
		t.Fatalf("the last line does not say how long or why:\n%s", logs.String())
	}
}

// In one pass a gateway can read the cell's version 4 and another
// gateway's version 3 (that one has not taken 4 yet). Both are approved:
// it takes 3, then 4, and counts no refusal, which would page as a
// critical alert.
func TestApprovedIdentityOffersLowestFirst(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	g0 := rc.approvedGateway("gw-0")
	rc.st.setGateways(g0.svc)
	key := approvalKeyOf(t, g0.svc)
	v3, v4 := identityDoc("Three"), identityDoc("Four")
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 2, identityDoc("Two"), 3, v3))
	g0.pass(ctx)
	if inForce(g0) != "Three" {
		t.Fatalf("gw-0: %q", inForce(g0))
	}
	g1 := rc.approvedGateway("gw-1")
	rc.st.setGateways(g0.svc, g1.svc)
	rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 3, v3, 4, v4))
	before := mapCount(approvalRefusedMetric(), identity.ApprovalRefusedOlder)
	g1.pass(ctx)
	if inForce(g1) != "Four" {
		t.Fatalf("gw-1: %q, want Four", inForce(g1))
	}
	if got := mapCount(approvalRefusedMetric(), identity.ApprovalRefusedOlder); got != before {
		t.Fatalf("a lagging gateway's version counted %d refusal(s) as older", got-before)
	}
}
