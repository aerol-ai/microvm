package service

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	// sealedEnvKey is the customer's env key in releaseKey's region.
	sealedEnvKey = "arn:aws:kms:eu-west-1:111122223333:key/0987dcba-09ab-cd34-ef56-0987654321ba"
	// sealedEnvCanary is a sealed env's value: no server, worker, log,
	// audit record or data-dir file may ever hold it.
	sealedEnvCanary = "canary-service-sealed-env-value"
)

// envKeyPair is a P-256 env key: its private half stands in for KMS.
func envKeyPair(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return priv, spki
}

// sealFor seals {API_TOKEN: sealedEnvCanary} as an SDK would, for a
// sandbox of image run by owner with command.
func sealFor(t *testing.T, spki []byte, keyARN, image, owner string, command []string) []byte {
	t.Helper()
	box, err := envbox.Seal(rand.Reader, spki, envbox.Header{KeyARN: keyARN, Image: confidential.PulledDigest(image), Profile: confidential.ProfileSealed,
		Owner: owner, Command: confidential.CommandText(command)}, map[string]string{"API_TOKEN": sealedEnvCanary})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// sealedEnvNode makes svc a node that opens sealed env: sealed guests,
// KMS (the caller's fixture set the disk key) and the env key.
func sealedEnvNode(svc *Service, spki []byte) {
	svc.cfg.FirecrackerNitroProfile = confidential.ProfileSealed
	svc.cfg.ConfidentialEnvKeyARN = sealedEnvKey
	svc.cfg.ConfidentialEnvPublicKey = spki
}

// noSealedEnvCanary fails if the canary is in logs or any file under dir.
func noSealedEnvCanary(t *testing.T, logs *bytes.Buffer, dir string, more ...string) {
	t.Helper()
	if strings.Contains(logs.String(), sealedEnvCanary) {
		t.Error("a log line holds the sealed env's value")
	}
	for _, s := range more {
		if strings.Contains(s, sealedEnvCanary) {
			t.Errorf("%q holds the sealed env's value", s)
		}
	}
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if raw, err := os.ReadFile(path); err == nil && bytes.Contains(raw, []byte(sealedEnvCanary)) {
			t.Errorf("%s holds the sealed env's value", path)
		}
		return nil
	})
}

// A KMS node with the env key takes a create with a sealed env: the driver
// gets the box as it came, the guest that measured its digest gets its
// token, and the row and the response name the digest, never the box or
// the env. Nothing on the server ever holds the env's value: not a log
// line, an audit record or a file of the data dir.
func TestConfidentialSealedEnvCreate(t *testing.T) {
	svc, fc, rt := newKMSHarness(t)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, spki := envKeyPair(t)
	sealedEnvNode(svc, spki)
	ctx := paymentsCtx()
	owner := OwnerRefForCreate(ctx)
	box := sealFor(t, spki, sealedEnvKey, fc.f.image, owner, nil)
	fc.f.env = envbox.Digest(box)
	req := kmsCreateRequest(fc.f)
	req.Runtime = ""
	req.Confidential = &models.ConfidentialRequest{SealedEnv: box}
	resp, err := svc.CreateSandbox(ctx, req)
	if err != nil {
		t.Fatalf("a create with a sealed env: %v", err)
	}
	if len(fc.released) != 1 || fc.released[0]["sandbox"] != resp.ID {
		t.Fatalf("released %v", fc.released)
	}
	got := rt.lastCreateReq
	if got.Confidential == nil || !bytes.Equal(got.Confidential.SealedEnv, box) || got.Confidential.Profile != confidential.ProfileSealed || len(got.Env) != 0 {
		t.Fatalf("the driver got %+v and env %v", got.Confidential, got.Env)
	}
	want := models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: envbox.Digest(box)}
	if resp.Confidential == nil || *resp.Confidential != want {
		t.Fatalf("response confidential %+v, want %+v", resp.Confidential, want)
	}
	row, err := svc.store.Get(context.Background(), resp.ID)
	if err != nil || row.Confidential == nil || *row.Confidential != want || len(row.Env) != 0 {
		t.Fatalf("row %+v (%v)", row, err)
	}
	// After the create, a release (the start's guest) reads the row.
	if exp, err := svc.releaseExpectation(context.Background(), "", false, resp.ID, row.AuditIncarnationID); err != nil || exp.env != envbox.Digest(box) {
		t.Fatalf("the row's expectation %+v (%v)", exp, err)
	}
	// Every folder this test made: the store (its database and WAL) and
	// the mount roots.
	noSealedEnvCanary(t, &logs, filepath.Dir(t.TempDir()), fmt.Sprint(resp), fmt.Sprint(row), fmt.Sprint(fc.agent.delivered()))
}

// What a node refuses of a sealed env, before the driver and with no row:
// a node that does not open one (no env key, no KMS, open guests), a box
// sealed to another env key or for another owner, image or command, and
// plain env next to it. Each refusal names no value of the env, and the
// key refusal names the box's env key, never this node's (a worker's key
// can be another customer's; it goes to the node's log).
func TestConfidentialSealedEnvCreateRefuses(t *testing.T) {
	_, spki := envKeyPair(t)
	for _, tc := range []struct {
		name    string
		edit    func(svc *Service)
		box     func(t *testing.T, f *releaseFixture, owner string) []byte
		req     func(req *models.CreateSandboxRequest)
		wantErr error
		want    string
		// notWant must not be in the refusal: this node's own env key.
		// It must be in this node's log line for the refusal instead, with
		// the sandbox's id: the row creates with one (CreateSandboxWithID),
		// as a cluster create reaches the worker that runs this check.
		notWant string
	}{
		{name: "a node without the env key", edit: func(svc *Service) { svc.cfg.ConfidentialEnvKeyARN = "" },
			wantErr: models.ErrConfidentialUnavailable, want: "no node opens a sealed env"},
		{name: "open guests", edit: func(svc *Service) { svc.cfg.FirecrackerNitroProfile = confidential.ProfileOpen },
			wantErr: models.ErrConfidentialUnavailable, want: `with the "sealed" profile`},
		{name: "another env key", box: func(t *testing.T, f *releaseFixture, owner string) []byte {
			return sealFor(t, spki, strings.Replace(sealedEnvKey, "0987dcba", "aaaaaaaa", 1), f.image, owner, nil)
		}, wantErr: models.ErrConfidentialUnavailable, want: "is sealed to env key", notWant: sealedEnvKey},
		{name: "another owner", box: func(t *testing.T, f *releaseFixture, _ string) []byte {
			return sealFor(t, spki, sealedEnvKey, f.image, "team:other", nil)
		}, wantErr: models.ErrInvalidConfidential, want: "another owner"},
		{name: "another image", box: func(t *testing.T, f *releaseFixture, owner string) []byte {
			return sealFor(t, spki, sealedEnvKey, "docker.io/library/alpine@sha256:"+strings.Repeat("e", 64), owner, nil)
		}, wantErr: models.ErrInvalidConfidential, want: "sealed for image"},
		{name: "another command", box: func(t *testing.T, f *releaseFixture, owner string) []byte {
			return sealFor(t, spki, sealedEnvKey, f.image, owner, []string{"/srv/app"})
		}, wantErr: models.ErrInvalidConfidential, want: "another container_command"},
		{name: "not a box", box: func(*testing.T, *releaseFixture, string) []byte { return []byte("aerolvm-envbox/1 cut short") },
			wantErr: models.ErrInvalidConfidential, want: "confidential.sealed_env"},
		{name: "plain env too", req: func(req *models.CreateSandboxRequest) { req.Env = map[string]string{"K": sealedEnvCanary} },
			wantErr: ErrConfidentialRefused, want: "pass it as a sealed env"},
		{name: "the open profile", req: func(req *models.CreateSandboxRequest) { req.Confidential.Profile = confidential.ProfileOpen },
			wantErr: ErrConfidentialRefused, want: `needs the "sealed" profile`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, fc, rt := newKMSHarness(t)
			sealedEnvNode(svc, spki)
			var logs bytes.Buffer
			svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if tc.edit != nil {
				tc.edit(svc)
			}
			ctx := paymentsCtx()
			owner := OwnerRefForCreate(ctx)
			box := sealFor(t, spki, sealedEnvKey, fc.f.image, owner, nil)
			if tc.box != nil {
				box = tc.box(t, fc.f, owner)
			}
			req := kmsCreateRequest(fc.f)
			req.Runtime = ""
			req.Confidential = &models.ConfidentialRequest{SealedEnv: box}
			if tc.req != nil {
				tc.req(&req)
			}
			var err error
			if tc.notWant != "" {
				_, err = svc.CreateSandboxWithID(ctx, req, "sb-sealed-key")
			} else {
				_, err = svc.CreateSandbox(ctx, req)
			}
			if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("create = %v, want %v containing %q", err, tc.wantErr, tc.want)
			}
			if strings.Contains(err.Error(), sealedEnvCanary) {
				t.Fatalf("the refusal shows the env: %v", err)
			}
			if tc.notWant != "" && strings.Contains(err.Error(), tc.notWant) {
				t.Fatalf("the refusal names this node's env key: %v", err)
			}
			if tc.notWant != "" {
				line := logLineWith(logs.String(), "its sealed env is sealed to another env key than this node's")
				if !strings.Contains(line, tc.notWant) || !strings.Contains(line, "sandbox_id=sb-sealed-key") {
					t.Fatalf("the refusal's log line = %q, want this node's env key and sandbox_id=sb-sealed-key\n%s", line, logs.String())
				}
			}
			if rt.createCalls != 0 {
				t.Fatalf("the driver ran %d times", rt.createCalls)
			}
			if rows, err := svc.store.List(context.Background()); err != nil || len(rows) != 0 {
				t.Fatalf("a refused create left rows %v (%v)", rows, err)
			}
		})
	}
	// The key check reads the header itself as well, so a box whose header
	// cannot be read is refused there too, as invalid, not as a key that
	// does not match.
	kmsSvc, _, _ := newKMSHarness(t)
	sealedEnvNode(kmsSvc, spki)
	if err := kmsSvc.checkSealedEnvKey([]byte("not a box"), ""); !errors.Is(err, models.ErrInvalidConfidential) || !strings.Contains(err.Error(), "confidential.sealed_env: ") {
		t.Fatalf("an unreadable box = %v", err)
	}
	// No KMS: such a node opens no sealed env, whatever its env key.
	svc, _ := newConfidentialFieldHarness(t, confidential.ProfileSealed)
	sealedEnvNode(svc, spki)
	req := models.CreateSandboxRequest{Image: fieldImage, Confidential: &models.ConfidentialRequest{SealedEnv: sealFor(t, spki, sealedEnvKey, fieldImage, "", nil)}}
	if err := svc.checkConfidentialCreate(&req, ""); !errors.Is(err, models.ErrConfidentialUnavailable) {
		t.Fatalf("a node without KMS = %v", err)
	}
}

// D12 with a sealed env: a server releases only to a guest that measured
// the recorded box's digest (PCR16 env=). A box swapped for another, one
// dropped on the way, or one added to a sandbox that has none: each guest
// measures another PCR16 and gets no token. The record, not the spec, says
// which box: an owner node that rewrites its spec gets nothing for it.
func TestReleaseGuestTokenChecksTheSealedEnv(t *testing.T) {
	h, worker, srv, _ := identityPair(t)
	f := newReleaseFixture(t)
	f.on(h.svc)
	f.on(worker)
	ctx := secrets.ContextWithIncarnationID(context.Background(), "inc-1")
	h.allow(t, "acme", "deploy", "runner")
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	turnOnServerSigning(t, h.svc, time.Now())
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	_, spki := envKeyPair(t)
	box := sealFor(t, spki, sealedEnvKey, f.image, "team:acme", nil)
	swapped := sealFor(t, spki, sealedEnvKey, f.image, "team:acme", nil) // the same env, sealed again: other bytes
	p := confidentialPlacement(f.image)
	p.ConfidentialEnv = envbox.Digest(box)
	p.Spec.Confidential = &models.ConfidentialRequest{Profile: confidential.ProfileSealed, SealedEnv: swapped} // the owner's spec write
	srv.placements["sb-c"] = p

	nonce, err := worker.GuestReleaseNonce(ctx, "sb-c")
	if err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string]string{
		"a swapped box":   envbox.Digest(swapped),
		"a dropped box":   "",
		"another's image": envbox.Digest(sealFor(t, spki, sealedEnvKey, "docker.io/library/alpine@sha256:"+strings.Repeat("e", 64), "team:acme", nil)),
	} {
		f.env = env
		if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) ||
			!strings.Contains(err.Error(), "PCR16") {
			t.Fatalf("%s: release = %v", name, err)
		}
	}
	f.env = envbox.Digest(box)
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); err != nil {
		t.Fatalf("the guest of the recorded box: %v", err)
	}

	// A record with no env (none, or one made before cluster version 25):
	// a guest handed a box gets nothing; one with none gets its token.
	p.ConfidentialEnv = ""
	srv.placements["sb-c"] = p
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) {
		t.Fatalf("a box the record does not name = %v", err)
	}
	f.env = ""
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); err != nil {
		t.Fatalf("a guest with no box under a record with none: %v", err)
	}
}

// On a single node the create in flight names its box: the guest that
// measured it gets its token, one with another box or none does not.
func TestReleaseGuestTokenSealedEnvOnASingleNode(t *testing.T) {
	h, f := newReleaseHarness(t)
	ctx := context.Background()
	_, spki := envKeyPair(t)
	box := sealFor(t, spki, sealedEnvKey, f.image, "team:acme", nil)
	f.env = envbox.Digest(box)
	defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
	for _, env := range []string{"", envbox.Digest(sealFor(t, spki, sealedEnvKey, f.image, "team:acme", nil))} {
		nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
		if err != nil {
			t.Fatal(err)
		}
		f.env = env
		if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) {
			t.Fatalf("a guest with env %q = %v", env, err)
		}
	}
	nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
	if err != nil {
		t.Fatal(err)
	}
	f.env = envbox.Digest(box)
	if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil)); err != nil {
		t.Fatalf("the guest of the create's box: %v", err)
	}
}

// GET /v1/confidential gives a client what it seals to: the caller's
// owner, and the env key while a node opens sealed env and this node has
// the key. A node without the key names none.
func TestConfidentialInfoSealedEnv(t *testing.T) {
	svc, _ := newConfidentialFieldHarness(t, confidential.ProfileSealed)
	_, spki := envKeyPair(t)
	if got := svc.ConfidentialInfo(paymentsCtx()); got.EnvKey != nil || got.Owner != OwnerRefForCreate(paymentsCtx()) || got.Owner == "" {
		t.Fatalf("a node that opens no sealed env: %+v", got)
	}
	svc.cfg.ConfidentialKMSKeyARN = releaseKey
	sealedEnvNode(svc, spki)
	// The key alone names nothing: this node's guests must open sealed env,
	// and the open profile's do not.
	svc.cfg.FirecrackerNitroProfile = confidential.ProfileOpen
	if got := svc.ConfidentialInfo(paymentsCtx()); got.EnvKey != nil {
		t.Fatalf("a node with the key whose guests open no sealed env: %+v", got)
	}
	svc.cfg.FirecrackerNitroProfile = confidential.ProfileSealed
	got := svc.ConfidentialInfo(paymentsCtx())
	if got.EnvKey == nil || got.EnvKey.KeyARN != sealedEnvKey || !bytes.Equal(got.EnvKey.PublicKey, spki) || got.EnvKey.Alg != envbox.Version {
		t.Fatalf("a node that opens sealed env: %+v", got)
	}
	got.EnvKey.PublicKey[0] ^= 1
	if !bytes.Equal(svc.cfg.ConfidentialEnvPublicKey, spki) {
		t.Fatal("the answer shares the config's key bytes")
	}
	if got := svc.ConfidentialInfo(context.Background()); got.Owner != "" || got.EnvKey == nil {
		t.Fatalf("an operator: %+v", got)
	}
	svc.cfg.ConfidentialEnvPublicKey = nil
	if got := svc.ConfidentialInfo(paymentsCtx()); got.EnvKey != nil {
		t.Fatalf("no public key here: %+v", got)
	}
}

// A cluster's answer counts the members that open sealed env as placement
// does: a profile and the flag.
func TestClusterOffersSealedEnv(t *testing.T) {
	member := func(id string, profile string, sealed bool) cluster.Member {
		m := offerMember(id, "worker", models.RuntimeFirecrackerNitro)
		m.Capacity.ConfidentialGuests = true
		m.Capacity.ConfidentialProfile = profile
		m.Capacity.SealedEnv = sealed
		return m
	}
	// c: a flag with no profile, which placement would not take.
	c := &runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""), fv: cluster.ConfidentialEnvFSMOpsVersion,
		members: []cluster.Member{member("a", "sealed", true), member("b", "open", false), member("c", "", true)}}
	if got := clusterOffers(c); got.sealedEnvNodes != 1 || got.confidentialNodes != 3 || got.clone().sealedEnvNodes != 1 {
		t.Fatalf("offers %+v", got)
	}
	// Below the version that records a sealed env, no node offers one: a
	// server would refuse the create.
	for _, fv := range []int{0, cluster.ConfidentialEnvFSMOpsVersion - 1} {
		c.fv = fv
		if got := clusterOffers(c); got.sealedEnvNodes != 0 || got.confidentialNodes != 3 {
			t.Fatalf("cluster version %d: offers %+v", fv, got)
		}
	}
	// Nor does a client that cannot read the version.
	if got := clusterOffers(membersOnly{Noop: c.Noop, members: c.members}); got.sealedEnvNodes != 0 || got.confidentialNodes != 3 {
		t.Fatalf("no version: offers %+v", got)
	}
	// With no member that opens a sealed env, the version is not read: on
	// a worker or gateway that read is a control-plane call.
	plain := &runtimeOffersCluster{Noop: c.Noop, fv: cluster.ConfidentialEnvFSMOpsVersion, members: []cluster.Member{member("b", "open", false)}}
	if got := clusterOffers(plain); got.sealedEnvNodes != 0 || plain.fvReads.Load() != 0 {
		t.Fatalf("no sealed env member: offers %+v after %d version reads", got, plain.fvReads.Load())
	}
}

// A server reads the active version from its FSM, and a worker or gateway
// from a server: on Kubernetes the gateways answer GET /v1/confidential, so
// both must read it, or a gateway would never name the env key.
var (
	_ activeVersionReader = (*cluster.Cluster)(nil)
	_ activeVersionReader = (*cluster.Agent)(nil)
)

// membersOnly is a cluster client that reads the members and not the
// active cluster version.
type membersOnly struct {
	*cluster.Noop
	members []cluster.Member
}

func (c membersOnly) Members() []cluster.Member { return c.members }

// GET /v1/confidential on a cluster names the env key only while a member
// opens sealed env, the cluster runs the version that records it, and this
// node has the key: a node with the key names none while no member could
// take the create.
func TestConfidentialInfoSealedEnvOnACluster(t *testing.T) {
	_, spki := envKeyPair(t)
	member := func(sealed bool) cluster.Member {
		m := offerMember("w1", "worker", models.RuntimeFirecrackerNitro)
		m.Capacity.ConfidentialGuests, m.Capacity.ConfidentialProfile, m.Capacity.SealedEnv = true, confidential.ProfileSealed, sealed
		return m
	}
	for _, tc := range []struct {
		name   string
		sealed bool
		fv     int
		key    string
		want   bool
	}{
		{"a member opens it, at the version", true, cluster.ConfidentialEnvFSMOpsVersion, sealedEnvKey, true},
		{"a member opens it, below the version", true, cluster.ConfidentialEnvFSMOpsVersion - 1, sealedEnvKey, false},
		{"no version written yet", true, 0, sealedEnvKey, false},
		{"this node has the key, no member opens it", false, cluster.ConfidentialEnvFSMOpsVersion, sealedEnvKey, false},
		{"a member opens it, this node has no key", true, cluster.ConfidentialEnvFSMOpsVersion, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{EnableCluster: true, ConfidentialEnvKeyARN: tc.key, ConfidentialEnvPublicKey: spki}}
			svc.AttachCluster(&runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""), fv: tc.fv,
				members: []cluster.Member{member(tc.sealed)}})
			got := svc.ConfidentialInfo(paymentsCtx())
			if (got.EnvKey != nil) != tc.want || (tc.want && got.EnvKey.KeyARN != sealedEnvKey) {
				t.Fatalf("env key %+v, want one: %v", got.EnvKey, tc.want)
			}
		})
	}
}

// logLineWith is the first line of logs that holds msg, or "": a check of
// one log line's fields that other lines cannot satisfy for it.
func logLineWith(logs, msg string) string {
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, msg) {
			return line
		}
	}
	return ""
}
