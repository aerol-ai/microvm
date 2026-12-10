package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/attestbox"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	nat "github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	releaseRole = "arn:aws:iam::111122223333:role/team-acme"
	releaseKey  = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
)

// GuestReleaseNonce and ReleaseGuestToken of the test worker go to its
// server, as the named node (the cluster's two release routes).
func (c *signingWorker) GuestReleaseNonce(ctx context.Context, req cluster.GuestReleaseNonceRequest) (cluster.GuestReleaseNonceResponse, error) {
	return c.server.GuestReleaseNonceFor(ctx, c.SelfNodeID(), c.asServer, req)
}

func (c *signingWorker) ReleaseGuestToken(ctx context.Context, req cluster.GuestReleaseRequest) (cluster.GuestReleaseResponse, error) {
	resp, err := c.server.ReleaseGuestTokenFor(ctx, c.SelfNodeID(), c.asServer, req)
	if errors.Is(err, ErrIdentityRoleRemoved) {
		return resp, cluster.ErrIdentityRoleGone
	}
	return resp, err
}

// releaseFixture is a deployment that releases, a test root standing in
// for AWS's, and a guest's key.
type releaseFixture struct {
	t         *testing.T
	ca        *nat.CA
	key       *rsa.PrivateKey
	spki      []byte
	now       time.Time
	published map[int]string
	agent     string
	image     string
	// command is the create's container_command (nil: the image's own).
	command []string
	// env is the digest of the create's sealed env ("" for none): the
	// record's, and what the guest measures into PCR16's env=.
	env string
	kms confidential.KMS
}

func newReleaseFixture(t *testing.T) *releaseFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	now := time.Now().UTC().Truncate(time.Millisecond)
	published := map[int]string{}
	for _, i := range []int{0, 1, 2, 6} {
		published[i] = confidential.MeasuredPCRHex(fmt.Sprintf("published PCR%d", i))
	}
	kms, err := confidential.NewKMS(releaseRole, releaseKey, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return &releaseFixture{t: t, ca: nat.NewCA(t, now.Add(-time.Hour), now.Add(time.Hour)), key: key, spki: spki, now: now,
		published: published, agent: "sha256:" + strings.Repeat("a", 64),
		image: "docker.io/library/alpine@sha256:" + strings.Repeat("d", 64), kms: kms}
}

// on makes svc a deployment that releases to the fixture's guests.
func (f *releaseFixture) on(svc *Service) {
	svc.cfg.ConfidentialKMSKeyARN = releaseKey
	svc.cfg.ConfidentialAgentSHA256 = []string{f.agent}
	svc.cfg.ConfidentialProfiles = []string{confidential.ProfileOpen, confidential.ProfileSealed}
	svc.guestRelease.root = f.ca.RootSHA256()
	svc.guestRelease.pcrs = f.published
	svc.guestRelease.now = func() time.Time { return f.now }
}

func (f *releaseFixture) expect(sandboxID, owner string) releaseExpect {
	return releaseExpect{sandboxID: sandboxID, ownerRef: owner, image: f.image, command: confidential.CommandText(f.command), env: f.env,
		identity: models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}}
}

// doc is the NSM's answer for a guest of sandboxID: the measures a good
// guest has, with edit applied.
func (f *releaseFixture) doc(sandboxID, owner string, nonce []byte, edit func(*nat.Doc)) []byte {
	m := confidential.Measures{Image: confidential.PulledDigest(f.image), Agent: f.agent, Command: f.command, Env: f.env, Profile: confidential.ProfileSealed,
		SandboxID: sandboxID, Owner: owner, KMS: f.kms}
	pcrs := map[int][]byte{}
	for i, h := range f.published {
		pcrs[i], _ = hex.DecodeString(h)
	}
	for i, h := range m.PCRs() {
		pcrs[16+i], _ = hex.DecodeString(h)
	}
	d := nat.Doc{Timestamp: f.now, Nonce: nonce, PCRs: pcrs, PublicKey: f.spki}
	if edit != nil {
		edit(&d)
	}
	return nat.NSMAnswer(f.ca.Sign(f.t, d))
}

// tokenClaims opens a sealed token with the guest's key and reads its
// claims.
func (f *releaseFixture) tokenClaims(sealed []byte) map[string]any {
	f.t.Helper()
	raw, err := attestbox.Open(f.key, sealed)
	if err != nil {
		f.t.Fatalf("open the sealed token: %v", err)
	}
	parts := strings.Split(string(raw), ".")
	if len(parts) != 3 {
		f.t.Fatalf("not a JWT: %d parts", len(parts))
	}
	body, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		f.t.Fatal(err)
	}
	return claims
}

func newReleaseHarness(t *testing.T) (*identityHarness, *releaseFixture) {
	t.Helper()
	h := newIdentityHarness(t)
	f := newReleaseFixture(t)
	f.on(h.svc)
	h.allow(t, "acme", "deploy", "runner")
	if err := h.svc.EnsureIdentityKeysReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h, f
}

// A single node releases to a confidential create it is running: a nonce,
// a document on it with the guest's key and the right PCR16-19, and back
// comes the sandbox's token, sealed to that key, carrying the sandbox as a
// session tag; the audit log records it, without the token.
func TestReleaseGuestTokenOnASingleNode(t *testing.T) {
	h, f := newReleaseHarness(t)
	ctx := context.Background()
	done := h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))
	defer done()
	nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
	if err != nil || len(nonce) != releaseNonceSize {
		t.Fatalf("nonce = %x, %v", nonce, err)
	}
	rel, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil))
	if err != nil {
		t.Fatal(err)
	}
	claims := f.tokenClaims(rel.Sealed)
	if claims["sandbox"] != "sb-conf" || claims["sub"] != "team:acme:role:deploy" || claims["aud"] != cloudidentity.DefaultAudience {
		t.Fatalf("claims = %v", claims)
	}
	tags, _ := json.Marshal(claims["https://aws.amazon.com/tags"])
	if string(tags) != `{"principal_tags":{"sandbox":["sb-conf"]}}` {
		t.Fatalf("session tags = %s", tags)
	}
	if !rel.Expires.After(time.Now().Add(50 * time.Minute)) {
		t.Errorf("expires %s", rel.Expires)
	}
	raw, _ := attestbox.Open(f.key, rel.Sealed)
	events := h.sink.Events()
	if len(events) != 1 || events[0].Kind != KindIdentityTokenIssued || !strings.Contains(events[0].Reason, "release=attested") ||
		strings.Contains(fmt.Sprint(events[0]), string(raw)) {
		t.Fatalf("audit = %+v", events)
	}
	// After the create, the node checks against the sandbox's row.
	done()
	if _, err := h.svc.GuestReleaseNonce(ctx, "sb-conf"); err == nil {
		t.Fatal("a nonce for a sandbox with no create in flight and no row")
	}
}

// Each D12 check refuses on its own, and the refusal names the check.
func TestReleaseGuestTokenRefuses(t *testing.T) {
	ctx := context.Background()
	other := nat.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	for _, tc := range []struct {
		name   string
		setup  func(h *identityHarness, f *releaseFixture)
		doc    func(f *releaseFixture, d *nat.Doc)
		nonce  func(nonce []byte) []byte
		answer func(f *releaseFixture, nonce []byte) []byte
		want   string
	}{
		{name: "another image (PCR16)", doc: func(f *releaseFixture, d *nat.Doc) {
			d.PCRs[16] = confidential.MeasuredPCR(confidential.ImageText("sha256:"+strings.Repeat("e", 64), f.agent, confidential.CommandImage, confidential.EnvNone))
		}, want: "PCR16 is not image"},
		{name: "an agent this server does not know (PCR16)", doc: func(f *releaseFixture, d *nat.Doc) {
			d.PCRs[16] = confidential.MeasuredPCR(confidential.ImageText(confidential.PulledDigest(f.image), "sha256:"+strings.Repeat("f", 64), confidential.CommandImage, confidential.EnvNone))
		}, want: "PCR16 is not image"},
		// The host changed the program: the guest measured and runs
		// another command than the create named.
		{name: "another program (PCR16 cmd=)", doc: func(f *releaseFixture, d *nat.Doc) {
			d.PCRs[16] = confidential.MeasuredPCR(confidential.ImageText(confidential.PulledDigest(f.image), f.agent,
				confidential.CommandText([]string{"/bin/sh", "-c", "other"}), confidential.EnvNone))
		}, want: "PCR16 is not image"},
		{name: "a profile this server does not release to (PCR17)", setup: func(h *identityHarness, _ *releaseFixture) {
			h.svc.cfg.ConfidentialProfiles = []string{confidential.ProfileOpen}
		}, want: "PCR17 is not a profile"},
		{name: "another sandbox (PCR18)", doc: func(_ *releaseFixture, d *nat.Doc) {
			d.PCRs[18] = confidential.MeasuredPCR(fmt.Sprintf(confidential.SandboxMeasure, "sb-other", "team:acme"))
		}, want: "PCR18"},
		{name: "another owner (PCR18)", doc: func(_ *releaseFixture, d *nat.Doc) {
			d.PCRs[18] = confidential.MeasuredPCR(fmt.Sprintf(confidential.SandboxMeasure, "sb-conf", "team:evil"))
		}, want: "PCR18"},
		{name: "another KMS key (PCR19)", doc: func(_ *releaseFixture, d *nat.Doc) {
			k, _ := confidential.NewKMS(releaseRole, "arn:aws:kms:eu-west-1:999999999999:key/1234abcd-12ab-34cd-56ef-1234567890ab", testIssuer)
			d.PCRs[19] = confidential.MeasuredPCR(k.Text())
		}, want: "PCR19"},
		{name: "no KMS (PCR19)", doc: func(_ *releaseFixture, d *nat.Doc) {
			d.PCRs[19] = confidential.MeasuredPCR(confidential.KMSNone)
		}, want: "PCR19"},
		{name: "another EIF (PCR0)", doc: func(_ *releaseFixture, d *nat.Doc) {
			d.PCRs[0] = confidential.MeasuredPCR("another kernel")
		}, want: "PCR0"},
		{name: "a document from another root", answer: func(f *releaseFixture, nonce []byte) []byte {
			pcrs := map[int][]byte{}
			for i, h := range f.published {
				pcrs[i], _ = hex.DecodeString(h)
			}
			return nat.NSMAnswer(other.Sign(t, nat.Doc{Timestamp: f.now, Nonce: nonce, PCRs: pcrs, PublicKey: f.spki}))
		}, want: "chain"},
		{name: "no public key", doc: func(_ *releaseFixture, d *nat.Doc) { d.PublicKey = nil }, want: "public key"},
		{name: "a document made before the nonce", doc: func(f *releaseFixture, d *nat.Doc) {
			d.Timestamp = f.now.Add(-releaseNonceTTL - 10*time.Minute)
		}, want: "made at"},
		{name: "a document on another nonce", doc: func(_ *releaseFixture, d *nat.Doc) { d.Nonce = []byte("another") }, want: "nonce"},
		{name: "a nonce no server made", nonce: func([]byte) []byte { return bytes.Repeat([]byte{1}, releaseNonceSize) }, want: "not one a server made"},
		{name: "a nonce of another shape", nonce: func([]byte) []byte { return []byte("short") }, want: "not one a server made"},
		{name: "an expired nonce", setup: func(h *identityHarness, f *releaseFixture) {
			later := f.now.Add(releaseNonceTTL + time.Second)
			h.svc.guestRelease.now = func() time.Time { return later }
		}, want: "expired"},
		{name: "a role taken off the allow list", setup: func(h *identityHarness, _ *releaseFixture) {
			if err := h.svc.DeleteIdentityRole(adminCtx(), "acme", "deploy"); err != nil {
				t.Fatal(err)
			}
		}, want: "role"},
		{name: "no agent known", setup: func(h *identityHarness, _ *releaseFixture) {
			h.svc.cfg.ConfidentialAgentSHA256 = nil
			h.svc.cfg.ToolboxBinaryPath = filepath.Join(t.TempDir(), "missing")
		}, want: "knows no agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, f := newReleaseHarness(t)
			defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
			nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
			if err != nil {
				t.Fatal(err)
			}
			answer := f.doc("sb-conf", "team:acme", nonce, func(d *nat.Doc) {
				if tc.doc != nil {
					tc.doc(f, d)
				}
			})
			if tc.answer != nil {
				answer = tc.answer(f, nonce)
			}
			if tc.nonce != nil {
				nonce = tc.nonce(nonce)
			}
			if tc.setup != nil {
				tc.setup(h, f)
			}
			rel, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, answer)
			if err == nil || !strings.Contains(err.Error(), tc.want) || rel.Sealed != nil {
				t.Fatalf("release = %v, want %q", err, tc.want)
			}
			if len(h.sink.Events()) != 0 {
				t.Error("a refused release was recorded as issued")
			}
		})
	}
}

// What the release needs of the deployment and the sandbox.
func TestReleaseGuestTokenNeeds(t *testing.T) {
	ctx := context.Background()
	t.Run("a deployment with no KMS key releases nothing", func(t *testing.T) {
		h, _ := newReleaseHarness(t)
		h.svc.cfg.ConfidentialKMSKeyARN = ""
		if _, err := h.svc.GuestReleaseNonce(ctx, "sb-conf"); !errors.Is(err, ErrConfidentialReleaseOff) {
			t.Fatalf("nonce = %v", err)
		}
		if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nil, nil); !errors.Is(err, ErrConfidentialReleaseOff) {
			t.Fatalf("release = %v", err)
		}
	})
	for name, edit := range map[string]func(*releaseExpect){
		"an identity with no aws_role_arn": func(e *releaseExpect) { e.identity.AWSRoleARN = "" },
		"an image not named by a digest":   func(e *releaseExpect) { e.image = "alpine:3.20" },
		// The create named a program; the guest runs the image's own.
		"a guest that does not run the create's command": func(e *releaseExpect) { e.command = confidential.CommandText([]string{"/srv/app"}) },
	} {
		t.Run(name, func(t *testing.T) {
			h, f := newReleaseHarness(t)
			exp := f.expect("sb-conf", "team:acme")
			edit(&exp)
			defer h.svc.beginGuestRelease(exp)()
			nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil)); err == nil {
				t.Fatal("released")
			}
		})
	}
	t.Run("a single node takes no peer's request", func(t *testing.T) {
		h, f := newReleaseHarness(t)
		defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
		if _, err := h.svc.GuestReleaseNonceFor(ctx, "wkr-1", false, cluster.GuestReleaseNonceRequest{SandboxID: "sb-conf"}); !errors.Is(err, ErrServerSigningOff) {
			t.Fatalf("nonce for a peer = %v", err)
		}
		if _, err := h.svc.GuestReleaseNonceFor(ctx, "", false, cluster.GuestReleaseNonceRequest{SandboxID: " "}); err == nil {
			t.Fatal("a nonce for no sandbox")
		}
	})
}

// A release that cannot finish refuses with the step that failed, and
// hands back no box: a seal with no randomness, a published pin that is
// not hex, an answer that is not the NSM's, a role ARN NewKMS refuses.
func TestReleaseGuestTokenFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		setup  func(h *identityHarness, exp *releaseExpect)
		answer func(f *releaseFixture, nonce []byte) []byte
		want   error
		text   string
	}{
		// The server's own failure, not a refusal of the guest: 503, so
		// the owner node tries again (pkg/api/v1 signStatus).
		{name: "the seal has no randomness", setup: func(h *identityHarness, _ *releaseExpect) { h.svc.guestRelease.rand = bytes.NewReader(nil) },
			want: errReleaseSeal, text: "seal the token"},
		{name: "a published pin that is not hex", setup: func(h *identityHarness, _ *releaseExpect) { h.svc.guestRelease.pcrs = map[int]string{0: "zz"} },
			text: "published PCR0 is not hex"},
		// With no test pins, a server checks the build's own: the
		// fixture's guest is not that build.
		{name: "the build's own pins", setup: func(h *identityHarness, _ *releaseExpect) { h.svc.guestRelease.pcrs = nil },
			want: ErrGuestReleaseRefused, text: "PCR0"},
		{name: "not the NSM's answer", answer: func(*releaseFixture, []byte) []byte { return []byte("not cbor") },
			want: ErrGuestReleaseRefused},
		{name: "a role ARN that names no role", setup: func(_ *identityHarness, exp *releaseExpect) { exp.identity.AWSRoleARN = "arn:aws:s3:::bucket" },
			want: ErrIdentityInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, f := newReleaseHarness(t)
			exp := f.expect("sb-conf", "team:acme")
			if tc.setup != nil {
				tc.setup(h, &exp)
			}
			defer h.svc.beginGuestRelease(exp)()
			nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
			if err != nil {
				t.Fatal(err)
			}
			answer := f.doc("sb-conf", "team:acme", nonce, nil)
			if tc.answer != nil {
				answer = tc.answer(f, nonce)
			}
			rel, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, answer)
			if err == nil || len(rel.Sealed) != 0 || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("release = %d bytes, %v; want %v %q", len(rel.Sealed), err, tc.want, tc.text)
			}
			if errors.Is(tc.want, errReleaseSeal) && errors.Is(err, ErrGuestReleaseRefused) {
				t.Fatalf("a server-side seal failure is a refusal of the guest: %v", err)
			}
			if n := len(h.sink.Events()); n != 0 {
				t.Fatalf("%d audit records for a refused release", n)
			}
		})
	}
	// A server whose signing key is gone makes no nonce and seals no
	// token, even for a nonce it gave before.
	t.Run("no signing key", func(t *testing.T) {
		h, f := newReleaseHarness(t)
		defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
		nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
		if err != nil {
			t.Fatal(err)
		}
		h.svc.identity.signer.Store(&identitySigner{loadedAt: h.svc.identityNow()})
		rel, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil))
		if !errors.Is(err, errIdentitySign) || len(rel.Sealed) != 0 {
			t.Fatalf("release = %d bytes, %v", len(rel.Sealed), err)
		}
		if _, err := h.svc.GuestReleaseNonce(ctx, "sb-conf"); !errors.Is(err, errIdentitySign) {
			t.Fatalf("nonce = %v", err)
		}
	})
	// With no clock of its own, the nonce is made on the wall clock, and
	// a create's lifetime comes from its context.
	t.Run("the wall clock and the create's lifetime", func(t *testing.T) {
		h, f := newReleaseHarness(t)
		h.svc.guestRelease.now = nil
		defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
		inc := secrets.ContextWithIncarnationID(ctx, "inc-1")
		if got := h.svc.releaseIncarnation(inc, "sb-conf"); got != "inc-1" {
			t.Fatalf("incarnation = %q", got)
		}
		nonce, err := h.svc.GuestReleaseNonce(inc, "sb-conf")
		if err != nil {
			t.Fatal(err)
		}
		signer, err := h.svc.currentIdentitySigner(ctx)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := checkReleaseNonce(signer.signer, nonce, "sb-conf", "inc-1", time.Now())
		if err != nil || time.Since(issued) > time.Minute || time.Since(issued) < -time.Minute {
			t.Fatalf("issued %s, %v", issued, err)
		}
		if _, err := checkReleaseNonce(signer.signer, nonce, "sb-conf", "inc-2", time.Now()); !errors.Is(err, ErrGuestReleaseRefused) {
			t.Fatalf("a nonce for another lifetime = %v", err)
		}
	})
}

// After the create, a single node checks a start's guest against the
// sandbox's row and its identity row; a release for another lifetime of
// the sandbox is refused.
func TestReleaseGuestTokenFromTheRow(t *testing.T) {
	h, f := newReleaseHarness(t)
	h.allow(t, "payments", "deploy", "runner")
	ctx := controlplane.ContextWithAccess(context.Background(), paymentsToken())
	resp, err := h.svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: f.image,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}})
	if err != nil {
		t.Fatal(err)
	}
	bg := context.Background()
	nonce, err := h.svc.GuestReleaseNonce(bg, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := h.svc.ReleaseGuestToken(bg, resp.ID, nonce, f.doc(resp.ID, "team:payments", nonce, nil))
	if err != nil {
		t.Fatal(err)
	}
	if claims := f.tokenClaims(rel.Sealed); claims["sandbox"] != resp.ID {
		t.Fatalf("claims = %v", claims)
	}
	if _, err := h.svc.GuestReleaseNonceFor(bg, "", false, cluster.GuestReleaseNonceRequest{SandboxID: resp.ID, IncarnationID: "another"}); err == nil {
		t.Fatal("a nonce for another lifetime")
	}
	// The row's container_command is the program the guest must run.
	withCmd, err := h.svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: f.image, ContainerCommand: []string{"/srv/app", "--port", "8080"},
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err = h.svc.GuestReleaseNonce(bg, withCmd.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ReleaseGuestToken(bg, withCmd.ID, nonce, f.doc(withCmd.ID, "team:payments", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) {
		t.Fatalf("a guest of the image's own command = %v", err)
	}
	f.command = []string{"/srv/app", "--port", "8080"}
	if _, err := h.svc.ReleaseGuestToken(bg, withCmd.ID, nonce, f.doc(withCmd.ID, "team:payments", nonce, nil)); err != nil {
		t.Fatalf("the guest of the row's command: %v", err)
	}
	f.command = nil
	// A sandbox with no identity has nothing to release.
	plain, err := h.svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: f.image})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.GuestReleaseNonce(bg, plain.ID); !errors.Is(err, ErrIdentityNotOnSandbox) {
		t.Fatalf("nonce for a sandbox with no identity = %v", err)
	}
}

// Once servers sign, a worker's guest gets its nonce and its token from a
// server, which checks against the placement and only for the owner node;
// a worker cannot make or check a nonce itself. The worker's create names
// the reservation's lifetime on its context (clustercreate overlap.go).
func TestReleaseGuestTokenOnceServersSign(t *testing.T) {
	h, worker, srv, wk := identityPair(t)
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
	srv.placements["sb-c"] = confidentialPlacement(f.image)
	nonce, err := worker.GuestReleaseNonce(ctx, "sb-c")
	if err != nil {
		t.Fatal(err)
	}
	rel, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil))
	if err != nil {
		t.Fatal(err)
	}
	if claims := f.tokenClaims(rel.Sealed); claims["sandbox"] != "sb-c" {
		t.Fatalf("claims = %v", claims)
	}
	// Another node may not ask for the sandbox.
	if _, err := h.svc.GuestReleaseNonceFor(ctx, "wkr-2", false, cluster.GuestReleaseNonceRequest{SandboxID: "sb-c", IncarnationID: "inc-1"}); !errors.Is(err, ErrSignNotOwner) {
		t.Fatalf("another node's nonce = %v", err)
	}
	// A release names the sandbox's lifetime: another one, or none, is
	// refused.
	for _, inc := range []string{"inc-2", "", " "} {
		if _, err := h.svc.GuestReleaseNonceFor(ctx, "wkr-1", false, cluster.GuestReleaseNonceRequest{SandboxID: "sb-c", IncarnationID: inc}); err == nil {
			t.Fatalf("a nonce for lifetime %q", inc)
		}
	}
	for name, p := range map[string]cluster.Placement{
		"no placement":      {},
		"no identity":       {SandboxID: "sb-c", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", Confidential: true, ConfidentialImage: f.image, Spec: &models.CreateSandboxRequest{Image: f.image}},
		"a placement going": {SandboxID: "sb-c", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", Confidential: true, ConfidentialImage: f.image, State: cluster.PlacementStateDeleting, Spec: srv.placements["sb-c"].Spec},
		// No server recorded the sandbox as confidential (an older
		// cluster version, or a node that did not say it runs
		// confidential guests): nothing is released.
		"no confidential record": func() cluster.Placement {
			p := confidentialPlacement(f.image)
			p.Confidential, p.ConfidentialImage = false, ""
			return p
		}(),
	} {
		if p.SandboxID == "" {
			delete(srv.placements, "sb-c")
		} else {
			srv.placements["sb-c"] = p
		}
		if _, err := worker.GuestReleaseNonce(ctx, "sb-c"); err == nil {
			t.Errorf("%s: a nonce", name)
		}
	}
	// The role taken off the list on the server: the worker hears it gone.
	srv.placements["sb-c"] = confidentialPlacement(f.image)
	nonce, _ = worker.GuestReleaseNonce(ctx, "sb-c")
	if err := h.svc.DeleteIdentityRole(adminCtx(), "acme", "deploy"); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, errIdentityRoleRemoved) {
		t.Fatalf("release with the role gone = %v", err)
	}
	_ = wk
}

// A mixed node (a server that also runs sandboxes) releases to its own
// confidential sandbox's guest, before and after servers sign. Once they
// sign, it asks itself as the owner node, so the owner check still holds:
// a sandbox another node owns gets no nonce and no release from it. In the
// live moves run m2-mv-12041724 the target was such a node, and every
// start of the moved sandbox failed with "only the sandbox's owner node may
// ask for its tokens".
func TestReleaseGuestTokenOnAMixedNode(t *testing.T) {
	h, _, srv, _ := identityPair(t)
	f := newReleaseFixture(t)
	f.on(h.svc)
	ctx := secrets.ContextWithIncarnationID(context.Background(), "inc-1")
	h.allow(t, "acme", "deploy", "runner")
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	release := func(id string) (map[string]any, error) {
		t.Helper()
		nonce, err := h.svc.GuestReleaseNonce(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("nonce: %w", err)
		}
		rel, err := h.svc.ReleaseGuestToken(ctx, id, nonce, f.doc(id, "team:acme", nonce, nil))
		if err != nil {
			return nil, fmt.Errorf("release: %w", err)
		}
		return f.tokenClaims(rel.Sealed), nil
	}

	// Before servers sign: the node is its own server, for its create.
	done := h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))
	if claims, err := release("sb-conf"); err != nil || claims["sandbox"] != "sb-conf" {
		t.Fatalf("before servers sign: %v, %v", claims, err)
	}
	done()

	turnOnServerSigning(t, h.svc, time.Now())
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	own := confidentialPlacement(f.image)
	own.OwnerNodeID = "srv-1"
	srv.placements["sb-c"] = own
	if claims, err := release("sb-c"); err != nil || claims["sandbox"] != "sb-c" {
		t.Fatalf("its own sandbox once servers sign: %v, %v", claims, err)
	}

	// Another node's sandbox: refused at the nonce, and at the release
	// with a nonce made while this node still owned it.
	nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-c")
	if err != nil {
		t.Fatal(err)
	}
	srv.placements["sb-c"] = confidentialPlacement(f.image) // wkr-1's
	if _, err := h.svc.GuestReleaseNonce(ctx, "sb-c"); !errors.Is(err, ErrSignNotOwner) {
		t.Fatalf("a nonce for another node's sandbox = %v", err)
	}
	if _, err := h.svc.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, ErrSignNotOwner) {
		t.Fatalf("a release for another node's sandbox = %v", err)
	}
}

// confidentialPlacement is a placement a server recorded as confidential,
// with image, for wkr-1 in its lifetime inc-1.
func confidentialPlacement(image string) cluster.Placement {
	return cluster.Placement{SandboxID: "sb-c", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", OwnerRef: "team:acme",
		Confidential: true, ConfidentialImage: image, ConfidentialCommand: confidential.CommandImage,
		Spec: &models.CreateSandboxRequest{Image: image, Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}}}
}

// The image a server releases against is the one it recorded at create,
// not the spec's: an owner node that rewrites its sandbox's spec to
// another image gets no token for a guest of that image, and the guest of
// the recorded one still gets its token. The plain sign route refuses a
// confidential sandbox: its token goes only sealed to its guest.
func TestReleaseGuestTokenUsesTheServersRecord(t *testing.T) {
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
	other := "docker.io/library/alpine@sha256:" + strings.Repeat("e", 64)
	p := confidentialPlacement(f.image)
	p.Spec.Image = other // the owner's spec write
	srv.placements["sb-c"] = p

	nonce, err := worker.GuestReleaseNonce(ctx, "sb-c")
	if err != nil {
		t.Fatal(err)
	}
	asOther := f.doc("sb-c", "team:acme", nonce, func(d *nat.Doc) {
		d.PCRs[16] = confidential.MeasuredPCR(confidential.ImageText(confidential.PulledDigest(other), f.agent, confidential.CommandImage, confidential.EnvNone))
	})
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, asOther); !errors.Is(err, ErrGuestReleaseRefused) || !strings.Contains(err.Error(), "PCR16") {
		t.Fatalf("a guest of the spec's rewritten image = %v", err)
	}
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); err != nil {
		t.Fatalf("the guest of the recorded image: %v", err)
	}

	_, err = h.svc.SignIdentityTokenFor(ctx, "wkr-1", false, cluster.IdentityTokenSignRequest{SandboxID: "sb-c", IncarnationID: "inc-1"})
	if !errors.Is(err, ErrSignConfidential) {
		t.Fatalf("a plain token for a confidential sandbox = %v", err)
	}
	// The same sandbox with no record is a plain one: the route signs.
	p.Confidential, p.ConfidentialImage = false, ""
	srv.placements["sb-c"] = p
	if _, err := h.svc.SignIdentityTokenFor(ctx, "wkr-1", false, cluster.IdentityTokenSignRequest{SandboxID: "sb-c", IncarnationID: "inc-1"}); err != nil {
		t.Fatalf("a plain sandbox's token: %v", err)
	}
}

// Two creates of one ID on a node (a retry racing the first): whichever
// ends first takes only its own entry away, and a release reads the
// newest one still running.
func TestBeginGuestReleaseTwiceForOneID(t *testing.T) {
	h, f := newReleaseHarness(t)
	first := f.expect("sb-conf", "team:acme")
	second := first // the same expectation, as a retry has
	doneFirst := h.svc.beginGuestRelease(first)
	doneSecond := h.svc.beginGuestRelease(second)
	doneFirst()
	doneFirst() // a second call changes nothing
	if _, ok := h.svc.guestRelease.pending.Load("sb-conf"); !ok {
		t.Fatal("the first create's end took the second's entry away")
	}
	doneSecond()
	if _, ok := h.svc.guestRelease.pending.Load("sb-conf"); ok {
		t.Fatal("an entry is left after both creates ended")
	}
	// The other order, with two different expectations: the newest is read.
	older := f.expect("sb-conf", "team:acme")
	newer := f.expect("sb-conf", "team:acme")
	newer.image = "docker.io/library/alpine@sha256:" + strings.Repeat("e", 64)
	doneOlder := h.svc.beginGuestRelease(older)
	doneNewer := h.svc.beginGuestRelease(newer)
	if got, _ := h.svc.guestRelease.pending.Load("sb-conf"); got.image != newer.image {
		t.Fatalf("read %q, want the newest", got.image)
	}
	doneNewer()
	if got, ok := h.svc.guestRelease.pending.Load("sb-conf"); !ok || got.image != older.image {
		t.Fatalf("after the newer ended: %q %v", got.image, ok)
	}
	doneOlder()
}

// A nonce made under a signing key that a rotation has just replaced is
// still taken until its own expiry; one under a key retired long ago is
// not.
func TestReleaseNonceAcrossAKeyRotation(t *testing.T) {
	h, f := newReleaseHarness(t)
	ctx := context.Background()
	defer h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))()
	nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
	if err != nil {
		t.Fatal(err)
	}
	before, err := h.svc.currentIdentitySigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.RotateIdentityKey(ctx, before.signer.KeyID); err != nil {
		t.Fatal(err)
	}
	h.svc.identity.signer.Store(nil) // read the rotated set
	after, err := h.svc.currentIdentitySigner(ctx)
	if err != nil || after.signer.KeyID == before.signer.KeyID {
		t.Fatalf("no rotation: %v", err)
	}
	if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, nil)); err != nil {
		t.Fatalf("a nonce from just before the rotation: %v", err)
	}
	// Long after the rotation, the old key no longer counts (the nonce's
	// own expiry would refuse it too; this checks the key window).
	if _, err := h.svc.checkReleaseNonceAnyKey(after, nonce, "sb-conf", "", time.Now().Add(releaseNonceTTL+identitySignerTTL+time.Minute)); !errors.Is(err, errReleaseNonceMAC) {
		t.Fatalf("a nonce under a key retired long ago = %v", err)
	}
}

// A server that has read a rotation makes nonces with the old next key; a
// server that has not read it yet still holds that key as its next key and
// takes the nonce, so the guest's release does not fail for up to a signer
// view's age after each rotation. A next key this node could not make the
// signing key (here: one it cannot open, or one stamped further ahead than
// any lead) is never tried.
func TestReleaseNonceUnderTheNextKey(t *testing.T) {
	h, _ := newReleaseHarness(t)
	ctx := context.Background()
	stale, err := h.svc.currentIdentitySigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, ok := stale.set.Pending()
	if !ok {
		t.Fatal("the release harness has no next key")
	}
	nextKey, err := h.svc.openIdentityKey(next)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(releaseNonceTTL)
	rotated := releaseNonce(cloudidentity.Signer{KeyID: next.ID, Key: nextKey}, "sb-conf", "", expiry)
	if _, err := h.svc.checkReleaseNonceAnyKey(stale, rotated, "sb-conf", "", time.Now()); err != nil {
		t.Fatalf("a nonce under the next key, on a server that has not read the rotation: %v", err)
	}
	if _, err := h.svc.checkReleaseNonceAnyKey(stale, rotated, "sb-other", "", time.Now()); !errors.Is(err, errReleaseNonceMAC) {
		t.Fatalf("the next key's nonce for another sandbox = %v", err)
	}

	foreignKey := mustRSAKey(t)
	foreign, err := cloudidentity.NewKeyRecord(foreignKey, time.Now(), newTestCipher(t).EncryptWithAAD)
	if err != nil {
		t.Fatal(err)
	}
	foreign.NotBeforeUnixNano = time.Now().UnixNano()
	farAhead := next.Clone()
	farAhead.NotBeforeUnixNano = time.Now().Add(cloudidentity.MaxNextKeyLead + identityNextKeyClockSkew + time.Hour).UnixNano()
	for name, tc := range map[string]struct {
		rec cloudidentity.KeyRecord
		key cloudidentity.Signer
	}{
		"a next key this node cannot open":     {foreign, cloudidentity.Signer{KeyID: foreign.ID, Key: foreignKey}},
		"a next key further ahead than a lead": {farAhead, cloudidentity.Signer{KeyID: next.ID, Key: nextKey}},
	} {
		set, err := stale.set.WithPending(tc.rec, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		view := &identitySigner{set: set, signer: stale.signer, loadedAt: stale.loadedAt}
		nonce := releaseNonce(tc.key, "sb-conf", "", expiry)
		if _, err := h.svc.checkReleaseNonceAnyKey(view, nonce, "sb-conf", "", time.Now()); !errors.Is(err, errReleaseNonceMAC) {
			t.Errorf("%s: nonce = %v, want refused", name, err)
		}
	}
}

// Once servers sign, a next key sealed with the shared key (the ring,
// which workers hold too) never counts for a release nonce, even though
// this server opens it: a worker could have made the nonce. Without the
// seal rule the loop's own open would take it, so this case is the one
// that holds the rule.
func TestReleaseNonceRefusesARingSealedNextKeyOnceServersSign(t *testing.T) {
	h, worker, _, _ := identityPair(t)
	ctx := context.Background()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	turnOnServerSigning(t, h.svc, time.Now())
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	h.svc.identity.signer.Store(nil)
	cur, err := h.svc.currentIdentitySigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if active, _ := cur.set.Active(); active.Seal != cloudidentity.SealServer {
		t.Fatalf("the active key is sealed %q, want %q", active.Seal, cloudidentity.SealServer)
	}
	ringKey := mustRSAKey(t)
	ringRec, err := cloudidentity.NewKeyRecord(ringKey, time.Now(), h.svc.cipher.EncryptWithAAD)
	if err != nil {
		t.Fatal(err)
	}
	ringRec.NotBeforeUnixNano = time.Now().Add(15 * time.Minute).UnixNano()
	if _, err := worker.openIdentityKey(ringRec); err != nil {
		t.Fatalf("the worker cannot open the ring-sealed next key, so the case proves nothing: %v", err)
	}
	if _, err := h.svc.openIdentityKey(ringRec); err != nil {
		t.Fatalf("the server cannot open the ring-sealed next key, so the case proves nothing: %v", err)
	}
	set, err := cur.set.WithPending(ringRec, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	view := &identitySigner{set: set, signer: cur.signer, loadedAt: cur.loadedAt}
	nonce := releaseNonce(cloudidentity.Signer{KeyID: ringRec.ID, Key: ringKey}, "sb-conf", "inc-1", time.Now().Add(releaseNonceTTL))
	if _, err := h.svc.checkReleaseNonceAnyKey(view, nonce, "sb-conf", "inc-1", time.Now()); !errors.Is(err, errReleaseNonceMAC) {
		t.Fatalf("a nonce under a ring-sealed next key once servers sign = %v, want refused", err)
	}
}

// A nonce that fails the active key opens the next key once, not once to
// check it and again to try it. Opening a 2048-bit RSA key is most of the
// cost of a refused nonce, so the check, counted in allocations, must stay
// well under two opens.
func TestReleaseNonceOpensTheNextKeyOnce(t *testing.T) {
	h, _ := newReleaseHarness(t)
	cur, err := h.svc.currentIdentitySigner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next, ok := cur.set.Pending()
	if !ok {
		t.Fatal("the release harness has no next key")
	}
	if len(cur.set.Keys) != 2 {
		t.Fatalf("keys = %d, want the active and the next key only", len(cur.set.Keys))
	}
	bad := releaseNonce(cloudidentity.Signer{KeyID: "other", Key: mustRSAKey(t)}, "sb-conf", "", time.Now().Add(releaseNonceTTL))
	open := testing.AllocsPerRun(20, func() {
		if _, err := h.svc.openIdentityKey(next); err != nil {
			t.Fatal(err)
		}
	})
	check := testing.AllocsPerRun(20, func() {
		if _, err := h.svc.checkReleaseNonceAnyKey(cur, bad, "sb-conf", "", time.Now()); !errors.Is(err, errReleaseNonceMAC) {
			t.Fatalf("a nonce under no key of the set = %v", err)
		}
	})
	t.Logf("allocations: one open of the next key %.0f, a refused nonce %.0f", open, check)
	if check >= 1.5*open {
		t.Fatalf("a refused nonce made %.0f allocations, one open of the next key %.0f: the next key is opened more than once", check, open)
	}
}

// The server's own toolboxd names the agent it releases to when no list is
// set; neither set, it releases to none.
func TestReleaseAgents(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	path := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(path, []byte("the agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	svc.cfg.ToolboxBinaryPath = path
	got := svc.releaseAgents()
	sum := sha256.Sum256([]byte("the agent"))
	if len(got) != 1 || got[0] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("agents = %v", got)
	}
	svc.cfg.ConfidentialAgentSHA256 = []string{"sha256:" + strings.Repeat("0", 64)}
	if got := svc.releaseAgents(); got[0] != svc.cfg.ConfidentialAgentSHA256[0] {
		t.Fatalf("the setting is not used: %v", got)
	}
	// A toolboxd that cannot be read yet (an upgrade still copying it) is
	// read again on the next release, not remembered as none.
	late, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	latePath := filepath.Join(t.TempDir(), "toolboxd")
	late.cfg.ToolboxBinaryPath = latePath
	if got := late.releaseAgents(); got != nil {
		t.Fatalf("agents before the file exists = %v", got)
	}
	if err := os.WriteFile(latePath, []byte("the agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := late.releaseAgents(); len(got) != 1 || got[0] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("agents once the file is there = %v", got)
	}
}

// The program a server releases against is the one it recorded at create
// (PCR16 cmd=), not the spec's: an owner node that rewrites the spec's
// container_command, and boots its guest with that command, gets no token;
// the guest of the recorded command gets its token. A record made before
// cluster version 24 has no command, and its guest gets nothing.
func TestReleaseGuestTokenChecksTheRecordedProgram(t *testing.T) {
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
	recorded := []string{"/srv/app", "--port", "8080"}
	p := confidentialPlacement(f.image)
	p.ConfidentialCommand = confidential.CommandText(recorded)
	p.Spec.ContainerCommand = []string{"/bin/sh", "-c", "other"} // the owner's spec write
	srv.placements["sb-c"] = p

	nonce, err := worker.GuestReleaseNonce(ctx, "sb-c")
	if err != nil {
		t.Fatal(err)
	}
	f.command = p.Spec.ContainerCommand
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) ||
		!strings.Contains(err.Error(), "PCR16") {
		t.Fatalf("a guest of the spec's rewritten command = %v", err)
	}
	f.command = nil
	if _, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil)); !errors.Is(err, ErrGuestReleaseRefused) {
		t.Fatalf("a guest of the image's own command = %v", err)
	}
	f.command = recorded
	rel, err := worker.ReleaseGuestToken(ctx, "sb-c", nonce, f.doc("sb-c", "team:acme", nonce, nil))
	if err != nil {
		t.Fatalf("the guest of the recorded command: %v", err)
	}
	if claims := f.tokenClaims(rel.Sealed); claims["sandbox"] != "sb-c" {
		t.Fatalf("claims = %v", claims)
	}

	// A record from before version 24: no program, no nonce.
	p.ConfidentialCommand = ""
	srv.placements["sb-c"] = p
	_, err = h.svc.GuestReleaseNonceFor(ctx, "wkr-1", false, cluster.GuestReleaseNonceRequest{SandboxID: "sb-c", IncarnationID: "inc-1"})
	if !errors.Is(err, ErrGuestReleaseRefused) || !strings.Contains(err.Error(), fmt.Sprintf("has no program: a server records it at create from cluster version %d",
		cluster.ConfidentialCommandFSMOpsVersion)) {
		t.Fatalf("a nonce for a record with no program = %v", err)
	}
}

// The release check ignores PCR20, the hand-off (pkg/confidential
// HandoffPCR). A document lists only locked PCRs: the init's first
// release comes before the hand-off locks PCR20, so its document has no
// PCR20, and the agent's token refreshes after it, so theirs show the
// hand-off's value. A PCR20 of any other value is no business of the
// server's either. Each gets its token, from the create in flight and
// from the row.
func TestReleaseGuestTokenIgnoresTheHandoff(t *testing.T) {
	after, _ := hex.DecodeString(confidential.HandoffAfterHex())
	pcr20 := map[string]func(*nat.Doc){
		"the init's, before the hand-off": func(d *nat.Doc) { delete(d.PCRs, confidential.HandoffPCR) },
		"the agent's refresh, after it":   func(d *nat.Doc) { d.PCRs[confidential.HandoffPCR] = after },
		"a PCR20 of another value":        func(d *nat.Doc) { d.PCRs[confidential.HandoffPCR] = bytes.Repeat([]byte{0x20}, 48) },
	}
	for name, edit := range pcr20 {
		t.Run(name, func(t *testing.T) {
			h, f := newReleaseHarness(t)
			ctx := context.Background()
			done := h.svc.beginGuestRelease(f.expect("sb-conf", "team:acme"))
			nonce, err := h.svc.GuestReleaseNonce(ctx, "sb-conf")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.ReleaseGuestToken(ctx, "sb-conf", nonce, f.doc("sb-conf", "team:acme", nonce, edit)); err != nil {
				t.Fatalf("in flight: %v", err)
			}
			done()
			h.allow(t, "payments", "deploy", "runner")
			resp, err := h.svc.CreateSandbox(controlplane.ContextWithAccess(ctx, paymentsToken()), models.CreateSandboxRequest{Image: f.image,
				Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}})
			if err != nil {
				t.Fatal(err)
			}
			nonce, err = h.svc.GuestReleaseNonce(ctx, resp.ID)
			if err != nil {
				t.Fatal(err)
			}
			rel, err := h.svc.ReleaseGuestToken(ctx, resp.ID, nonce, f.doc(resp.ID, "team:payments", nonce, edit))
			if err != nil {
				t.Fatalf("from the row: %v", err)
			}
			if claims := f.tokenClaims(rel.Sealed); claims["sandbox"] != resp.ID {
				t.Fatalf("claims = %v", claims)
			}
		})
	}
}
