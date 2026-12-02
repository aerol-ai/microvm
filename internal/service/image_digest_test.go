package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/createpolicy"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

var (
	testDigestA = "sha256:" + strings.Repeat("a", 64)
	testDigestB = "sha256:" + strings.Repeat("b", 64)
)

func TestPinImageDigest(t *testing.T) {
	cases := []struct {
		name       string
		image      string
		digest     string
		mode       string
		wantImage  string
		wantDigest string
		wantErr    bool
	}{
		{name: "no digest leaves the image alone", image: "python:3.12", wantImage: "python:3.12"},
		{name: "short hub name is pinned", image: "python:3.12", digest: testDigestA, wantImage: "python@" + testDigestA, wantDigest: testDigestA},
		{name: "full hub name is pinned", image: "docker.io/library/python:3.12", digest: testDigestA, wantImage: "python@" + testDigestA, wantDigest: testDigestA},
		{name: "untagged name is pinned", image: "ghcr.io/acme/app", digest: testDigestA, wantImage: "ghcr.io/acme/app@" + testDigestA, wantDigest: testDigestA},
		{name: "registry with a port is pinned", image: "registry.bank.example:5000/team/app:1.4", digest: testDigestA, wantImage: "registry.bank.example:5000/team/app@" + testDigestA, wantDigest: testDigestA},
		{name: "digest is trimmed", image: "ghcr.io/acme/app:1", digest: "  " + testDigestA + " ", wantImage: "ghcr.io/acme/app@" + testDigestA, wantDigest: testDigestA},
		{name: "image already pinned to the same digest", image: "ghcr.io/acme/app@" + testDigestA, digest: testDigestA, wantImage: "ghcr.io/acme/app@" + testDigestA, wantDigest: testDigestA},
		{name: "image pinned to another digest is refused", image: "ghcr.io/acme/app@" + testDigestB, digest: testDigestA, wantErr: true},
		{name: "tag and another digest is refused", image: "ghcr.io/acme/app:1@" + testDigestB, digest: testDigestA, wantErr: true},
		{name: "not a digest is refused", image: "python:3.12", digest: "latest", wantErr: true},
		{name: "short hex is refused", image: "python:3.12", digest: "sha256:abc", wantErr: true},
		{name: "upper-case hex is refused", image: "python:3.12", digest: "sha256:" + strings.Repeat("A", 64), wantErr: true},
		{name: "image id is refused", image: testDigestB, digest: testDigestA, wantErr: true},
		{name: "unparseable image is refused", image: "Not/A/Valid:Image:Name", digest: testDigestA, wantErr: true},
		// Never pulled from a registry, so there is nothing to pin.
		{name: "built image is left alone", image: docker.BuiltImageNamespace + "/abc:latest", digest: testDigestA, wantImage: docker.BuiltImageNamespace + "/abc:latest", wantDigest: testDigestA},
		{name: "committed snapshot is left alone", image: docker.SnapshotImageTag("snap"), digest: testDigestA, wantImage: docker.SnapshotImageTag("snap"), wantDigest: testDigestA},
		{name: "empty image is left to validation", image: "", digest: testDigestA, wantImage: "", wantDigest: testDigestA},
		// A loaded image can carry a registry-looking name; pinning it would
		// send the runtime to that registry for an image it has locally.
		{name: "local_only create with a registry name is left alone", image: "alpine:3.20", digest: testDigestA, mode: models.ImageDistributionLocalOnly, wantImage: "alpine:3.20", wantDigest: testDigestA},
		{name: "digest of a local image is not looked at", image: docker.BuiltImageNamespace + "/abc:latest", digest: "nope", wantImage: docker.BuiltImageNamespace + "/abc:latest", wantDigest: "nope"},
		// A tag beside a digest decides nothing, and skopeo refuses a name
		// with both, so it is dropped with or without image_digest.
		{name: "tag beside the same digest is dropped", image: "ghcr.io/acme/app:1@" + testDigestA, digest: testDigestA, wantImage: "ghcr.io/acme/app@" + testDigestA, wantDigest: testDigestA},
		{name: "tag beside a digest is dropped without image_digest", image: "docker.io/library/python:3.12@" + testDigestA, wantImage: "python@" + testDigestA},
		{name: "digest image without image_digest keeps its spelling", image: "docker.io/library/python@" + testDigestA, wantImage: "docker.io/library/python@" + testDigestA},
		{name: "image id without image_digest is left to validation", image: testDigestB, wantImage: testDigestB},
		{name: "unparseable digest image without image_digest is left to validation", image: "Not/Valid@" + testDigestA, wantImage: "Not/Valid@" + testDigestA},
		{name: "tagged snapshot copy beside a digest is left for the local check", image: docker.SnapshotImageTag("snap") + "@" + testDigestA, wantImage: docker.SnapshotImageTag("snap") + "@" + testDigestA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := models.CreateSandboxRequest{Image: tc.image, ImageDigest: tc.digest, ImageDistributionMode: tc.mode}
			err := pinImageDigest(&req)
			if tc.wantErr {
				if !errors.Is(err, ErrImageDigest) {
					t.Fatalf("pinImageDigest() error = %v, want ErrImageDigest", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("pinImageDigest() error = %v", err)
			}
			if req.Image != tc.wantImage {
				t.Fatalf("Image = %q, want %q", req.Image, tc.wantImage)
			}
			if tc.digest != "" && req.ImageDigest != tc.wantDigest {
				t.Fatalf("ImageDigest = %q, want %q", req.ImageDigest, tc.wantDigest)
			}
			// A fixed point: normalization runs on the router, the owner
			// and in createSandbox, and must give the same answer each time.
			again := req
			if err := pinImageDigest(&again); err != nil || again.Image != req.Image {
				t.Fatalf("second pin = (%q, %v), want (%q, nil)", again.Image, err, req.Image)
			}
		})
	}
}

// The digest on a create used to be recorded and never checked (#83): the
// runtime pulled the tag, whatever it pointed at by then. Normalization now
// hands the runtime an image that names the digest.
func TestNormalizeCreateImageDistributionPinsTheDigest(t *testing.T) {
	ctx := context.Background()
	st := openImageDistributionStore(t)
	defer st.Close()
	svc := &Service{store: st}

	req := models.CreateSandboxRequest{Image: "ghcr.io/acme/app:1.4", ImageDigest: testDigestA}
	if err := svc.NormalizeCreateImageDistribution(ctx, &req); err != nil {
		t.Fatalf("NormalizeCreateImageDistribution() error = %v", err)
	}
	if want := "ghcr.io/acme/app@" + testDigestA; req.Image != want {
		t.Fatalf("Image = %q, want %q", req.Image, want)
	}
	// The caller's tagged name is kept as the registry ref (auto-import and
	// display read it), and the request is still placeable anywhere.
	if req.ImageRegistryRef != "ghcr.io/acme/app:1.4" {
		t.Fatalf("ImageRegistryRef = %q, want the tagged name", req.ImageRegistryRef)
	}
	if req.ImageDistributionMode != models.ImageDistributionExternalRegistry || ImageRequiresLocalPlacement(req) {
		t.Fatalf("mode = %q local = %v, want an external registry image placeable anywhere", req.ImageDistributionMode, ImageRequiresLocalPlacement(req))
	}
	again := req
	if err := svc.NormalizeCreateImageDistribution(ctx, &again); err != nil {
		t.Fatalf("second NormalizeCreateImageDistribution() error = %v", err)
	}
	if again.Image != req.Image || again.ImageRegistryRef != req.ImageRegistryRef || again.ImageDigest != req.ImageDigest {
		t.Fatalf("second pass changed the request: %+v -> %+v", req, again)
	}

	bad := models.CreateSandboxRequest{Image: "ghcr.io/acme/app@" + testDigestB, ImageDigest: testDigestA}
	if err := svc.NormalizeCreateImageDistribution(ctx, &bad); !errors.Is(err, ErrImageDigest) {
		t.Fatalf("contradicting digests: error = %v, want ErrImageDigest", err)
	}

	// A failover recreate starts the image its first create stored. A spec
	// stored since this change is already pinned; one stored before carries
	// a digest nothing ever checked, which may not be the manifest's (an
	// image id, another platform's manifest). Pinning it now would fail the
	// pull and lose a sandbox that ran fine, so the replay leaves it as it
	// first started, well-formed or not.
	svc.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, replay := range []models.CreateSandboxRequest{
		{Image: "ghcr.io/acme/app:1.4", ImageDigest: testDigestA},
		{Image: "ghcr.io/acme/app:1.4", ImageDigest: "not-a-digest"},
		{Image: "ghcr.io/acme/app@" + testDigestB, ImageDigest: testDigestA},
		{Image: "ghcr.io/acme/app@" + testDigestA, ImageDigest: testDigestA},
	} {
		image := replay.Image
		if err := svc.NormalizeCreateImageDistribution(contextWithStoredSpecReplay(ctx), &replay); err != nil {
			t.Fatalf("replay of %q / %q: error = %v, want none", image, replay.ImageDigest, err)
		}
		if replay.Image != image {
			t.Fatalf("replay changed the image %q to %q", image, replay.Image)
		}
	}
}

// A node that does not hold a pushed snapshot starts its registry copy (a
// create placed here, or a failover recreate). It must start the manifest
// the snapshot was pushed as, not whatever the copy's tag points at now.
func TestNormalizeCreateImageDistributionPinsAPushedSnapshotCopy(t *testing.T) {
	ctx := context.Background()
	st := openImageDistributionStore(t)
	defer st.Close()
	svc := &Service{store: st}

	// The copy's tag carries its architecture; the arch guard reads the
	// registry ref, which keeps the tag, so pinning the image cannot hide a
	// foreign-arch copy.
	copyRef := testHostAOCRRef("aocr.test/cluster/c1/snapshots/my-snap:latest")
	req := models.CreateSandboxRequest{
		Image:                 docker.SnapshotImageTag("my-snap"),
		ImageDistributionMode: models.ImageDistributionAOCR,
		ImageRegistryRef:      copyRef,
		ImageDigest:           testDigestA,
	}
	if err := svc.NormalizeCreateImageDistribution(ctx, &req); err != nil {
		t.Fatalf("NormalizeCreateImageDistribution() error = %v", err)
	}
	if want := "aocr.test/cluster/c1/snapshots/my-snap@" + testDigestA; req.Image != want {
		t.Fatalf("Image = %q, want %q", req.Image, want)
	}
	if req.ImageRegistryRef != copyRef {
		t.Fatalf("ImageRegistryRef = %q, want %q (the retirement worker matches it)", req.ImageRegistryRef, copyRef)
	}
	again := req
	if err := svc.NormalizeCreateImageDistribution(ctx, &again); err != nil || again.Image != req.Image {
		t.Fatalf("second pass = (%q, %v), want (%q, nil)", again.Image, err, req.Image)
	}

	// A foreign-arch copy is still refused with the digest set.
	foreign := snapshotArchARM64
	if hostSnapshotArch() == snapshotArchARM64 {
		foreign = snapshotArchAMD64
	}
	wrongArch := models.CreateSandboxRequest{
		Image:                 docker.SnapshotImageTag("my-snap"),
		ImageDistributionMode: models.ImageDistributionAOCR,
		ImageRegistryRef:      "aocr.test/cluster/c1/snapshots/my-snap:latest" + archTagSuffix(foreign),
		ImageDigest:           testDigestA,
	}
	if err := svc.NormalizeCreateImageDistribution(ctx, &wrongArch); err == nil {
		t.Fatalf("foreign-arch copy pinned to a digest was accepted as %q", wrongArch.Image)
	}

	// A failover recreate that lands on a node without the snapshot
	// resolves the copy itself, so it is pinned to the digest the snapshot
	// was pushed under, not whatever the copy's tag points at by then.
	replay := models.CreateSandboxRequest{
		Image:                 docker.SnapshotImageTag("my-snap"),
		ImageDistributionMode: models.ImageDistributionAOCR,
		ImageRegistryRef:      copyRef,
		ImageDigest:           testDigestA,
	}
	if err := svc.NormalizeCreateImageDistribution(contextWithStoredSpecReplay(ctx), &replay); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if want := "aocr.test/cluster/c1/snapshots/my-snap@" + testDigestA; replay.Image != want {
		t.Fatalf("replay Image = %q, want %q", replay.Image, want)
	}
	// A digest that cannot hold does not lose the sandbox: the copy starts
	// by its tag, as it did before digests were checked.
	svc.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	malformed := replay
	malformed.Image = docker.SnapshotImageTag("my-snap")
	malformed.ImageDigest = "not-a-digest"
	if err := svc.NormalizeCreateImageDistribution(contextWithStoredSpecReplay(ctx), &malformed); err != nil || malformed.Image != copyRef {
		t.Fatalf("replay with a malformed digest = (%q, %v), want (%q, nil)", malformed.Image, err, copyRef)
	}
}

// The sandbox row keeps only the image a create started, so a spec rebuilt
// from it (AssertOwnership, when a placement holds no spec) has a pinned
// snapshot copy and no tagged ref. The arch guard cannot read an arch from
// a digest; calling it amd64 refused the replay on every arm64 node.
func TestReplayOfARowRebuiltPinnedCopyPassesTheArchGuard(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			old := hostGOARCH
			t.Cleanup(func() { hostGOARCH = old })
			hostGOARCH = arch

			ctx := context.Background()
			st := openImageDistributionStore(t)
			defer st.Close()
			svc := &Service{store: st}

			req := models.CreateSandboxRequest{
				Image:                 docker.SnapshotImageTag("my-snap"),
				ImageDistributionMode: models.ImageDistributionAOCR,
				// The production AOCR host: a rebuilt spec has no mode, and
				// only this host classifies as AOCR, which runs the guard.
				ImageRegistryRef: "aocr.aerol.ai/cluster/c1/snapshots/my-snap:latest" + archTagSuffix(arch),
				ImageDigest:      testDigestA,
			}
			if err := svc.NormalizeCreateImageDistribution(ctx, &req); err != nil {
				t.Fatalf("create on a node without the snapshot: %v", err)
			}
			spec, err := svc.specFromSandbox(ctx, &models.Sandbox{ID: "sb-1", Image: req.Image})
			if err != nil {
				t.Fatalf("specFromSandbox: %v", err)
			}
			if err := svc.NormalizeCreateImageDistribution(contextWithStoredSpecReplay(ctx), spec); err != nil {
				t.Fatalf("replay of the row-rebuilt spec: %v", err)
			}
			if spec.Image != req.Image || spec.ImageDistributionMode != models.ImageDistributionAOCR {
				t.Fatalf("replay = (%q, mode %q), want (%q, aocr)", spec.Image, spec.ImageDistributionMode, req.Image)
			}
		})
	}
}

func TestClassifyImageDigestIsABadRequest(t *testing.T) {
	err := pinImageDigest(&models.CreateSandboxRequest{Image: "python:3.12", ImageDigest: "nope"})
	if !errors.Is(err, ErrImageDigest) {
		t.Fatalf("pinImageDigest() error = %v, want ErrImageDigest", err)
	}
	if !strings.Contains(err.Error(), "sha256:<64 hex digits>") {
		t.Fatalf("error %q should say what a digest looks like", err)
	}
}

// End to end through CreateSandbox: the runtime is handed the pinned image,
// so its pull fetches and checks that manifest; a create policy judges the
// content the digest names, so a tag pattern does not vouch for it; and a
// bad digest never reaches the runtime.
func TestCreateSandboxPullsThePinnedDigest(t *testing.T) {
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	ctx := context.Background()

	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "acme/app:1", ImageDigest: testDigestA}); err != nil {
		t.Fatalf("CreateSandbox() error = %v", err)
	}
	if want := "acme/app@" + testDigestA; rt.lastCreateReq.Image != want {
		t.Fatalf("runtime got image %q, want %q", rt.lastCreateReq.Image, want)
	}

	calls := rt.createCalls
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "acme/app@" + testDigestB, ImageDigest: testDigestA}); !errors.Is(err, ErrImageDigest) {
		t.Fatalf("contradicting digest: error = %v, want ErrImageDigest", err)
	}
	if rt.createCalls != calls {
		t.Fatal("a refused digest must not reach the runtime")
	}

	svc.SetCreatePolicy(createPolicyWatcher(t, "version: 1\nimages:\n  allowed: [\"acme/app:1*\"]\n"))
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "acme/app:1", ImageDigest: testDigestA}); policyRule(err) != createpolicy.RuleImages {
		t.Fatalf("tag pattern with a pinned digest = %v, want the images rule", err)
	}
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "acme/app:1"}); err != nil {
		t.Fatalf("tag pattern without a digest = %v", err)
	}
}

// The firecracker driver's Nitro parked pool tells a registry copy from a
// plain registry image by this shape (nitroRegistryCopy): a plain image,
// as the M2 Nitro live check's claim names it, keeps its own name as
// ImageRegistryRef under mode external_registry, and is not rewritten.
// TestNitroParkedClaimOfTheLiveCheck copies it; change both together.
func TestNormalizeGivesAPlainImageItsOwnRef(t *testing.T) {
	st := openImageDistributionStore(t)
	defer st.Close()
	svc := &Service{store: st}
	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	if err := svc.NormalizeCreateImageDistribution(context.Background(), &req); err != nil {
		t.Fatalf("NormalizeCreateImageDistribution() error = %v", err)
	}
	if req.Image != "alpine:3.20" || req.ImageRegistryRef != req.Image || req.ImageDistributionMode != models.ImageDistributionExternalRegistry {
		t.Fatalf("got image %q, registry ref %q, mode %q; want the image's own name under %q",
			req.Image, req.ImageRegistryRef, req.ImageDistributionMode, models.ImageDistributionExternalRegistry)
	}
}
