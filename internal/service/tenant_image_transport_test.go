package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// An image is pulled from a registry when it is a plain name or the same
// name behind "docker://" (the Firecracker docs use that spelling). Any
// other transport is read off the host by the Firecracker cold boot, which
// needs host powers (requireRegistryImage, asked there). A registry name is
// read the way the engines and the cluster pull credential read it
// (docker.ParseRegistryRepo), and a user token may name, in a cluster's own
// registry paths, only its own snapshot copies (authorizeTenantImageRef).

// testSnapshotRefNamespace is the owner namespace a snapshot registry ref
// points into, as the tenant check reads it.
func testSnapshotRefNamespace(ref string) (string, bool) {
	repo, ok := docker.ParseRegistryRepo(ref)
	if !ok {
		return "", false
	}
	return repo.SnapshotNamespace()
}

type imageRefCase struct {
	name string
	ref  string
	// registry is whether ref is pulled from a registry; one that is not
	// needs host powers.
	registry bool
	// tenantOK is tenant-a's answer when ref is a registry name.
	tenantOK bool
}

// tenantImageRefCases are the references judged for tenant-a.
func tenantImageRefCases() []imageRefCase {
	own := snapshotOwnerNamespace("tenant-a")
	other := snapshotOwnerNamespace("tenant-b")
	// A cluster artifact's tag names the host's architecture, which the
	// arch guard checks first (validateClusterArtifactRefArch); the cases
	// carry it so the answer under test is the namespace check's.
	latest := ":latest" + archTagSuffix(hostSnapshotArch())
	return []imageRefCase{
		{"plain registry image", "alpine:3.20", true, true},
		{"registry transport", "docker://alpine:3.20", true, true},
		{"registry transport with a host", "docker://ghcr.io/org/app:1", true, true},
		{"the official docker image is not a transport", "docker:27-dind", true, true},
		{"an image named like a transport is that image", "oci:latest", true, true},
		{"registry with a port", "localhost:5000/team/app:1", true, true},
		{"a Docker Hub user named cluster", "cluster/app:1", true, true},
		{"own snapshot copy", "aocr.test/cluster/c1/snapshots/" + own + "/app" + latest, true, true},
		{"own snapshot copy behind the registry transport", "docker://aocr.test/cluster/c1/snapshots/" + own + "/app" + latest, true, true},
		{"own build behind the registry transport", "docker://" + docker.BuildTagForOwner("FROM alpine", nil, "", own), true, true},

		{"other tenant's snapshot copy", "aocr.test/cluster/c1/snapshots/" + other + "/app" + latest, true, false},
		{"other tenant's snapshot copy behind the registry transport", "docker://aocr.test/cluster/c1/snapshots/" + other + "/app" + latest, true, false},
		{"other tenant's snapshot copy on an upper-case host", "AOCR/cluster/c1/snapshots/" + other + "/app" + latest, true, false},
		{"other tenant's snapshot copy on localhost in upper case", "docker://LOCALHOST/cluster/c1/snapshots/" + other + "/app" + latest, true, false},
		{"operator snapshot copy behind the registry transport", "docker://aocr.test/cluster/c1/snapshots/app" + latest, true, false},
		{"imported copy", "aocr.test/cluster/c1/_imported/ghcr.io/acme/app:v1", true, false},
		{"imported copy behind the registry transport", "docker://aocr.test/cluster/c1/_imported/ghcr.io/acme/app:v1", true, false},
		{"template artifact", "aocr.test/cluster/c1/templates/py311" + latest, true, false},
		{"template artifact on an upper-case host", "Aocr/cluster/c1/templates/py311" + latest, true, false},
		{"WASM checkpoint", "aocr.test/cluster/c1/wasm-checkpoints/sb-1" + latest, true, false},
		{"the cluster namespace itself", "aocr.test/cluster/c1:latest", true, false},
		{"other tenant's build behind the registry transport", "docker://" + docker.BuildTagForOwner("FROM alpine", nil, "", other), true, false},
		{"image id behind the registry transport", "docker://sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true, false},

		{"OCI archive on the host", "oci-archive:/var/lib/aerolvm/images/app.tar", false, false},
		{"OCI archive by a relative path", "oci-archive:app.tar", false, false},
		{"OCI layout", "oci:/srv/layout:latest", false, false},
		{"directory", "dir:/etc", false, false},
		{"docker archive", "docker-archive:/tmp/app.tar", false, false},
		{"docker daemon", "docker-daemon:alpine:3.20", false, false},
		{"containers storage", "containers-storage:[overlay@/var/lib/containers/storage]alpine", false, false},
		{"another scheme", "https://aocr.test/cluster/c1/snapshots/" + own + "/app" + latest, false, false},
		{"the registry transport in upper case", "DOCKER://alpine:3.20", false, false},
		{"the registry transport twice", "docker://docker://aocr.test/cluster/c1/snapshots/" + other + "/app" + latest, false, false},
		{"the registry transport around an archive", "docker://oci-archive:/var/lib/aerolvm/images/app.tar", false, false},
	}
}

// The tenant check judges registry names; a ref read off the host has no
// namespace and is the host-power gate's.
func TestAuthorizeTenantImageRefTransports(t *testing.T) {
	for _, tc := range tenantImageRefCases() {
		t.Run(tc.name, func(t *testing.T) {
			if got := docker.IsRegistryImageRef(tc.ref); got != tc.registry {
				t.Fatalf("IsRegistryImageRef(%q) = %v, want %v", tc.ref, got, tc.registry)
			}
			if !tc.registry {
				return
			}
			err := authorizeTenantImageRef("tenant-a", tc.ref)
			switch {
			case tc.tenantOK && err != nil:
				t.Fatalf("authorizeTenantImageRef(%q) = %v, want allowed", tc.ref, err)
			case !tc.tenantOK && !errors.Is(err, store.ErrNotFound):
				t.Fatalf("authorizeTenantImageRef(%q) = %v, want ErrNotFound", tc.ref, err)
			}
		})
	}
}

func fleetRunnerCtx() context.Context {
	return controlplane.ContextWithAccess(context.Background(),
		controlplane.TokenAccess("tok_runner", "ci", controlplane.RoleRunner, controlplane.FleetTeam, time.Now().Add(time.Hour)))
}

// firecrackerHarness is a service whose Firecracker driver records what
// reaches it.
func firecrackerHarness(t *testing.T) (*Service, *recordingRuntime) {
	t.Helper()
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableFirecracker = true
	svc.images = newDefaultImageDistributionProvider("aocr.test")
	svc.SetFirecrackerRuntime(rt)
	return svc, rt
}

// Normalization, as /v1 and every facade reach it, judges a user token's
// registry names, the image and its image_registry_ref alike. For a create
// that may cold-boot Firecracker (here: no runtime, the node's default) it
// also refuses early, to a caller without host powers, a ref the cold boot
// would read off the host.
func TestNormalizeCreateImageTransports(t *testing.T) {
	svc := newBundleService(t)
	svc.images = newDefaultImageDistributionProvider("aocr.test")
	for _, tc := range tenantImageRefCases() {
		t.Run(tc.name, func(t *testing.T) {
			check := func(who string, ctx context.Context, ok bool) {
				for field, req := range map[string]models.CreateSandboxRequest{
					"image":              {Image: tc.ref},
					"image_registry_ref": {Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionAOCR, ImageRegistryRef: tc.ref},
				} {
					err := svc.NormalizeCreateImageDistribution(ctx, &req)
					switch {
					case ok && errors.Is(err, store.ErrNotFound):
						t.Errorf("%s %s %q = %v, want allowed", who, field, tc.ref, err)
					case !ok && !errors.Is(err, store.ErrNotFound):
						t.Errorf("%s %s %q = %v (image now %q), want ErrNotFound", who, field, tc.ref, err, req.Image)
					}
				}
			}
			check("tenant", ownerScopedCtx("tenant-a"), tc.registry && tc.tenantOK)
			check("runner on every team", fleetRunnerCtx(), tc.registry)
			check("operator", operatorCtx(), true)
		})
	}
}

// The Firecracker cold boot, end to end through CreateSandbox: a caller
// without host powers reaches the driver, which hands docker:// and
// oci-archive: refs to skopeo as written (internal/runtime/firecracker
// TestColdBootHandsTransportRefsToSkopeo), only with a registry name it may
// use. A host-capable caller keeps every form.
func TestFirecrackerColdBootImageTransports(t *testing.T) {
	for _, tc := range tenantImageRefCases() {
		t.Run(tc.name, func(t *testing.T) {
			for _, who := range []struct {
				name string
				ctx  context.Context
				ok   bool
			}{
				{"tenant", ownerScopedCtx("tenant-a"), tc.registry && tc.tenantOK},
				{"runner on every team", fleetRunnerCtx(), tc.registry},
				{"operator", operatorCtx(), true},
			} {
				svc, rt := firecrackerHarness(t)
				_, err := svc.CreateSandbox(who.ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: tc.ref})
				reached := rt.createCalls > 0
				switch {
				case who.ok && !reached:
					t.Errorf("%s cold boot of %q = %v, want it at the driver", who.name, tc.ref, err)
				case !who.ok && (reached || !errors.Is(err, store.ErrNotFound)):
					t.Errorf("%s cold boot of %q = %v (driver saw %q), want ErrNotFound", who.name, tc.ref, err, rt.lastCreateReq.Image)
				}
			}
		})
	}
}

// A Nitro create is a Firecracker cold boot too. Its rootfs, the parked VM
// it may claim (keyed by the image as skopeo reads it) and a confidential
// guest's image drive are all read inside the driver's Create, which a
// create reaches only past createFirecrackerSandbox's check, so a caller
// gets the same answer as on KVM. The harness offers no Nitro capacity, so
// the admitter is off.
func TestNitroColdBootImageTransports(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		image string
		ok    bool
	}{
		{"tenant, an OCI archive", ownerScopedCtx("tenant-a"), "oci-archive:/srv/app.tar", false},
		{"runner on every team, an OCI archive", fleetRunnerCtx(), "oci-archive:/srv/app.tar", false},
		{"operator, an OCI archive", operatorCtx(), "oci-archive:/srv/app.tar", true},
		{"tenant, a registry image behind docker://", ownerScopedCtx("tenant-a"), "docker://alpine:3.20", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt := firecrackerHarness(t)
			svc.admitter = nil
			_, err := svc.CreateSandbox(tc.ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: tc.image})
			reached := rt.createCalls > 0
			switch {
			case tc.ok && (!reached || rt.lastCreateReq.Image != tc.image):
				t.Errorf("Nitro cold boot of %q = %v (driver saw %q), want it at the driver", tc.image, err, rt.lastCreateReq.Image)
			case !tc.ok && (reached || !errors.Is(err, store.ErrNotFound)):
				t.Errorf("Nitro cold boot of %q = %v (driver saw %q), want ErrNotFound", tc.image, err, rt.lastCreateReq.Image)
			}
		})
	}
}

// Registering a snapshot records a pointer a later create follows, so it
// gets the create's answer, and a snapshot cannot carry an image read off
// the host to a caller without host powers.
func TestRegisterSnapshotRefusesTenantTransports(t *testing.T) {
	svc, rt := firecrackerHarness(t)
	ctx := ownerScopedCtx("tenant-a")
	for i, ref := range []string{
		"docker://aocr.test/cluster/c1/snapshots/" + snapshotOwnerNamespace("tenant-b") + "/app:latest" + archTagSuffix(hostSnapshotArch()),
		"oci-archive:/var/lib/aerolvm/images/app.tar",
	} {
		snap := &models.SandboxSnapshot{Name: "alias-" + string(rune('a'+i)), Image: ref}
		if _, err := svc.RegisterSnapshot(ctx, snap); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("tenant registers a snapshot of %q = %v, want ErrNotFound", ref, err)
		}
	}
	if _, err := svc.RegisterSnapshot(fleetRunnerCtx(), &models.SandboxSnapshot{Name: "runner-archive", Image: "oci-archive:/srv/app.tar"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("runner registers an OCI archive snapshot = %v, want ErrNotFound", err)
	}
	// An operator still may, and starts it.
	if _, err := svc.RegisterSnapshot(operatorCtx(), &models.SandboxSnapshot{Name: "op-archive", Image: "oci-archive:/srv/app.tar"}); err != nil {
		t.Fatalf("operator registers an OCI archive snapshot: %v", err)
	}
	if _, err := svc.CreateSandbox(operatorCtx(), models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "op-archive"}); err != nil || rt.lastCreateReq.Image != "oci-archive:/srv/app.tar" {
		t.Fatalf("operator create from its OCI archive snapshot = %v (driver saw %q)", err, rt.lastCreateReq.Image)
	}
	// A runner on every team sees the operator's snapshots, and the cold
	// boot checks the image the name resolved to.
	rt.createCalls = 0
	if _, err := svc.CreateSandbox(fleetRunnerCtx(), models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "op-archive"}); !errors.Is(err, store.ErrNotFound) || rt.createCalls != 0 {
		t.Fatalf("runner create from the operator's OCI archive snapshot = %v (driver calls %d), want ErrNotFound", err, rt.createCalls)
	}
}

// A snapshot named after its own image resolves without another lookup,
// and "oci-archive:app.tar" is also a valid image name, one spelling of
// docker.io/library/oci-archive:app.tar. The cold boot judges the image it
// would hand skopeo, as skopeo reads it, so neither spelling reaches it.
func TestFirecrackerColdBootChecksTheResolvedImage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		owner string
	}{
		{"runner on every team, operator row", fleetRunnerCtx(), ""},
		{"tenant, its own row from before", ownerScopedCtx("tenant-a"), "tenant-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt := firecrackerHarness(t)
			row := &models.SandboxSnapshot{Name: "oci-archive:app.tar", Image: "oci-archive:app.tar", OwnerRef: tc.owner, CreatedAt: time.Now().UTC()}
			if err := svc.store.CreateSnapshot(context.Background(), row); err != nil {
				t.Fatal(err)
			}
			for _, image := range []string{"docker.io/library/oci-archive:app.tar", "oci-archive:app.tar"} {
				_, err := svc.CreateSandbox(tc.ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: image})
				if !errors.Is(err, store.ErrNotFound) || rt.createCalls != 0 {
					t.Fatalf("create of %q = %v (driver saw %q), want ErrNotFound", image, err, rt.lastCreateReq.Image)
				}
			}
		})
	}
}

// Creates that read no image off the host are not asked: a WASM module ref
// passed as the image (wasm-modules.mdx), and a template create, which
// boots the template and takes the image as the name it was built from
// (firecracker-templates.mdx), an OCI archive included.
func TestImageTransportsOutsideTheColdBoot(t *testing.T) {
	const module = "oci://registry.example.com/team/app:v1"
	for name, ctx := range map[string]context.Context{
		"tenant":               ownerScopedCtx("tenant-a"),
		"runner on every team": fleetRunnerCtx(),
	} {
		svc, rt := firecrackerHarness(t)
		wasm := models.CreateSandboxRequest{Runtime: models.RuntimeWasm, Image: module, ModuleRef: module}
		if err := svc.NormalizeCreateImageDistribution(ctx, &wasm); err != nil {
			t.Errorf("%s: wasm create with image %q = %v", name, module, err)
		}
		// As a cluster router forwards it: normalized once, the module ref
		// is its image_registry_ref too.
		if wasm.ImageRegistryRef != module {
			t.Errorf("%s: normalized wasm registry ref %q", name, wasm.ImageRegistryRef)
		}
		if err := svc.NormalizeCreateImageDistribution(ctx, &wasm); err != nil {
			t.Errorf("%s: forwarded wasm create = %v", name, err)
		}
		template := models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, TemplateID: "py311", Image: "oci-archive:/srv/images/py311.tar"}
		if err := svc.NormalizeCreateImageDistribution(ctx, &template); err != nil {
			t.Errorf("%s: template create = %v", name, err)
		}
		if _, err := svc.CreateSandbox(ctx, template); err != nil || rt.createCalls != 1 || rt.lastCreateReq.TemplateID != "py311" {
			t.Errorf("%s: template create = %v (driver calls %d)", name, err, rt.createCalls)
		}
	}
}
