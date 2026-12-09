package docker

import (
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Only a plain external-registry ref is re-authorized for an owner-scoped
// create; refs with no registry, or one authorized elsewhere, are not.
func TestRegistryRefNeedsTenantAuth(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		want bool
	}{
		{name: "external registry", req: models.CreateSandboxRequest{Image: "ghcr.io/acme/app:1"}, want: true},
		{name: "docker hub", req: models.CreateSandboxRequest{Image: "alpine:3.20"}, want: true},
		{name: "local-only distribution", req: models.CreateSandboxRequest{Image: "ghcr.io/acme/app:1", ImageDistributionMode: models.ImageDistributionLocalOnly}},
		{name: "no image", req: models.CreateSandboxRequest{Image: "  "}},
		{name: "a built image", req: models.CreateSandboxRequest{Image: BuiltImageNamespace + "/node-a/abc:latest"}},
		{name: "a local snapshot commit", req: models.CreateSandboxRequest{Image: SnapshotImageNamespace + "/sb-1:latest"}},
		{name: "a cluster AOCR ref", req: models.CreateSandboxRequest{Image: "aocr.example.com/cluster/c-1/snapshots/sb-1:latest"}},
		{name: "a bare cluster ref", req: models.CreateSandboxRequest{Image: "cluster/c-1/snapshots/sb-1:latest"}},
	} {
		if got := registryRefNeedsTenantAuth(tc.req); got != tc.want {
			t.Fatalf("%s: registryRefNeedsTenantAuth(%q) = %v, want %v", tc.name, tc.req.Image, got, tc.want)
		}
	}
}
