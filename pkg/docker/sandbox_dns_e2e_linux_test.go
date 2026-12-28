//go:build linux && e2e

package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/docker/netrules"
)

// The #2415 end-to-end check, on a real dockerd: on a user-defined network
// a sandbox whose egress is blocked must not resolve names through
// dockerd's embedded resolver (127.0.0.11). It needs root (the block is an
// iptables rule in DOCKER-USER), a dockerd on /var/run/docker.sock, and
// outbound DNS from the host's containers; CI runs it in an advisory step
// (.github/workflows/test.yml). It pulls busybox and the pause image.
//
//	sudo go test -tags e2e -run TestE2EUserNetworkDNSLeavesFromTheSandbox ./pkg/docker/
//
// The control half is the bug itself: a pause made as before the fix (no
// DNS servers of its own) still resolves while blocked, because dockerd
// sends its queries from the host. Docker 28 and later do that for every
// server in the host's resolver file. Docker 27 and earlier do it only for
// a loopback server there (and IPv6 or zoned ones), so on those the
// control runs only when the host's file names a loopback server.

const (
	e2eDNSBusybox = "busybox:1.36"
	e2eDNSPause   = "registry.k8s.io/pause:3.10"
)

func TestE2EUserNetworkDNSLeavesFromTheSandbox(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the egress block is an iptables rule")
	}
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		t.Skip("needs a dockerd on /var/run/docker.sock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	tag := hex.EncodeToString(suffix)
	network := "aerolvm-e2e-dns-" + tag

	rules, err := netrules.NewWithOptions(true, netrules.BackendExec, netrules.ChainDockerUser)
	if err != nil {
		t.Fatalf("netrules: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, err := New(logger, config.Config{ToolboxBinaryPath: "/bin/true", DockerNetwork: network}, rules)
	if err != nil {
		t.Fatal(err)
	}
	if !c.dns.on {
		t.Fatalf("DNS is off on the user-defined network %q", network)
	}
	if err := c.doJSON(ctx, http.MethodPost, "/networks/create", nil, map[string]any{"Name": network}, nil, nil); err != nil {
		t.Fatalf("create network: %v", err)
	}
	t.Cleanup(func() {
		_ = c.doJSON(context.Background(), http.MethodDelete, "/networks/"+url.PathEscape(network), nil, nil, nil, nil)
	})
	for _, image := range []string{e2eDNSBusybox, e2eDNSPause} {
		if err := c.pullImageDedup(ctx, image, nil); err != nil {
			t.Fatalf("pull %s: %v", image, err)
		}
	}

	// pause starts a pause container on the network the way the pool and
	// a restricted create do (createNetnsPause), with this Client's DNS.
	pause := func(t *testing.T, name string) netnsSlot {
		t.Helper()
		slot, err := c.startNetnsPause(ctx, e2eDNSPause, name)
		if err != nil {
			t.Fatalf("start pause: %v", err)
		}
		t.Cleanup(func() { _ = c.removeContainer(context.Background(), slot.containerID, true) })
		return slot
	}
	// lookup runs nslookup in a container that joins slot's namespace, as
	// a sandbox's workload does, and reports whether it resolved.
	lookup := func(t *testing.T, slot netnsSlot) bool {
		t.Helper()
		var created struct {
			ID string `json:"Id"`
		}
		req := map[string]any{
			"Image":      e2eDNSBusybox,
			"Cmd":        []string{"nslookup", "example.com", "127.0.0.11"},
			"HostConfig": map[string]any{"NetworkMode": "container:" + slot.containerID},
		}
		if err := c.doJSON(ctx, http.MethodPost, "/containers/create", nil, req, nil, &created); err != nil {
			t.Fatalf("create lookup: %v", err)
		}
		defer func() { _ = c.removeContainer(context.Background(), created.ID, true) }()
		if err := c.doJSON(ctx, http.MethodPost, "/containers/"+created.ID+"/start", nil, nil, nil, nil); err != nil {
			t.Fatalf("start lookup: %v", err)
		}
		var waited struct {
			StatusCode int `json:"StatusCode"`
		}
		if err := c.doJSON(ctx, http.MethodPost, "/containers/"+created.ID+"/wait", nil, nil, nil, &waited); err != nil {
			t.Fatalf("wait lookup: %v", err)
		}
		return waited.StatusCode == 0
	}
	block := func(t *testing.T, ip string) {
		t.Helper()
		if err := rules.BlockAllEgress(ip); err != nil {
			t.Fatalf("block %s: %v", ip, err)
		}
		t.Cleanup(func() { _ = rules.ClearBlockAllEgress(ip) })
	}

	t.Run("fixed: a blocked sandbox resolves nothing", func(t *testing.T) {
		slot := pause(t, "aerolvm-e2e-dns-fixed-"+tag)
		inspect, err := c.inspectContainer(ctx, slot.containerID)
		if err != nil {
			t.Fatal(err)
		}
		if want := c.dns.servers(); len(want) == 0 || !slices.Equal(inspect.HostConfig.Dns, want) {
			t.Errorf("pause HostConfig.Dns = %q, want %q", inspect.HostConfig.Dns, want)
		}
		if !lookup(t, slot) {
			t.Fatalf("an open sandbox resolved nothing (servers %q): this host's containers have no DNS", inspect.HostConfig.Dns)
		}
		block(t, slot.ip)
		if lookup(t, slot) {
			t.Fatal("a sandbox with its egress blocked still resolved a name (#2415)")
		}
	})
	t.Run("control: a pause without servers leaks", func(t *testing.T) {
		var v struct {
			Version string `json:"Version"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/version", nil, nil, nil, &v); err != nil {
			t.Fatal(err)
		}
		major, _, _ := strings.Cut(v.Version, ".")
		if n, err := strconv.Atoi(major); err == nil && n < 28 {
			t.Skipf("dockerd %s sends lookups for non-loopback host servers from the container; the leak shows from Docker 28 on", v.Version)
		}
		fixed := c.dns
		c.dns = sandboxDNS{}
		slot := pause(t, "aerolvm-e2e-dns-old-"+tag)
		c.dns = fixed
		block(t, slot.ip)
		if !lookup(t, slot) {
			t.Fatal("a pause made as before the fix resolved nothing while blocked: this dockerd does not send from the host, so the check above proves nothing here")
		}
	})
}
