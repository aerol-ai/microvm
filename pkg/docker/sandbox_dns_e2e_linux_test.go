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
// sends its queries from the host. Which servers dockerd reaches from the
// host is moby's choice (TransformForIntNS in its resolvconf package):
// servers given to the container or to dockerd itself (--dns, or the dns
// list in daemon.json) never; servers from the host's resolver file all of
// them from Docker 28 on, only loopback (or IPv6 or zoned) ones before.
// dockerd writes its choice into the container's resolver file, as
// "# ExtServers: [host(10.0.0.2) 10.0.0.3]", where host() marks a server it
// reaches from the host. Both halves read that line: the fixed pause must
// have no host() server, and the control runs only when its pause has one.
// GitHub's hosted runners differ. Some set a dns list in daemon.json
// (seen on Azure westus2), and there the control skips. Others set none
// (seen on Azure eastus and AWS us-east-1), and there it runs.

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
	// extServers returns the "# ExtServers:" line dockerd wrote into slot's
	// resolver file, or "" when there is none (no servers, or a Docker
	// that writes no such line).
	extServers := func(t *testing.T, slot netnsSlot) string {
		t.Helper()
		var inspect struct {
			ResolvConfPath string `json:"ResolvConfPath"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/containers/"+slot.containerID+"/json", nil, nil, nil, &inspect); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(inspect.ResolvConfPath)
		if err != nil {
			t.Fatalf("read the pause's resolver file: %v", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if rest, ok := strings.CutPrefix(line, "# ExtServers:"); ok {
				return strings.TrimSpace(rest)
			}
		}
		return ""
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
		if ext := extServers(t, slot); strings.Contains(ext, "host(") {
			t.Errorf("dockerd reaches a server of the fixed pause from the host (ExtServers: %s)", ext)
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
		fixed := c.dns
		c.dns = sandboxDNS{}
		slot := pause(t, "aerolvm-e2e-dns-old-"+tag)
		c.dns = fixed
		ext := extServers(t, slot)
		if ext == "" {
			t.Skipf("dockerd %s wrote no ExtServers line for a pause made as before the fix, so which servers it reaches from the host is unknown", v.Version)
		}
		if !strings.Contains(ext, "host(") {
			t.Skipf("dockerd %s reaches every server of a pause made as before the fix from the pause's own network (ExtServers: %s), so this host has no leak to show. "+
				"It reaches from the host only servers from the host's resolver file, and only when dockerd has no dns list of its own (daemon.json or --dns): all of them from Docker 28 on, only loopback ones before", v.Version, ext)
		}
		block(t, slot.ip)
		if !lookup(t, slot) {
			t.Fatalf("dockerd %s reaches a server of a pause made as before the fix from the host (ExtServers: %s), yet the pause resolved nothing while blocked: the check above proves nothing here", v.Version, ext)
		}
	})
}
