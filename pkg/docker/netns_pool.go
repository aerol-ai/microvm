package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// The pause-netns pool pre-pays dockerd's per-container network setup
// (veth pair, bridge attach, IPAM, iptables — the slowest and most
// concurrency-hostile part of a cold create, since all iptables changes
// serialize on the kernel's xtables lock). Each slot is a started pause
// container that exists only to hold a network namespace; a sandbox
// create of ANY image adopts one via NetworkMode container:<id>, so the
// pool works regardless of image spread — unlike the per-image warm
// pool, which it composes with (warm-pool adopt is tried first and
// skips this pool entirely).
//
// Ownership protocol is rename-first: a slot is renamed to the adopted
// name BEFORE the sandbox container is created, so a crash between the
// two leaves an adopted-named pause with no sandbox — the reap loop
// detects exactly that pattern and removes it. Labels can't be used for
// ownership because Docker labels are immutable after create.

const (
	// netnsPauseLabelKey marks pause containers. Deliberately NOT
	// managedLabelKey: pause containers must stay invisible to
	// ListManaged / zombie GC / ready-socket sweeps, all of which
	// filter on the managed label.
	netnsPauseLabelKey = "aerolvm.netns-pause"

	// Free slots are named netnsFreePrefix<random>; adopted slots are
	// named netnsAdoptedPrefix<sandboxID>. The adopted name is what ties
	// a pause container to its sandbox for destroy-time cleanup and
	// crash reconciliation.
	netnsFreePrefix    = "aerolvm-netns-"
	netnsAdoptedPrefix = "aerolvm-netns-sb-"
)

func netnsAdoptedName(sandboxID string) string {
	return netnsAdoptedPrefix + sandboxID
}

type netnsSlot struct {
	containerID string
	ip          string
}

// NetnsPool keeps DockerNetnsPoolDepth pause containers warm and hands
// them to Create. All docker calls go through the owning Client.
type NetnsPool struct {
	logger     *slog.Logger
	client     *Client
	depth      int
	pauseImage string
	interval   time.Duration

	mu   sync.Mutex
	free []netnsSlot

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	// idle wakes the refill when the node's last running create ends, so
	// the pool fills in the gaps between creates (refill) rather than at
	// the next tick.
	idle chan struct{}
}

func newNetnsPool(logger *slog.Logger, client *Client, depth int, pauseImage string, interval time.Duration) *NetnsPool {
	if depth <= 0 {
		depth = 4
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}
	return &NetnsPool{
		logger:     logger,
		client:     client,
		depth:      depth,
		pauseImage: strings.TrimSpace(pauseImage),
		interval:   interval,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
		idle:       make(chan struct{}, 1),
	}
}

// wakeIdle tells the refill loop the node has no create running. It never
// blocks: one pending wake is enough.
func (p *NetnsPool) wakeIdle() {
	select {
	case p.idle <- struct{}{}:
	default:
	}
}

// StartNetnsPool wires and starts the pause-netns pool on the client.
// Call once at daemon boot; no-op protection is the caller's problem
// (daemon wiring runs it once behind the config gate).
func (c *Client) StartNetnsPool(ctx context.Context, logger *slog.Logger, depth int, pauseImage string, interval time.Duration) *NetnsPool {
	p := newNetnsPool(logger, c, depth, pauseImage, interval)
	c.netnsPool = p
	go p.run(ctx)
	return p
}

// Stop halts the refill loop and removes all free slots. Adopted slots
// belong to their sandboxes and are cleaned up by Destroy.
func (p *NetnsPool) Stop(ctx context.Context) {
	p.stopOnce.Do(func() { close(p.stopCh) })
	<-p.doneCh
	p.mu.Lock()
	free := p.free
	p.free = nil
	p.mu.Unlock()
	for _, slot := range free {
		_ = p.client.removeContainer(ctx, slot.containerID, true)
	}
}

func (p *NetnsPool) run(ctx context.Context) {
	defer close(p.doneCh)
	// Adopt survivors from a previous daemon run before the first refill
	// so a restart doesn't stack a second fleet of pause containers on
	// top of the old one.
	p.reconcile(ctx)
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		p.refill(ctx)
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-ticker.C:
		case <-p.idle:
		}
	}
}

// reconcile adopts leftover free slots from a previous run and removes
// adopted-named pauses whose sandbox container no longer exists (the
// crash window between rename and sandbox create, or a destroy that
// died halfway).
func (p *NetnsPool) reconcile(ctx context.Context) {
	summaries, err := p.client.listNetnsPauseContainers(ctx)
	if err != nil {
		p.logger.Warn("netns pool reconcile list failed", "error", err)
		return
	}
	// The servers a slot made now would get: read once for the whole pass.
	wantDNS := p.client.dns.servers()
	for _, s := range summaries {
		name := containerSummaryName(s)
		switch {
		case strings.HasPrefix(name, netnsAdoptedPrefix):
			// Only a sandbox the engine says is gone: on any other answer
			// the workload may still run in this pause's namespace, and
			// removing the pause would hand its address to someone else.
			sandboxID := strings.TrimPrefix(name, netnsAdoptedPrefix)
			if _, err := p.client.inspectContainer(ctx, sandboxID); isContainerNotFoundError(err) {
				netnsPoolOrphansReaped.Add(1)
				if err := p.client.removePause(ctx, s.ID, ""); err != nil {
					p.logger.Warn("netns pool reconcile: orphan pause not removed", "container_id", s.ID, "error", err)
				}
			}
		case strings.HasPrefix(name, netnsFreePrefix):
			inspect, err := p.client.inspectContainer(ctx, s.ID)
			ip := getContainerIP(inspect, p.client.network)
			// A free pause an older daemon started has IPv6 on in its
			// netns; a sandbox must never join it. On a user-defined
			// network it may also have no DNS servers of its own, so
			// dockerd's resolver would send its adopter's queries from the
			// host, past the sandbox's egress rules (#2415), or other
			// servers than a new slot gets. Replace it instead. A slot
			// goes on the free list only after this check, so no adopter
			// can take one that is being replaced, and a second removal
			// of a gone one is a no-op (removeContainer).
			if err != nil || inspect.State == nil || !inspect.State.Running || ip == "" ||
				(p.client.network != "host" && !hasSandboxIPv6Off(inspect.HostConfig.Sysctls)) ||
				(p.client.dns.on && !slices.Equal(inspect.HostConfig.Dns, wantDNS)) {
				_ = p.client.removeContainer(ctx, s.ID, true)
				continue
			}
			p.mu.Lock()
			p.free = append(p.free, netnsSlot{containerID: inspect.ID, ip: ip})
			p.mu.Unlock()
		}
	}
	netnsPoolSize.Set(int64(p.size()))
}

func (p *NetnsPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.free)
}

func (p *NetnsPool) refill(ctx context.Context) {
	for p.size() < p.depth {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		default:
		}
		// A pause's start competes with the creates for dockerd and the
		// disk, the cost netnsPoolBusy keeps off busy creates, so the pool
		// refills between creates: the last create to end wakes it
		// (endColdCreate). A node that stays busy runs Docker's own path
		// until it is idle again.
		if p.client.coldCreates.Load() > 0 {
			return
		}
		slot, err := p.spawnPause(ctx)
		if err != nil {
			netnsPoolRefillErrors.Add(1)
			p.logger.Warn("netns pool refill failed", "error", err)
			return // back off until the next tick rather than hot-looping
		}
		p.mu.Lock()
		p.free = append(p.free, slot)
		p.mu.Unlock()
		netnsPoolSize.Set(int64(p.size()))
	}
}

func (p *NetnsPool) spawnPause(ctx context.Context) (netnsSlot, error) {
	if p.pauseImage == "" {
		return netnsSlot{}, fmt.Errorf("netns pool: pause image is not configured")
	}
	// Image work happens here, on the refill goroutine — never on the
	// create path. One inspect when warm; a pull only on first use.
	if _, err := p.client.inspectImage(ctx, p.pauseImage); err != nil {
		if pullErr := p.client.pullImageDedup(ctx, p.pauseImage, nil); pullErr != nil {
			return netnsSlot{}, fmt.Errorf("pull pause image: %w", pullErr)
		}
	}

	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return netnsSlot{}, err
	}
	return p.client.startNetnsPause(ctx, p.pauseImage, netnsFreePrefix+hex.EncodeToString(suffix))
}

// startNetnsPause starts a pause container named name on the sandbox
// network and returns it with its address. The pool's refill and a
// restricted create's own pause (netns_pause_on_demand.go) both start
// theirs here, so an address is held the same way whichever started it.
// On failure nothing is left behind.
func (c *Client) startNetnsPause(ctx context.Context, image, name string) (netnsSlot, error) {
	id, err := c.createNetnsPause(ctx, image, name)
	if err != nil {
		return netnsSlot{}, err
	}
	return c.runNetnsPause(ctx, id)
}

// createNetnsPause creates (does not start) a pause container named name.
func (c *Client) createNetnsPause(ctx context.Context, image, name string) (string, error) {
	createRequest := map[string]any{
		"Image":  image,
		"Labels": map[string]string{netnsPauseLabelKey: "true"},
	}
	hostConfig := map[string]any{}
	if c.network != "" && c.network != "bridge" {
		hostConfig["NetworkMode"] = c.network
	}
	// The pause owns the netns its sandbox joins (a pool slot's adopter, or
	// the restricted create that started it), so IPv6 goes off here, once,
	// for both, and the DNS servers are set here too: Docker refuses Dns
	// on the container: workload.
	setSandboxIPv6Off(hostConfig, c.network)
	c.setSandboxDNS(hostConfig)
	createRequest["HostConfig"] = hostConfig

	var created struct {
		ID string `json:"Id"`
	}
	q := url.Values{}
	q.Set("name", name)
	if err := c.doJSON(ctx, http.MethodPost, "/containers/create", q, createRequest, nil, &created); err != nil {
		return "", fmt.Errorf("create pause container: %w", err)
	}
	return created.ID, nil
}

// runNetnsPause starts a created pause container and reads its address,
// removing it if either fails.
func (c *Client) runNetnsPause(ctx context.Context, id string) (netnsSlot, error) {
	slot, err := c.bootNetnsPause(ctx, id)
	if err != nil {
		_ = c.removeContainer(context.WithoutCancel(ctx), id, true)
	}
	return slot, err
}

// bootNetnsPause starts a created pause container and reads its address.
// On failure the container is the caller's to remove.
func (c *Client) bootNetnsPause(ctx context.Context, id string) (netnsSlot, error) {
	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil, nil, nil, nil); err != nil {
		return netnsSlot{}, fmt.Errorf("start pause container: %w", err)
	}
	inspect, err := c.inspectContainer(ctx, id)
	ip := getContainerIP(inspect, c.network)
	if err != nil || ip == "" {
		if err == nil {
			err = fmt.Errorf("pause container %s has no IP", id)
		}
		return netnsSlot{}, err
	}
	return netnsSlot{containerID: id, ip: ip}, nil
}

// netnsPoolBusy reports whether a create leaves the pool's slots alone and
// takes Docker's own path: another create is running on this node, and this
// one has no network rules (a restricted create needs a pause either way,
// and a slot is the cheaper one).
//
// A slot spares a lone create Docker's network setup (~20 ms on an idle
// node), but it is a second container per sandbox: created and started by
// the refill, renamed by the create, removed by the destroy. Each of those
// costs dockerd fsyncs of the container's config, containerd metadata
// commits and an overlay unmount, all on the root disk, and that disk is
// what saturates when creates overlap. Live on Docker 29 and gp3 (3000
// IOPS), 8 concurrent creates over two nodes ran at 6.6 creates/s with the
// pool and 9.9 without it (p50 598 vs 423 ms), while one create at a time
// was 22 ms faster with it. Skipping the pool only when creates overlap
// keeps that win without the loss, and since the refill replaces only what
// creates take, a busy node also stops starting pause containers.
func (c *Client) netnsPoolBusy(req models.CreateSandboxRequest, effectiveRuntime string) bool {
	return c.coldCreates.Load() > 1 && !c.needsOwnPause(req, effectiveRuntime)
}

// endColdCreate gives back a create's count and, when it was the node's
// last running create, wakes the netns pool's refill.
func (c *Client) endColdCreate() {
	if c.coldCreates.Add(-1) == 0 && c.netnsPool != nil {
		c.netnsPool.wakeIdle()
	}
}

// Adopt pops a warm slot and renames it to the sandbox's adopted name.
// The rename doubles as the liveness check — it fails if the pause died
// — and establishes crash-safe ownership before the sandbox container
// exists. Returns ok=false on any miss; the caller falls back to the
// plain cold path.
func (p *NetnsPool) Adopt(ctx context.Context, sandboxID string) (netnsSlot, bool) {
	for {
		p.mu.Lock()
		if len(p.free) == 0 {
			p.mu.Unlock()
			netnsPoolMisses.Add(1)
			return netnsSlot{}, false
		}
		slot := p.free[len(p.free)-1]
		p.free = p.free[:len(p.free)-1]
		p.mu.Unlock()
		netnsPoolSize.Set(int64(p.size()))

		if err := p.client.renameContainer(ctx, slot.containerID, netnsAdoptedName(sandboxID)); err != nil {
			// Dead or vanished slot: drop it, and anything keyed by its
			// address, and try the next one.
			_ = p.client.removePause(ctx, slot.containerID, slot.ip)
			continue
		}
		netnsPoolHits.Add(1)
		return slot, true
	}
}

// removeNetnsPauseForSandbox is the destroy-path cleanup: best-effort
// removal of the sandbox's adopted pause container by name. 404 means
// the sandbox never had one (pool disabled, warm-pool adopt, or old
// sandbox) — a no-op by design.
func (c *Client) removeNetnsPauseForSandbox(ctx context.Context, sandboxID string) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return
	}
	// A sandbox that never had a pause (pool disabled, warm-pool hit, no
	// rules) is a silent no-op: the pause isn't found. The pause's address
	// is read from it, not from the row, so its rules go with it even when
	// the row never knew them (an orphan, a create that died).
	if err := c.removePause(ctx, netnsAdoptedName(sandboxID), ""); err != nil {
		c.logger.Warn("remove netns pause container failed", "sandbox_id", sandboxID, "error", err)
	}
}

func (c *Client) listNetnsPauseContainers(ctx context.Context) ([]containerSummary, error) {
	filters := fmt.Sprintf(`{"label":["%s=true"]}`, netnsPauseLabelKey)
	q := queryValues(map[string]string{"all": "1", "filters": filters})
	var out []containerSummary
	if err := c.doJSON(ctx, http.MethodGet, "/containers/json", q, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func containerSummaryName(s containerSummary) string {
	for _, n := range s.Names {
		return strings.TrimPrefix(n, "/")
	}
	return ""
}
