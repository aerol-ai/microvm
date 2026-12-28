package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/pool/dockerpool"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/gvisorpids"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

const poolParkLabelKey = "aerol.pool"
const poolParkLabelValue = "park"

// isParkedContainerLabels reports whether Docker labels mark a warm-pool
// parked container (not a sandbox). Used by ListManaged so reconcile does
// not treat park inventory as orphans.
func isParkedContainerLabels(labels map[string]string) bool {
	return labels != nil && labels[poolParkLabelKey] == poolParkLabelValue
}

// isParkedSandboxID reports whether a container name / sandbox-id slot is a
// warm-pool park id (park-<hex>). Belt-and-braces for ListManaged and the
// service orphan pass when the park label is missing after a partial adopt.
func isParkedSandboxID(id string) bool {
	return strings.HasPrefix(strings.TrimSpace(id), "park-")
}

// isParkedContainer reports whether a listed container is warm-pool
// inventory: park-labelled AND still named park-<hex>. The label alone is
// not enough. Docker can't change a container's labels, so an adopted
// container keeps the park label for life; adoption renames it to its
// sandbox ID, and the name is what tells a live sandbox from a parked slot.
// Going by the label alone, the boot purge destroyed live sandboxes on every
// sandboxd restart (UC-212) and reconcile never saw them.
func isParkedContainer(summary containerSummary) bool {
	if !isParkedContainerLabels(summary.Labels) {
		return false
	}
	for _, name := range summary.Names {
		if isParkedSandboxID(strings.TrimPrefix(name, "/")) {
			return true
		}
	}
	return false
}

// ErrSandboxContainerExists is returned when adopt-time rename finds the
// sandbox name already taken — signals the §6 duplicate-create protocol.
var ErrSandboxContainerExists = errors.New("docker: sandbox container name already exists")

// nameConflictAsExists marks Docker's 409 "name is already in use" on a
// container create as ErrSandboxContainerExists, the error the containerd
// driver gives for the same case, so the service can tell a duplicate or a
// failed create's leftover from any other failed create. Before, the raw
// 409 reached the caller as a 400.
func nameConflictAsExists(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "failed with status 409") && strings.Contains(msg, "is already in use") {
		return fmt.Errorf("%w: %w", ErrSandboxContainerExists, err)
	}
	return err
}

// SetWarmPool wires the docker warm pool. Nil disables the fast path.
func (c *Client) SetWarmPool(p *dockerpool.Pool) {
	c.warmPool = p
}

// PoolSpawner implements dockerpool.Spawner against this client.
type PoolSpawner struct {
	Client *Client
}

func (p *PoolSpawner) Park(ctx context.Context, slotID string, key dockerpool.Key) (*dockerpool.ParkedSlot, error) {
	if p == nil || p.Client == nil {
		return nil, errors.New("docker pool spawner not configured")
	}
	return p.Client.parkContainer(ctx, slotID, key)
}

func (p *PoolSpawner) DestroyParked(ctx context.Context, slot *dockerpool.ParkedSlot) error {
	if p == nil || p.Client == nil || slot == nil {
		return nil
	}
	return p.Client.destroyParked(ctx, slot)
}

func poolEligible(req models.CreateSandboxRequest, hostMounts []mounts.ContainerBind, parkDiskGB int) bool {
	if len(req.Env) > 0 {
		return false
	}
	if len(req.Mounts) > 0 || len(req.PlatformVolumes) > 0 || len(hostMounts) > 0 {
		return false
	}
	// normalizeCreateRequest fills OSUser="root" for every default create.
	// Parked containers also run as the image default user (root for alpine),
	// and the cold Docker path never sets Docker's User field from OSUser —
	// so the default/root case is byte-identical to a park slot. Only a
	// non-default OSUser forces a miss (we cannot change the container user
	// post-create).
	if user := strings.TrimSpace(req.OSUser); user != "" && !strings.EqualFold(user, "root") {
		return false
	}
	// A parked container's image user was never checked against the create
	// policy's require_non_root rule; the cold path checks it from the image
	// config before anything is made.
	if req.RequireNonRootUser {
		return false
	}
	if len(req.ContainerCommand) > 0 {
		return false
	}
	if req.Registry != nil {
		return false
	}
	if req.GPUs != nil {
		return false
	}
	if parkDiskGB > 0 && req.DiskGB != parkDiskGB {
		return false
	}
	return req.Image != ""
}

func (c *Client) tryWarmAdopt(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, hostMounts []mounts.ContainerBind, effectiveRuntime string) (*SandboxRuntime, error) {
	if c.warmPool == nil || !c.readyEnabled {
		return nil, dockerpool.ErrNoSlot
	}
	if !poolEligible(req, hostMounts, c.parkDiskGB) {
		return nil, dockerpool.ErrNoSlot
	}

	// Guaranteed miss: skip the image-inspect engine call so the miss path
	// adds no boot-path work beyond a map lookup. Only a potential hit pays
	// the inspect (needed to re-validate the parked slot's image identity).
	key := dockerpool.KeyFromRequest(req, effectiveRuntime)
	if !c.warmPool.HasReady(key) {
		c.warmPool.NoteMiss(key)
		if timing := CreateTimingFrom(ctx); timing != nil {
			timing.RecordStageDesc("docker_pool", 0, "miss")
		}
		return nil, dockerpool.ErrNoSlot
	}

	imageID, err := c.resolveImageIDCached(ctx, req.Image)
	if err != nil {
		return nil, dockerpool.ErrNoSlot
	}
	slot, err := c.warmPool.Acquire(ctx, key, imageID)
	if err != nil {
		if timing := CreateTimingFrom(ctx); timing != nil && errors.Is(err, dockerpool.ErrNoSlot) {
			timing.RecordStageDesc("docker_pool", 0, "miss")
		}
		return nil, err
	}

	start := time.Now()
	runtime, err := c.adoptParked(ctx, req, sandboxID, toolboxToken, slot)
	if timing := CreateTimingFrom(ctx); timing != nil {
		if err == nil {
			timing.RecordStageDesc("docker_pool", time.Since(start), "hit")
		} else {
			// Distinct desc on purpose: an adopt failure burns a parked slot
			// and falls back to the cold path — folding it into "miss" is how
			// the iptables-nft adopt breakage stayed invisible in bench stage
			// data (every sample read as an ordinary cold miss).
			timing.RecordStageDesc("docker_pool", time.Since(start), "adopt_failed")
		}
	}
	if err != nil {
		if errors.Is(err, ErrSandboxContainerExists) {
			// Rename conflicted before the slot was touched: a concurrent
			// duplicate create owns this sandbox ID. The parked container is
			// still pristine — return it to the pool instead of burning it.
			c.warmPool.ReturnSlot(slot)
			return nil, err
		}
		// The slot left the pool at Acquire, so nothing else will free its
		// park:<slot-id> capacity reservation — destroy AND release here, or
		// every failed adopt permanently shrinks the node's admittable
		// capacity. The teardown runs on a context of its own: a client
		// that hangs up mid-adopt cancels ctx, and a removal on it failed
		// at once and left the container. A removal that still fails goes
		// to the pool's retry list, charged until the container is gone.
		c.discardClaimedSlot(ctx, slot)
		return nil, fmt.Errorf("warm adopt failed: %w", err)
	}
	if c.warmPool != nil {
		c.warmPool.Metrics().RecordAdoptMS(float64(time.Since(start)) / float64(time.Millisecond))
	}
	if createtiming.From(ctx) != nil {
		timing := createtiming.From(ctx)
		timing.RecordDockerWaits(0, 0, "socket")
	}
	return runtime, nil
}

func (c *Client) parkContainer(ctx context.Context, slotID string, key dockerpool.Key) (*dockerpool.ParkedSlot, error) {
	if err := c.ensureToolboxBinary(); err != nil {
		return nil, err
	}
	bootstrapToken, err := mintBootstrapToken()
	if err != nil {
		return nil, err
	}
	parkNonce, err := mintReadyNonce()
	if err != nil {
		return nil, err
	}

	pl, err := NewParkedListener(c.readyDir, slotID, bootstrapToken, parkNonce)
	if err != nil {
		return nil, err
	}

	effectiveRuntime := strings.TrimSpace(key.Runtime)
	if effectiveRuntime == "" {
		effectiveRuntime = c.defaultRuntime
	}
	ociRuntime, err := models.ResolveOCIRuntime(effectiveRuntime)
	if err != nil {
		_ = pl.Close()
		return nil, err
	}

	imageInspect, err := c.inspectImage(ctx, key.Image)
	if err != nil {
		// Refill must be able to self-warm on a fresh host: without a pull
		// here, a just-bootstrapped node fails every tick until the first
		// sandbox create happens to pull the image, and pinned targets never
		// pre-warm at all. Local-only refs (content-addressed build tags)
		// can't exist on a registry — fail those immediately so the target
		// feeds the consecutive-failure eviction instead of retrying forever.
		// Park slots only serve credential-less creates (poolEligible rejects
		// req.Registry), so an anonymous pull is the correct shape.
		if IsLocalOnlyImageRef(key.Image) {
			_ = pl.Close()
			return nil, fmt.Errorf("inspect image: %w", err)
		}
		if pullErr := c.pullImageDedup(ctx, key.Image, nil); pullErr != nil {
			_ = pl.Close()
			return nil, fmt.Errorf("pull image for park: %w", pullErr)
		}
		imageInspect, err = c.inspectImage(ctx, key.Image)
		if err != nil {
			_ = pl.Close()
			return nil, fmt.Errorf("inspect image: %w", err)
		}
	}

	workingDir := strings.TrimSpace(imageInspect.Config.WorkingDir)
	if workingDir == "" {
		workingDir = "/"
	}
	userCommand := append(append([]string{}, imageInspect.Config.Entrypoint...), imageInspect.Config.Cmd...)

	envValues := []string{
		fmt.Sprintf("SB_TOOLBOX_PORT=%d", c.toolboxPort),
		"SB_TOOLBOX_TOKEN=" + bootstrapToken,
	}
	envValues = append(envValues, pl.EnvVars()...)
	// A parked toolboxd caps a gVisor sentry at park time, sized for the
	// park's default memory: the adopt handshake does not restart it.
	hostPids, pidsEnv := gvisorpids.ForRuntime(ociRuntime, c.pidsLimit, models.DefaultMemoryMB)
	if !c.resourceLimitsOff {
		envValues = append(envValues, pidsEnv...)
	}

	labels := map[string]string{
		managedLabelKey:  "true",
		poolParkLabelKey: poolParkLabelValue,
	}

	createRequest := map[string]any{
		"Image":      c.imageNameOnNode(key.Image),
		"WorkingDir": workingDir,
		"Entrypoint": []string{c.toolboxMountPath},
		"Cmd":        userCommand,
		"Env":        envValues,
		"Labels":     labels,
	}

	binds := []string{
		fmt.Sprintf("%s:%s:ro", c.toolboxBinaryPath, c.toolboxMountPath),
		pl.BindSpec(),
	}

	hostConfig := sandboxHostConfig(c.privileged, binds)
	if c.network != "" && c.network != "bridge" {
		hostConfig["NetworkMode"] = c.network
	}
	setSandboxIPv6Off(hostConfig, c.network)
	c.setSandboxDNS(hostConfig)
	if ociRuntime != "" {
		hostConfig["Runtime"] = ociRuntime
	}
	if !c.resourceLimitsOff {
		// Inline, not nested under "Resources": HostConfig embeds the
		// Resources fields in the Docker API JSON (see the cold path).
		maps.Copy(hostConfig, parkDefaultResources(hostPids))
	}
	if c.parkDiskGB > 0 && effectiveRuntime != models.RuntimeGvisor {
		hostConfig["StorageOpt"] = map[string]string{"size": fmt.Sprintf("%dG", c.parkDiskGB)}
	}
	createRequest["HostConfig"] = hostConfig

	var created struct {
		ID string `json:"Id"`
	}
	createQuery := url.Values{}
	createQuery.Set("name", slotID)
	if err := c.doJSON(ctx, http.MethodPost, "/containers/create", createQuery, createRequest, nil, &created); err != nil {
		_ = pl.Close()
		return nil, fmt.Errorf("park create: %w", err)
	}
	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(created.ID)+"/start", nil, nil, nil, nil); err != nil {
		_ = c.removeContainer(ctx, created.ID, true)
		_ = pl.Close()
		return nil, fmt.Errorf("park start: %w", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, c.toolboxWaitTimeout)
	defer cancel()
	if err := pl.WaitParked(waitCtx); err != nil {
		_ = c.removeContainer(ctx, created.ID, true)
		_ = pl.Close()
		return nil, fmt.Errorf("park ready: %w", err)
	}

	containerIP, _, err := c.waitForContainerRunning(ctx, created.ID)
	if err != nil {
		_ = c.removeContainer(ctx, created.ID, true)
		_ = pl.Close()
		return nil, err
	}
	if err := c.networkRules.BlockAllEgress(containerIP); err != nil {
		_ = c.networkRules.ClearBlockAllEgress(containerIP)
		_ = c.removeContainer(ctx, created.ID, true)
		_ = pl.Close()
		return nil, fmt.Errorf("park egress block: %w", err)
	}

	return &dockerpool.ParkedSlot{
		ID:             slotID,
		ContainerID:    created.ID,
		ContainerIP:    containerIP,
		ImageID:        strings.TrimSpace(imageInspect.ID),
		Key:            key,
		BootstrapToken: bootstrapToken,
		Handle:         pl,
	}, nil
}

func parkDefaultResources(pidsLimit int64) map[string]any {
	cpu := models.DefaultCPU
	mem := models.DefaultMemoryMB
	resources := map[string]any{}
	if cpu > 0 {
		resources["CpuPeriod"] = int64(100000)
		resources["CpuQuota"] = int64(cpu * 100000)
	}
	if mem > 0 {
		resources["Memory"] = int64(mem) * 1024 * 1024
		resources["MemorySwap"] = int64(mem) * 1024 * 1024
	}
	if pidsLimit > 0 {
		resources["PidsLimit"] = pidsLimit
	}
	return resources
}

// resolveImageIDCached resolves an image reference to its engine image ID,
// consulting the TTL cache first. Only a cache miss pays the engine
// round-trip, recorded as a docker_image stage (desc=resolve, distinct from
// the cold path's local/pulled) so the cost stays visible in bench data.
func (c *Client) resolveImageIDCached(ctx context.Context, imageRef string) (string, error) {
	if id, ok := c.imageIDs.Get(imageRef); ok {
		recordImageCacheHit()
		return id, nil
	}
	recordImageCacheMiss()
	start := time.Now()
	id, err := c.resolveImageID(ctx, imageRef)
	if err != nil {
		return "", err
	}
	CreateTimingFrom(ctx).RecordStageDesc("docker_image", time.Since(start), "resolve")
	return id, nil
}

// resolveImageID is the timing-free engine inspect + Put used by the
// background image-ID warm loop. Must not call CreateTimingFrom — a
// background ctx has no create timing and would nil/mis-record a stage.
func (c *Client) resolveImageID(ctx context.Context, imageRef string) (string, error) {
	imageInspect, err := c.inspectImage(ctx, imageRef)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(imageInspect.ID)
	c.imageIDs.Put(imageRef, id)
	return id, nil
}

// resolveImageIDForWarm is the warm-loop variant: snapshots the Flush
// generation before inspect and only Puts when the generation is unchanged,
// so an in-band Flush that races the warm tick cannot re-install a stale ID.
func (c *Client) resolveImageIDForWarm(ctx context.Context, imageRef string) (string, bool, error) {
	gen := c.imageIDs.Generation(imageRef)
	imageInspect, err := c.inspectImage(ctx, imageRef)
	if err != nil {
		return "", false, err
	}
	id := strings.TrimSpace(imageInspect.ID)
	ok := c.imageIDs.PutIfGeneration(imageRef, id, gen)
	return id, ok, nil
}

// PoolImageID is the image ID a tag names on this host now, for the warm
// pool's image-change check (plans/agent-sandbox-feature-parity.md W3). It
// never pulls and records no create timing: a cache hit (the image-ID
// warmer refreshes every pool target each refill interval), else one
// inspect through the same generation fence the warmer uses.
func (c *Client) PoolImageID(ctx context.Context, image string) (string, error) {
	if id, ok := c.imageIDs.Get(image); ok {
		return id, nil
	}
	id, _, err := c.resolveImageIDForWarm(ctx, image)
	return id, err
}

func (c *Client) adoptParked(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, slot *dockerpool.ParkedSlot) (*SandboxRuntime, error) {
	if slot == nil || slot.Handle == nil {
		return nil, errors.New("parked slot is incomplete")
	}
	pl, ok := slot.Handle.(*ParkedListener)
	if !ok {
		return nil, errors.New("parked slot handle type mismatch")
	}

	if err := c.renameContainer(ctx, slot.ContainerID, sandboxID); err != nil {
		if isDockerNameConflict(err) {
			return nil, ErrSandboxContainerExists
		}
		return nil, err
	}

	// Parked containers were created with parkDefaultResources — the exact
	// shape normalizeCreateRequest fills in for unspecified requests — so
	// the update is a no-op engine round-trip unless the request diverges.
	if req.CPU != models.DefaultCPU || req.MemoryMB != models.DefaultMemoryMB {
		if err := c.updateContainerResources(ctx, slot.ContainerID, req.CPU, req.MemoryMB); err != nil {
			return nil, err
		}
	}

	adoptNonce, err := mintReadyNonce()
	if err != nil {
		return nil, err
	}
	adoptCtx, cancel := context.WithTimeout(ctx, readyConnReadTimeout)
	defer cancel()
	if err := pl.Adopt(adoptCtx, sandboxID, toolboxToken, adoptNonce); err != nil {
		return nil, err
	}

	containerIP := slot.ContainerIP
	if err := c.applyAdoptNetworkPolicy(containerIP, req); err != nil {
		return nil, err
	}

	// The park-time IP is authoritative: the container has run uninterrupted
	// since parkContainer inspected it (a died container can't pass the
	// Adopt handshake above), so re-inspecting here would only re-read the
	// same value. Inspect only as a fallback for a slot that somehow parked
	// without an IP.
	if containerIP == "" {
		inspect, err := c.inspectContainer(ctx, slot.ContainerID)
		if err != nil {
			return nil, err
		}
		containerIP = getContainerIP(inspect, c.network)
	}

	return &SandboxRuntime{
		SandboxID:     sandboxID,
		ContainerID:   slot.ContainerID,
		ContainerIP:   containerIP,
		Status:        models.SandboxStatusStarted,
		AdoptedParkID: slot.ID,
	}, nil
}

// applyAdoptNetworkPolicy converts the park-time egress DROP into the adopted
// sandbox's requested policy. Order matters: the requested rules go in first
// so there is never a window where the container has unrestricted egress, and
// the park DROP is removed last — but only when the request did NOT ask for
// block-all, because the park DROP and the NetworkBlockAll rule are the SAME
// iptables rule (-s <ip> -j DROP). Clearing it unconditionally would hand a
// block-all sandbox open egress.
func (c *Client) applyAdoptNetworkPolicy(containerIP string, req models.CreateSandboxRequest) error {
	if len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		if err := c.networkRules.ApplyEgressPolicy(containerIP, req.NetworkAllowOut, req.NetworkDenyOut); err != nil {
			_ = c.networkRules.ClearEgressPolicy(containerIP, req.NetworkAllowOut, req.NetworkDenyOut)
			return err
		}
	}
	if req.NetworkBlockAll {
		// The park DROP already is the block-all rule; BlockAllEgress is
		// idempotent and re-asserts it in case it was lost.
		return c.networkRules.BlockAllEgress(containerIP)
	}
	// The adopted sandbox keeps the slot's address: lift the park block.
	return c.networkRules.LiftBlockAllEgress(containerIP)
}

// claimTeardownTimeout bounds a failed adopt's teardown, which no longer
// ends with the create's context (the pool's own teardowns have the same
// bound).
const claimTeardownTimeout = 30 * time.Second

// discardClaimedSlot tears down a slot whose adopt failed and releases its
// park reservation, or hands it to the pool's retry list when the removal
// fails (dockerpool RetainFailedDestroy).
func (c *Client) discardClaimedSlot(ctx context.Context, slot *dockerpool.ParkedSlot) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimTeardownTimeout)
	defer cancel()
	if err := c.destroyParked(dctx, slot); err != nil {
		c.warmPool.RetainFailedDestroy(slot, err)
		return
	}
	c.warmPool.ReleasePark(slot.ID)
}

func (c *Client) destroyParked(ctx context.Context, slot *dockerpool.ParkedSlot) error {
	if slot == nil {
		return nil
	}
	// The slot holds its address until it is removed: everything keyed by
	// the address goes first (the park block, and anything an adopt
	// that failed half way put there). Docker frees the address with the
	// container, so this is the only safe moment: a clear after the removal
	// could hit the next container given the address. If the removal then
	// fails the container keeps its address (no other can share it) and the
	// pool retries; a retry (TeardownRetry) skips the address, since by then
	// the container may be gone and the address someone else's.
	if slot.ContainerIP != "" && !slot.TeardownRetry {
		_ = c.networkRules.ClearAddress(slot.ContainerIP)
	}
	if slot.Handle != nil {
		_ = slot.Handle.Close()
	}
	if pl, ok := slot.Handle.(*ParkedListener); ok {
		RemoveParkSocket(pl.HostSocketPath())
	}
	if slot.ContainerID != "" {
		return c.removeContainer(ctx, slot.ContainerID, true)
	}
	return nil
}

func (c *Client) renameContainer(ctx context.Context, containerID, name string) error {
	query := url.Values{}
	query.Set("name", name)
	return c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/rename", query, nil, nil, nil)
}

func isDockerNameConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already in use") || strings.Contains(msg, "409")
}

func (c *Client) updateContainerResources(ctx context.Context, containerID string, cpu float64, memoryMB int) error {
	if c.resourceLimitsOff {
		return nil
	}
	resources := map[string]any{}
	if cpu > 0 {
		resources["CpuPeriod"] = int64(100000)
		resources["CpuQuota"] = int64(cpu * 100000)
	}
	if memoryMB > 0 {
		resources["Memory"] = int64(memoryMB) * 1024 * 1024
		resources["MemorySwap"] = int64(memoryMB) * 1024 * 1024
	}
	if len(resources) == 0 {
		return nil
	}
	// /containers/{id}/update takes container.UpdateConfig, which embeds
	// Resources inline — a nested "Resources" key is silently ignored and
	// the adopted container would keep its park-default limits.
	return c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/update", nil, resources, nil, nil)
}

func mintBootstrapToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ListParkedContainers returns all park-labeled containers for boot purge.
// all=1 matters: a parked container that crashed or exited still has its
// container object and, worse, its IP-keyed DROP rule — listing only running
// containers would leave both behind forever.
func (c *Client) ListParkedContainers(ctx context.Context) ([]containerSummary, error) {
	query := queryValues(map[string]string{
		"all":     "1",
		"filters": fmt.Sprintf(`{"label":["%s=%s"]}`, poolParkLabelKey, poolParkLabelValue),
	})
	var containers []containerSummary
	if err := c.doJSON(ctx, http.MethodGet, "/containers/json", query, nil, nil, &containers); err != nil {
		return nil, err
	}
	return containers, nil
}

// PurgeParkedContainers destroys the park inventory a previous run left and
// clears its rules. Adopted containers carry the park label too and are live
// sandboxes; isParkedContainer leaves them alone.
func (c *Client) PurgeParkedContainers(ctx context.Context) (int, error) {
	containers, err := c.ListParkedContainers(ctx)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, summary := range containers {
		if !isParkedContainer(summary) {
			continue
		}
		inspect, ierr := c.inspectContainer(ctx, summary.ID)
		if ierr == nil {
			if ip := getContainerIP(inspect, c.network); ip != "" {
				_ = c.ClearNetworkRules(ip)
			}
		}
		if err := c.removeContainer(ctx, summary.ID, true); err == nil {
			purged++
		}
	}
	return purged, nil
}
