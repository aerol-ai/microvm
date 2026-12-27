package wasm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

// RehydrateSandbox reloads a passivated sandbox from mem.snap (§4.3).
func (d *Driver) RehydrateSandbox(ctx context.Context, sandbox *models.Sandbox, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if sandbox == nil {
		return nil, fmt.Errorf("rehydrate: nil sandbox")
	}
	mu := d.rehydrateGate(sandbox.ID)
	mu.Lock()
	defer mu.Unlock()

	d.mu.Lock()
	if inst := d.byID[sandbox.ID]; inst != nil && inst.status == models.SandboxStatusStarted {
		state := d.runtimeState(inst)
		d.mu.Unlock()
		return state, nil
	}
	d.mu.Unlock()

	checkpointPath := strings.TrimSpace(sandbox.CheckpointPath)
	if checkpointPath == "" {
		checkpointPath = d.checkpointDir(sandbox.ID)
	}
	if !wasmengine.DirExists(checkpointPath) {
		return nil, fmt.Errorf("rehydrate %s: %w", sandbox.ID, wasmengine.ErrEmptySnapshotDir)
	}
	snap, err := wasmengine.ReadSnapshotDir(checkpointPath, wasmengine.EngineNameWazero())
	if err != nil {
		return nil, err
	}
	if err := wasmengine.FenceCloneGeneration(sandbox.CloneGeneration, snap.Config.CloneGeneration); err != nil {
		return nil, err
	}

	modulePath := ""
	moduleDigest := sandbox.ModuleDigest
	moduleRef := sandbox.ModuleRef
	if d.resolver != nil && moduleRef != "" {
		// Rehydrate the digest pinned at create, not the current alias/tag
		// target (codex C2). Fails loudly on drift with no frozen copy. A
		// catalogue id resolves in the sandbox owner's namespace.
		resolved, resolveErr := d.resolvePinned(wasmmod.WithCatalogueOwner(ctx, sandbox.OwnerRef), moduleRef, sandbox.ModuleDigest, moduleAuthFromSandbox(sandbox))
		if resolveErr != nil {
			return nil, resolveErr
		}
		modulePath = resolved.Path
		if moduleDigest == "" {
			moduleDigest = resolved.Digest
		}
	}
	if modulePath == "" {
		return nil, fmt.Errorf("rehydrate %s: module path unknown", sandbox.ID)
	}

	workDir := d.sandboxDir(sandbox.ID)
	if err := d.ensureWorkDir(workDir); err != nil {
		return nil, err
	}
	socketPath, err := d.ownWorkerSocket(sandbox.ID)
	if err != nil {
		return nil, err
	}
	workerKey := sandbox.ID

	legacyRoot := d.legacyRoot(sandbox.ID, hostMounts)
	if err := d.supervisor.Ensure(d.workerStartCtx(ctx, sandbox.ID, sandbox.OwnerRef, legacyRoot), workerKey, socketPath); err != nil {
		return nil, fmt.Errorf("start worker: %w", err)
	}
	client := d.newWorkerClient(socketPath)
	if err := d.waitWorker(ctx, client, sandbox.ID, workerReady(d.supervisor, workerKey)); err != nil {
		return nil, err
	}
	spawnCount := 0
	if count, ok := d.supervisorSpawnCount(workerKey); ok {
		spawnCount = count
	}
	memoryMB := sandbox.MemoryMB
	if memoryMB <= 0 {
		memoryMB = d.cfg.DefaultMemoryMB
	}
	if _, err := client.LoadModule(sandbox.ID, modulePath, memoryMB); err != nil {
		return nil, fmt.Errorf("load module: %w", err)
	}

	blockIn, blockOut := sandboxNetworkBlocks(sandbox)
	d.seedNetworkBlocks(sandbox.ID, blockIn, blockOut)
	d.seedNetworkPolicy(sandbox.ID, sandbox.NetworkAllowOut, sandbox.NetworkDenyOut, sandbox.NetworkEgressMode == models.NetworkEgressModeLearn)
	caps := wasmengine.CapsFromResourceLimits(wasmengine.Capabilities{
		Env:            sandbox.Env,
		Args:           wasmArgsFromSandbox(sandbox),
		Preopens:       preopensFromBinds(workDir, hostMounts),
		WASIListenPort: wasmengine.WASIListenPortDisabled,
	}, memoryMB, d.cfg.DefaultWallTimeout)
	if err := d.bindAuditCapability(sandbox.ID, socketPath, &caps); err != nil {
		return nil, err
	}
	d.bindNetworkBlocks(sandbox.ID, &caps)

	if err := client.Restore(sandbox.ID, checkpointPath, caps); err != nil {
		if errors.Is(err, models.ErrSnapshotCorrupt) || errors.Is(err, models.ErrSnapshotFenced) {
			return nil, err
		}
		return nil, fmt.Errorf("restore snapshot: %w", err)
	}

	inst := &sandboxInstance{
		sandboxID:        sandbox.ID,
		ownerRef:         sandbox.OwnerRef,
		legacyRoot:       legacyRoot,
		moduleRef:        moduleRef,
		modulePath:       modulePath,
		moduleDigest:     moduleDigest,
		socketPath:       socketPath,
		workDir:          workDir,
		workerKey:        workerKey,
		workerSpawnCount: spawnCount,
		status:           models.SandboxStatusStarted,
		entryExport:      snap.Config.Entrypoint,
		baseEnv:          copyStringMap(sandbox.Env),
		baseArgs:         wasmArgsFromSandbox(sandbox),
		preopens:         preopensFromBinds(workDir, hostMounts),
		cpu:              sandbox.CPU,
		memoryMB:         memoryMB,
		diskGB:           sandbox.DiskGB,
		durability:       sandbox.Durability,
	}
	if inst.entryExport == "" {
		inst.entryExport = "_start"
	}

	d.mu.Lock()
	d.byID[sandbox.ID] = inst
	d.mu.Unlock()
	d.recordInstance(inst)
	return d.runtimeState(inst), nil
}

func (d *Driver) rehydrateGate(sandboxID string) *sync.Mutex {
	if v, ok := d.rehydrate.Load(sandboxID); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := d.rehydrate.LoadOrStore(sandboxID, mu)
	return actual.(*sync.Mutex)
}

func wasmArgsFromSandbox(sb *models.Sandbox) []string {
	if sb == nil || len(sb.ContainerCommand) == 0 {
		return []string{"wasm"}
	}
	return append([]string(nil), sb.ContainerCommand...)
}
