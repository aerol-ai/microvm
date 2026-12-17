package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/observability"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
	"go.opentelemetry.io/otel/attribute"
)

func (s *Service) isWasmSandbox(sandbox *models.Sandbox) bool {
	return sandbox != nil && sandbox.Runtime == models.RuntimeWasm
}

// mountCtxFor makes the mounts started under ctx usable by the sandbox's
// WASM worker, which drops to its own uid (mounts.Consumer). Other
// runtimes' mounts are used by root, as they always were.
func (s *Service) mountCtxFor(ctx context.Context, sandbox *models.Sandbox) context.Context {
	if !s.isWasmSandbox(sandbox) {
		return ctx
	}
	return s.wasmMountCtx(ctx)
}

func (s *Service) wasmMountCtx(ctx context.Context) context.Context {
	c := worker.ConfinementFor(s.cfg.WasmWorkerDropPrivs, s.cfg.WasmWorkerUID, s.cfg.WasmWorkerGID)
	if s.cfg.PrivilegeMode == privmode.Split && s.cfg.WasmWorkerDropPrivs {
		// In split mode sandboxd is not root, yet every worker drops to the
		// worker user: the root helper starts it (M1 PR 9). Naming that
		// consumer is what makes the helper-backed mount manager check,
		// before mounting anything, that the helper lends mount points to
		// WASM hosts (pkg/mounts remoteMount, M1 PR 15).
		c = worker.Confinement{UID: s.cfg.WasmWorkerUID, GID: s.cfg.WasmWorkerGID}
	}
	if !c.Enabled() {
		return ctx
	}
	return mounts.WithConsumer(ctx, mounts.Consumer{UID: c.UID, GID: c.GID})
}

// createWasmSandbox is the WASM runtime create path (plans/wasm-runtime.md).
// Phase 1 mirrors the firecracker scaffolding: validate unsupported options,
// reserve admission, dispatch to the driver, persist the row. Create on the
// driver still returns ErrRuntimeNotImplemented until Phase 2 lands the cold path.
func (s *Service) createWasmSandbox(ctx context.Context, req models.CreateSandboxRequest, idOverride string) (resp *models.CreateSandboxResponse, err error) {
	// Rollback gets its own budget, started when a rollback begins: a cold
	// module pull and compile can outlast any budget taken here.
	var rollback rollbackBudget
	defer rollback.Release()
	if req.GPUs != nil {
		return nil, fmt.Errorf("runtime %q does not yet support GPUs (see plans/wasm-runtime.md): %w",
			req.Runtime, models.ErrRuntimeNotImplemented)
	}
	if req.NetworkBytesInLimit < 0 || req.NetworkBytesOutLimit < 0 {
		return nil, errors.New("network byte limits must be >= 0")
	}
	// The worker's mediator enforces allow/deny lists (hostnames, wildcards,
	// host:port, CIDRs) from the first dial, so they use the same grammar and
	// precedence as every other runtime (egress plan P1-6). A bad entry is a
	// 400; deny-all alone folds into block-all.
	if _, err := compileCreateEgress(&req); err != nil {
		return nil, err
	}
	if len(req.NetworkEgressRules) > 0 {
		return nil, unsupportedWasmEgressRules()
	}
	if strings.TrimSpace(req.TemplateID) != "" {
		return nil, fmt.Errorf("runtime %q does not support template_id (see plans/wasm-runtime.md): %w",
			req.Runtime, models.ErrRuntimeNotImplemented)
	}
	moduleRef := models.ModuleRefForCreate(req)
	if moduleRef == "" {
		return nil, errors.New("module_ref or image is required for wasm runtime")
	}
	req.ModuleRef = moduleRef
	if strings.TrimSpace(req.Image) == "" {
		req.Image = moduleRef
	}
	if req.MemoryMB <= 0 {
		req.MemoryMB = s.cfg.WasmDefaultMemoryMB
		if req.MemoryMB <= 0 {
			req.MemoryMB = models.DefaultMemoryMB
		}
	}

	// The shared create path validates mounts only after runtime dispatch, so
	// WASM must do it here: MountAll below runs each spec's tool on the host,
	// and source/target/credential checks are the only guard on those argv.
	if err := s.validateCreateMounts(ctx, req.Mounts, idOverride, nil); err != nil {
		return nil, err
	}

	var lifecycle models.Lifecycle
	if req.Lifecycle != nil {
		if err := s.validateLifecycle(*req.Lifecycle); err != nil {
			return nil, fmt.Errorf("invalid lifecycle: %w", err)
		}
		lifecycle = *req.Lifecycle
	}

	toolboxToken, err := generateToolboxToken()
	if err != nil {
		return nil, fmt.Errorf("generate toolbox token: %w", err)
	}
	authorizedKey, privateKeyPEM, err := generateSandboxSSHKeys()
	if err != nil {
		return nil, fmt.Errorf("generate ssh keypair: %w", err)
	}

	sandboxID := idOverride
	if sandboxID == "" {
		sandboxID, err = s.NewSandboxID()
		if err != nil {
			return nil, fmt.Errorf("generate sandbox id: %w", err)
		}
	}
	auditIncarnationID, err := s.prepareAuditIncarnation(ctx, sandboxID, toolboxToken)
	if err != nil {
		return nil, err
	}
	defer s.clearPendingAuditIncarnation(sandboxID, auditIncarnationID)

	if s.cfg.WasmMaxInstances > 0 {
		managed, listErr := s.wasm.ListManaged(ctx)
		if listErr != nil {
			return nil, fmt.Errorf("wasm instance cap check: %w", listErr)
		}
		if len(managed) >= s.cfg.WasmMaxInstances {
			return nil, fmt.Errorf("wasm instance cap %d reached: %w", s.cfg.WasmMaxInstances, capacity.ErrCapacityExceeded)
		}
	}

	// As on the docker path: no start before a recent ownership read (V3).
	ownershipDone, err := s.requireOwnershipToStart(ctx, sandboxID, auditIncarnationID, req.Failover)
	if err != nil {
		return nil, err
	}
	defer ownershipDone()
	ctx, releaseAdmission, err := s.admitCreate(ctx, sandboxID, req)
	if err != nil {
		return nil, err
	}

	ctx, span := observability.StartSpan(ctx, "wasm.create",
		attribute.String("sandbox.id", sandboxID),
		attribute.String("module.ref", moduleRef),
	)
	defer func() { observability.EndSpan(span, err) }()

	var sealedMounts []byte
	var binds []mounts.ContainerBind
	cleanupMounts := func() {}
	if len(req.Mounts) > 0 {
		if s.mounts == nil {
			releaseAdmission()
			return nil, fmt.Errorf("mount manager not configured")
		}
		var sealErr error
		sealedMounts, sealErr = s.sealMounts(req.Mounts)
		if sealErr != nil {
			releaseAdmission()
			return nil, sealErr
		}
		var mountErr error
		binds, mountErr = s.mounts.MountAll(s.wasmMountCtx(ctx), sandboxID, req.Mounts)
		if mountErr != nil {
			releaseAdmission()
			return nil, fmt.Errorf("mount external storage: %w", mountErr)
		}
		cleanupMounts = func() {
			if err := s.mounts.UnmountAll(sandboxID); err != nil {
				s.logger.Warn("cleanup unmount failed", "sandbox_id", sandboxID, "error", err)
			}
		}
	}
	if s.testSealedMountsOverride != nil {
		sealedMounts = s.testSealedMountsOverride
	}

	// The runtime instance exists before the row: reconcile's orphan sweep
	// must not take it for a leak until this create has returned.
	defer s.createsInFlight.begin(sandboxID)()
	// A catalogue id in module_ref resolves in the namespace of the owner the
	// row will carry, which a failover recreate knows only from its placement
	// (its context has no caller). Computed once, here, and reused below.
	ownerRef := s.ownerRefForCreateOrRecreate(ctx, sandboxID)
	// wasmResolveContext stops a scoped tenant from booting a sandbox off a raw
	// host path (module_ref:"/path" or "file://…"); an internal failover/recreate
	// has no caller and stays host-capable, so a stored operator path still
	// resolves on replay (issue #537).
	state, err := s.wasm.Create(wasmmod.WithCatalogueOwner(wasmResolveContext(ctx), ownerRef), req, sandboxID, toolboxToken, binds)
	if err != nil {
		cleanupMounts()
		releaseAdmission()
		return nil, err
	}

	// Seal the per-tenant registry creds onto the row so a failover peer can
	// re-pull a PRIVATE oci:// module under the tenant's identity (codex C4),
	// mirroring the Docker image path. Nil/empty creds seal to nil.
	sealedRegistry, err := s.sealRegistry(req.Registry)
	if err != nil {
		_ = s.wasm.Destroy(rollback.Context(), &models.Sandbox{ID: state.SandboxID, Runtime: req.Runtime})
		cleanupMounts()
		releaseAdmission()
		return nil, err
	}

	now := time.Now().UTC()
	sandbox := &models.Sandbox{
		ID:                   state.SandboxID,
		Image:                req.Image,
		Status:               state.Status,
		PublicURL:            s.sandboxPublicURL(state.SandboxID, req.AllowPublicTraffic),
		ContainerID:          state.ContainerID,
		ContainerIP:          state.ContainerIP,
		CPU:                  req.CPU,
		MemoryMB:             req.MemoryMB,
		DiskGB:               req.DiskGB,
		OSUser:               req.OSUser,
		Env:                  req.Env,
		NetworkBlockAll:      req.NetworkBlockAll,
		NetworkAllowOut:      req.NetworkAllowOut,
		NetworkDenyOut:       req.NetworkDenyOut,
		NetworkEgressMode:    req.NetworkEgressMode,
		AllowPublicTraffic:   req.AllowPublicTraffic,
		MaskRequestHost:      strings.TrimSpace(req.MaskRequestHost),
		ToolboxEnabled:       true,
		ToolboxToken:         toolboxToken,
		AuditIncarnationID:   auditIncarnationID,
		SSHPublicKey:         authorizedKey,
		Name:                 strings.TrimSpace(req.Name),
		Tags:                 req.Tags,
		CreatedAt:            now,
		UpdatedAt:            now,
		LastActiveAt:         now,
		ContainerCommand:     req.ContainerCommand,
		Lifecycle:            lifecycle,
		Failover:             req.Failover,
		Runtime:              req.Runtime,
		NetworkBytesInLimit:  req.NetworkBytesInLimit,
		NetworkBytesOutLimit: req.NetworkBytesOutLimit,
		Durability:           req.Durability,
		ModuleRef:            moduleRef,
		ModuleDigest:         state.ModuleDigest,
		RegistryAuthSealed:   sealedRegistry,
	}
	if len(req.CustomDomains) > 0 {
		sandbox.CustomDomains = make([]models.CustomDomain, 0, len(req.CustomDomains))
		for _, h := range req.CustomDomains {
			sandbox.CustomDomains = append(sandbox.CustomDomains, models.CustomDomain{
				Hostname:  h,
				Status:    models.CustomDomainPendingDNS,
				CreatedAt: now,
				UpdatedAt: now,
			})
		}
	}
	sandbox.OwnerRef = ownerRef

	// Private sandboxes skip caddy on the boot path; see the docker path.
	if sandboxAllowsPublicTraffic(sandbox) {
		if err := s.syncSandboxPublicRoute(ctx, sandbox); err != nil {
			// deleteSandboxPublicRoutes (not DeleteSandboxRoute) tears down the
			// main route AND every per-custom-domain leaf. WASM is doubly exposed
			// here: routes get installed both via syncSandboxPublicRoute's
			// UpsertSandboxRoute loop and via syncWasmCustomDomainRoutes below,
			// and both key on IngressCustomDomainHTTPRouteID — so the leaf delete
			// covers both. 404 per leaf is a no-op, safe on a partial install.
			_ = s.deleteSandboxPublicRoutes(rollback.Context(), sandbox)
			_ = s.wasm.Destroy(rollback.Context(), sandbox)
			cleanupMounts()
			releaseAdmission()
			return nil, err
		}
	}
	if err := s.persistSandboxCreate(ctx, sandbox); err != nil {
		_ = s.deleteSandboxPublicRoutes(rollback.Context(), sandbox)
		_ = s.wasm.Destroy(rollback.Context(), sandbox)
		cleanupMounts()
		releaseAdmission()
		return nil, err
	}
	if s.testAfterStoreCreate != nil {
		s.testAfterStoreCreate()
	}
	if len(sealedMounts) > 0 {
		if err := s.store.PutMounts(ctx, sandbox.ID, sealedMounts); err != nil {
			_ = s.store.RollbackSandboxCreate(rollback.Context(), sandbox.ID, sandbox.AuditIncarnationID)
			_ = s.deleteSandboxPublicRoutes(rollback.Context(), sandbox)
			_ = s.wasm.Destroy(rollback.Context(), sandbox)
			cleanupMounts()
			releaseAdmission()
			return nil, err
		}
	}
	if err := s.persistCustomDomainsOnCreate(ctx, sandbox.ID, req.CustomDomains); err != nil {
		_ = s.store.RollbackSandboxCreate(rollback.Context(), sandbox.ID, sandbox.AuditIncarnationID)
		_ = s.deleteSandboxPublicRoutes(rollback.Context(), sandbox)
		_ = s.wasm.Destroy(rollback.Context(), sandbox)
		cleanupMounts()
		releaseAdmission()
		return nil, err
	}
	if s.testAfterCustomDomainsOnCreate != nil {
		s.testAfterCustomDomainsOnCreate()
	}
	if len(req.CustomDomains) > 0 {
		storedCD, getErr := s.store.Get(ctx, sandbox.ID)
		if getErr != nil {
			_ = s.store.RollbackSandboxCreate(rollback.Context(), sandbox.ID, sandbox.AuditIncarnationID)
			_ = s.deleteSandboxPublicRoutes(rollback.Context(), sandbox)
			_ = s.wasm.Destroy(rollback.Context(), sandbox)
			cleanupMounts()
			releaseAdmission()
			return nil, getErr
		}
		if err := s.syncWasmCustomDomainRoutes(ctx, storedCD); err != nil {
			_ = s.store.RollbackSandboxCreate(rollback.Context(), sandbox.ID, sandbox.AuditIncarnationID)
			_ = s.deleteSandboxPublicRoutes(rollback.Context(), storedCD)
			_ = s.wasm.Destroy(rollback.Context(), sandbox)
			cleanupMounts()
			releaseAdmission()
			return nil, err
		}
	}

	s.registerWasmModuleCatalogue(ctx, sandbox, state.ModulePath, state.ModuleSizeBytes)
	s.invalidateWasmModuleInventoryCache()

	s.logger.Info("audit sandbox created",
		"sandbox_id", sandbox.ID,
		"image", sandbox.Image,
		"runtime", sandbox.Runtime,
		"durability", sandbox.Durability,
	)
	stored, err := s.store.Get(ctx, sandbox.ID)
	if err != nil {
		return nil, err
	}
	stored.AuditIncarnationID = sandbox.AuditIncarnationID
	return &models.CreateSandboxResponse{
		Sandbox:       *stored,
		SSHPrivateKey: privateKeyPEM,
	}, nil
}

func unsupportedWasmOption(option string) error {
	return fmt.Errorf("runtime %q does not yet support %s (see plans/wasm-runtime.md): %w",
		models.RuntimeWasm, option, models.ErrRuntimeNotImplemented)
}
