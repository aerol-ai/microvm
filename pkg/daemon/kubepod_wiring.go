package daemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime/kubepod"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Seams for tests: the in-cluster API client, the driver's constructor,
// and how the driver's renewal is hooked to the service's ownership read.
var (
	kubepodClientFn = kubepod.InClusterClient
	newKubepodFn    = kubepod.New
	onReadFn        = (*service.Service).OnOwnershipRead
	gatewayAddrFn   = kubepod.GatewayAddr
)

// wireKubepod registers pod mode's driver (SB_CONTAINER_ENGINE=kubepod,
// plans/security-gaps-m1-m4.md M4): every new sandbox is a Kubernetes pod
// in Kubepod.Namespace, made with this worker's service account, which
// needs only pods create, delete, get, list and watch there. It starts the
// driver's pod watch and, in cluster mode, its lease fence (D17): a
// failover.policy=recreate sandbox's pod ends itself once this worker can
// no longer prove it owns the sandbox (Service.PodLeaseEnd). The pods are
// renewed right after each ownership read (OnOwnershipRead → RenewNow), and
// the hook makes StartOwnershipLease, later in Run, read at once. Until
// that first read no fenced pod is made (the driver's requireGrant), so a
// create, a start or a boot restart before it is refused, not run. Nil, and
// nothing done, for every other engine.
//
// With SB_KUBEPOD_POOL_ENABLED it starts the warm pool too
// (kubepod_warm_wiring.go). With it on or off, a sweep removes the parked
// pods no process holds: an earlier sandboxd's, found by their label.
//
// Boot cost: no API call here. The client reads the pod's service-account
// files; the first watch list runs in the background.
func wireKubepod(ctx context.Context, cfg config.Config, logger *slog.Logger, svc *service.Service, admitter *capacity.Admitter) (*kubepod.Driver, error) {
	if !cfg.PodMode() {
		return nil, nil
	}
	k := cfg.Kubepod
	// Read again when either file changes (a renewal), the last good pair
	// kept while one is half written (agent_sandbox_api_wiring.go).
	cert := &certReloader{certFile: k.ClientCertFile, keyFile: k.ClientKeyFile}
	clientCert := func() (*tls.Certificate, error) { return cert.GetCertificate(nil) }
	if _, err := clientCert(); err != nil {
		return nil, fmt.Errorf("this worker's certificate (each pod adopts only the worker it names): %w", err)
	}
	client, err := kubepodClientFn()
	if err != nil {
		return nil, fmt.Errorf("the Kubernetes API (pod mode runs in a pod with a service account): %w", err)
	}
	dc := kubepod.Config{
		Namespace:         k.Namespace,
		WorkerID:          cfg.NodeID,
		RuntimeClasses:    k.RuntimeClasses,
		DefaultRuntime:    k.DefaultRuntime,
		ToolboxImage:      k.ToolboxImage,
		ToolboxPath:       k.ToolboxPath,
		NodeSelector:      k.SandboxNodeSelector,
		Tolerations:       kubepodTolerations(k.SandboxTolerations),
		ToolboxPort:       cfg.ToolboxPort,
		SpecDir:           k.SpecDir,
		StartTimeout:      k.StartTimeout,
		WorkerCAConfigMap: k.WorkerCAConfigMap,
		ClientCertificate: clientCert,
		// The worker's zone (SB_NODE_ZONE, which the operator sets): its
		// sandbox pods stay in it, one failure domain with the worker.
		Zone: cfg.NodeLabels[models.PlacementZoneLabel],
	}
	if cfg.PodEgress() {
		// Every sandbox pod goes out through the egress gateway
		// (egress_wiring.go wirePodEgressGateway): its address is looked
		// up at each create and start (kubepod.GatewayAddr).
		dc.Egress = &kubepod.EgressConfig{
			Addr:      gatewayAddrFn(k.EgressService, nil),
			ProxyPort: k.EgressProxyPort,
			Enforced:  k.EgressEnforced,
		}
	}
	if cfg.EnableCluster {
		// The fence: only where another worker can be handed a sandbox.
		// Single-node pods get no lease, so they never end for want of one.
		dc.Lease = cluster.OwnershipLease(cfg)
		dc.LeaseEnd = svc.PodLeaseEnd
	}
	d, err := newKubepodFn(dc, client, logger)
	if err != nil {
		return nil, err
	}
	svc.SetKubepodRuntime(d)
	svc.SetEventsSource(d)
	if cfg.EnableCluster {
		onReadFn(svc, d.RenewNow)
	}
	go d.RunWatch(ctx)
	go d.RunLease(ctx)
	sweepEvery := parkedSweepEvery
	if wireKubepodWarmPool(ctx, cfg, logger, d, svc, admitter) != nil {
		sweepEvery = cfg.Kubepod.Pool.RefillInterval
	}
	go d.RunParkedSweep(ctx, sweepEvery)
	logger.Info("pod mode: each sandbox is a Kubernetes pod",
		"namespace", k.Namespace, "worker", cfg.NodeID, "runtime_classes", k.RuntimeClasses, "lease", dc.Lease, "egress_gateway", k.EgressService, "zone", dc.Zone,
		"toolbox_image", k.ToolboxImage)
	if k.ToolboxImage != k.ToolboxImageConfigured {
		// An in-place upgrade changed this worker's image but not its env:
		// new sandbox pods follow the worker's version.
		logger.Info("pod mode: new sandbox pods get this worker's version of toolboxd",
			"configured", k.ToolboxImageConfigured, "toolbox_image", k.ToolboxImage)
	}
	return d, nil
}

// kubepodTolerations is the sandbox pods' tolerations as the driver writes
// them.
func kubepodTolerations(in []config.KubepodToleration) []kubepod.Toleration {
	if len(in) == 0 {
		return nil
	}
	out := make([]kubepod.Toleration, len(in))
	for i, t := range in {
		out[i] = kubepod.Toleration(t)
	}
	return out
}
