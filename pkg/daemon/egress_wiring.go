package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	goruntime "runtime"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// egressSuperviseInterval is how quickly a node whose gateway came back
// re-syncs and re-advertises egress_gateway_ready to placement.
const egressSuperviseInterval = 5 * time.Second

// bridgeSource is the docker side of bridge discovery (*docker.Client).
type bridgeSource interface {
	SandboxBridge(ctx context.Context) (docker.SandboxNetwork, error)
}

// dockerBridgeSource is the Docker client as a bridgeSource, or a nil
// interface on a host without Docker (C2), so its users go straight to the
// containerd bridge instead of asking Docker first and logging the failure.
// (A nil *docker.Client in the interface would not compare equal to nil.)
func dockerBridgeSource(cfg config.Config, c *docker.Client) bridgeSource {
	if c == nil || cfg.DockerDisabled {
		return nil
	}
	return c
}

// wireEgressGateway connects sandboxd to the egress-gateway process when
// hostname filtering is on (plans/egress-domain-filtering.md D9). sandboxd
// discovers the sandbox bridges (docker network, aerolvm0) and hands them to
// the gateway, which has no docker socket access (S5). The first connect is
// supervised (SuperviseEgressGateway, started for every worker by
// wireEgressProfiles): retried every few seconds while down, and lazily on
// the first gateway-mode create.
//
// In privilege mode split (helper set) the self-test's probe network and
// the executable lookups go through the root helper (split_egress.go), and
// the forwarding sysctls are the helper's (EnsureHostNetwork).
func wireEgressGateway(ctx context.Context, cfg config.Config, svc *service.Service, dockerNet bridgeSource, logger *slog.Logger, helper egressHelper) {
	if cfg.PodMode() {
		wirePodEgressGateway(cfg, svc, logger)
		return
	}
	if !cfg.EgressFQDNEnabled || goruntime.GOOS != "linux" || !cfg.IsWorker() {
		return
	}
	if cfg.ContainerPrivileged {
		logger.Warn("egress gateway disabled: privileged sandboxes can bypass it (CEO D18); hostname policies get 501")
		return
	}
	bridges := func(ctx context.Context) []egress.Bridge {
		var out []egress.Bridge
		if dockerNet != nil {
			if sn, err := dockerNet.SandboxBridge(ctx); err == nil && sn.Gateway.Is4() {
				out = append(out, egress.Bridge{Name: sn.Name, GatewayIP: sn.Gateway, Subnet: sn.Subnet})
			} else if err != nil {
				logger.Warn("egress: docker bridge discovery failed", "error", err)
			}
		}
		if cfg.ContainerEngine == models.ContainerEngineContainerd {
			subnet := containerdBridgeSubnet(cfg)
			if gw, ok := firstHost(subnet); ok {
				out = append(out, egress.Bridge{Name: "aerolvm0", GatewayIP: gw, Subnet: netip.MustParsePrefix(subnet).Masked()})
			}
		}
		return out
	}
	// Bridged sandbox-to-sandbox traffic must pass the netfilter hooks for
	// the redirect to see it (CEO D18); the self-test then confirms it.
	if helper == nil {
		if err := ensureForwardingSysctls(); err != nil {
			logger.Warn("egress: bridge netfilter not enabled; the gateway self-test will fail", "error", err)
		}
	}
	svc.SetEgressGateway(egress.NewClient(cfg.EgressGatewaySocket), bridges)
	if err := startEgressProcid(ctx, cfg, svc, logger, helper); err != nil {
		logger.Warn("egress: executable lookups unavailable; per-binary rule flows are refused", "error", err)
	}
	if helper != nil {
		svc.SetEgressSelfTest(helperProbeNet{h: helper})
	} else {
		svc.SetEgressSelfTest(egress.NewProbeNet())
	}
}

// wirePodEgressGateway connects sandboxd to the egress gateway of a pod-mode
// worker (plans/security-gaps-m1-m4.md §6.3): the egress container beside
// it in the worker pod, running with no kernel table
// (SB_EGRESS_GATEWAY_MODE=explicit). There are no bridges to hand it (each
// sandbox is a pod, attached by its own address), no host sysctls to set,
// no executable lookups (it cannot see a pod's processes) and no redirect
// to self-test. Without SB_KUBEPOD_EGRESS_SERVICE there is no gateway, and
// nothing is wired: every network rule is then refused.
func wirePodEgressGateway(cfg config.Config, svc *service.Service, logger *slog.Logger) {
	if !cfg.PodEgress() {
		logger.Warn("pod mode without an egress gateway (SB_KUBEPOD_EGRESS_SERVICE): sandbox pods use the cluster's network as it is, and network rules get 501")
		return
	}
	svc.SetEgressGateway(egress.NewClient(cfg.EgressGatewaySocket), nil)
	logger.Info("pod mode: sandbox egress goes through the egress gateway",
		"gateway", cfg.Kubepod.EgressService, "proxy_port", cfg.Kubepod.EgressProxyPort, "enforced", cfg.Kubepod.EgressEnforced)
}

// wireEgressProfiles starts the re-apply pass for named egress profiles
// (D21) on every node that owns sandboxes: profiles apply to every runtime,
// with or without the gateway. Each node re-applies its own sandboxes.
func wireEgressProfiles(ctx context.Context, cfg config.Config, svc *service.Service) {
	if !cfg.IsWorker() {
		return
	}
	go svc.SuperviseEgressProfiles(ctx)
	// Every worker, gateway or not: it also retries stored policies that
	// failed to apply, which WASM and isolate need on a node without the
	// gateway (PR #622 review 2 finding 10). Its gateway work runs only when
	// the gateway is wired.
	go svc.SuperviseEgressGateway(ctx, egressSuperviseInterval)
}

// firstHost returns the first host address of a subnet, the CNI bridge's
// gateway.
func firstHost(subnet string) (netip.Addr, bool) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() {
		return netip.Addr{}, false
	}
	return p.Masked().Addr().Next(), true
}
