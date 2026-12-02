package kubepod

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
)

// Pod mode's egress (plans/security-gaps-m1-m4.md §6.3). A sandbox pod has no
// firewall of its own. The sandbox namespace's NetworkPolicy lets it reach
// only the egress gateway, and the pod is pointed at the gateway: toolboxd
// sets HTTP_PROXY and HTTPS_PROXY from SB_POD_EGRESS_PROXY, and the pod's
// only DNS server is the gateway's filtering DNS. The gateway knows the pod
// by its address, which sandboxd attaches with the sandbox's policy before
// toolboxd starts the sandbox's command (sbruntime.AddressGate). Traffic that
// ignores the proxy reaches nothing.
//
// Neither setting is secret (plan D8): the pod spec names the gateway's
// address, never a credential.

// EgressConfig is where sandbox pods' egress goes.
type EgressConfig struct {
	// Addr returns the gateway's address: its Service's cluster IP, the
	// pod's proxy and its DNS server. It is read at each create and start,
	// so a pod made after the Service moved finds it (GatewayAddr).
	Addr func(ctx context.Context) (netip.Addr, error)
	// ProxyPort is the Service's proxy port.
	ProxyPort int
	// Enforced says the sandbox namespace's NetworkPolicy lets sandbox
	// pods reach only the gateway (the operator states it; the worker has
	// no right to read NetworkPolicies). Only then do per-sandbox network
	// rules hold, and NetRulesEnabled is true.
	Enforced bool
}

// defaultEgressProxyPort is the gateway Service's proxy port by default.
const defaultEgressProxyPort = 3128

// checkEgress checks c and fills in its defaults.
func checkEgress(c *EgressConfig) error {
	if c == nil {
		return nil
	}
	if c.Addr == nil {
		return errors.New("kubepod: the egress gateway needs its address")
	}
	if c.ProxyPort == 0 {
		c.ProxyPort = defaultEgressProxyPort
	}
	if c.ProxyPort < 1 || c.ProxyPort > 65535 {
		return fmt.Errorf("kubepod: egress proxy port %d is out of range", c.ProxyPort)
	}
	return nil
}

// applyEgress points p at the egress gateway: the proxy setting toolboxd
// reads, and the gateway as the pod's only DNS server. A pod with nowhere
// to send its traffic is not made: an error.
func (d *Driver) applyEgress(ctx context.Context, p *Pod) error {
	e := d.cfg.Egress
	if e == nil {
		return nil
	}
	gw, err := e.Addr(ctx)
	if err == nil && !gw.Is4() {
		err = fmt.Errorf("%q is not an IPv4 address", gw)
	}
	if err != nil {
		return fmt.Errorf("kubepod: the egress gateway's address: %w", err)
	}
	proxy := "http://" + net.JoinHostPort(gw.String(), strconv.Itoa(e.ProxyPort))
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name == sandboxContainer {
			p.Spec.Containers[i].Env = append(p.Spec.Containers[i].Env, EnvVar{Name: podtrust.EgressProxyEnv, Value: proxy})
		}
	}
	// The cluster's DNS would answer any name, the cluster's own Services
	// among them, and carry data out in the names asked for. The gateway's
	// answers only what the sandbox's policy allows.
	p.Spec.DNSPolicy = "None"
	p.Spec.DNSConfig = &PodDNSConfig{Nameservers: []string{gw.String()}}
	return nil
}

// gatewayLookupTimeout bounds one lookup of the gateway Service's name.
const gatewayLookupTimeout = 2 * time.Second

// GatewayAddr returns an EgressConfig.Addr for host: an IPv4 address,
// used as it is, or the gateway Service's DNS name, looked up through the
// worker's own resolver (the cluster's DNS) at each call. A lookup is a
// cached answer in the cluster's DNS, small next to a pod's start; and a
// Service made again at a new address is followed. While a lookup fails,
// the last address that worked is used. lookup nil is the system
// resolver's IPv4 lookup.
func GatewayAddr(host string, lookup func(ctx context.Context, host string) ([]netip.Addr, error)) func(context.Context) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if a, err := netip.ParseAddr(host); err == nil {
		return func(context.Context) (netip.Addr, error) { return a, nil }
	}
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	var mu sync.Mutex
	var last netip.Addr
	return func(ctx context.Context) (netip.Addr, error) {
		lctx, cancel := context.WithTimeout(ctx, gatewayLookupTimeout)
		addrs, err := lookup(lctx, host)
		cancel()
		var got netip.Addr
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() {
				got = a
				break
			}
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case got.IsValid():
			last = got
			return got, nil
		case last.IsValid():
			return last, nil
		case err == nil:
			err = errors.New("no IPv4 address")
		}
		return netip.Addr{}, fmt.Errorf("look up %s: %w", host, err)
	}
}

// podIP is a pod's address, "" before it has one.
func podIP(p *Pod) string {
	if p == nil || p.Status == nil {
		return ""
	}
	return p.Status.PodIP
}
