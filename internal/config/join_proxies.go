package config

import (
	"net/netip"

	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

// The join listener's PROXY header modes (SB_CLUSTER_JOIN_PROXY_HEADER).
// The rules live in pkg/joinproxy, which the Kubernetes operator shares,
// so it refuses exactly what a server refuses here at start.
const (
	// JoinProxyHeaderRequired: a trusted proxy's connection must start
	// with a header, or is refused. The default.
	JoinProxyHeaderRequired = joinproxy.HeaderRequired
	// JoinProxyHeaderOptional: a trusted proxy may send one; without it,
	// the peer's own address is the source, as with no trusted proxy. For
	// the rollout only: set the ranges with optional, turn on the proxies'
	// header, then switch to required.
	JoinProxyHeaderOptional = joinproxy.HeaderOptional
)

// parseJoinProxyHeader reads SB_CLUSTER_JOIN_PROXY_HEADER: required (the
// default, also when empty) or optional.
func parseJoinProxyHeader(raw string) (string, error) { return joinproxy.ParseHeader(raw) }

// parseJoinTrustedProxies reads SB_CLUSTER_JOIN_TRUSTED_PROXIES (#2785)
// with joinproxy.ParseTrusted: ranges or single addresses, masked; never
// a range of every address, an IPv4-mapped one, or IPv4 wider than /16 or
// IPv6 wider than /48. Empty means none.
func parseJoinTrustedProxies(raw string) ([]netip.Prefix, error) { return joinproxy.ParseTrusted(raw) }
