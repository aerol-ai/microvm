package controller

import (
	"fmt"
	"strings"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

// The join listener's PROXY header modes (SB_CLUSTER_JOIN_PROXY_HEADER).
const (
	joinProxyHeaderRequired = joinproxy.HeaderRequired
	joinProxyHeaderOptional = joinproxy.HeaderOptional
)

// checkJoinSettings names what is wrong with a control-only cell's join
// settings (orchestrator.controlOnly.join, #2785), or "". Each range goes
// through sandboxd's own parser (pkg/joinproxy): a server refuses a bad
// one at start and would crash-loop, so the operator refuses it first
// and restarts nothing. The CRD's pattern refuses most at admission; this
// also holds an object written before it, and what the pattern cannot
// tell (an IPv4-mapped range).
func checkJoinSettings(j *v1.ControlOnlyJoinSpec) string {
	if j == nil {
		return ""
	}
	switch j.ProxyHeader {
	case "", joinProxyHeaderRequired, joinProxyHeaderOptional:
	default:
		return fmt.Sprintf("orchestrator.controlOnly.join.proxyHeader %q is not required or optional", j.ProxyHeader)
	}
	for i, s := range j.TrustedProxies {
		// One entry at a time, so a list inside one entry is refused too.
		p, err := joinproxy.ParseTrusted(s)
		if err == nil && len(p) != 1 {
			err = fmt.Errorf("%q is not one address or CIDR range", s)
		}
		if err != nil {
			return fmt.Sprintf("orchestrator.controlOnly.join.trustedProxies[%d]: %s", i, strings.TrimPrefix(err.Error(), "SB_CLUSTER_JOIN_TRUSTED_PROXIES: "))
		}
	}
	return ""
}
