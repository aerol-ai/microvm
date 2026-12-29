package config

import (
	"fmt"
	"strings"
)

// What the API does with a node's call to a customer route that no node
// calls as itself (pkg/api/apihttp node_self_calls.go, #2015), and with a
// node's forward of its own tool's call that no such forward may make
// (node_forwards.go and internal/cluster local_tool_forwards.go, #2406).
const (
	// NodeSelfCallsEnforce refuses it with a 403. The default.
	NodeSelfCallsEnforce = "enforce"
	// NodeSelfCallsObserve counts and logs it and lets it through: a
	// fix-forward tool for a node release that makes a call the list
	// lacks, turned off again once that release is fixed. The daemon
	// warns at boot and publishes a gauge while it is on.
	NodeSelfCallsObserve = "observe"
)

// loadNodeSelfCallsConfig reads SB_NODE_SELF_CALLS. Any other word stops
// the boot: a typo must not leave a node in a mode nobody chose.
func (cfg *Config) loadNodeSelfCallsConfig() error {
	cfg.NodeSelfCalls = strings.ToLower(strings.TrimSpace(getEnv("SB_NODE_SELF_CALLS", NodeSelfCallsEnforce)))
	switch cfg.NodeSelfCalls {
	case NodeSelfCallsEnforce, NodeSelfCallsObserve:
		return nil
	}
	return fmt.Errorf("SB_NODE_SELF_CALLS must be %q or %q, got %q", NodeSelfCallsEnforce, NodeSelfCallsObserve, cfg.NodeSelfCalls)
}
