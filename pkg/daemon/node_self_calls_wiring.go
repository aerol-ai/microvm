package daemon

import (
	"log/slog"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// applyNodeSelfCalls sets SB_NODE_SELF_CALLS on the API (#2015) and gives
// it the daemon's logger for its lines. Observe lets through a node's call
// to a customer route no node calls as itself, so the boot says so: it is
// a fix-forward tool for a node release that needs a call the list lacks,
// and the gauge aerolvm_api_node_self_calls_observe stays 1 while it is on.
func applyNodeSelfCalls(cfg config.Config, logger *slog.Logger) {
	observe := cfg.NodeSelfCalls == config.NodeSelfCallsObserve
	apihttp.SetNodeSelfCalls(observe, logger)
	if observe && logger != nil {
		logger.Warn("SB_NODE_SELF_CALLS=observe: a node's call to a customer route that no node calls as itself is logged and let through, not refused; "+
			"set it back to enforce once the node release that needed it is fixed",
			"runbook", "setup/runbooks/node-self-calls.md")
	}
}
