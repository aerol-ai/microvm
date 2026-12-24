package caddy

import (
	"context"
	"fmt"
)

// MissingEdgeConfig names the parts of what sandboxd installs in Caddy at
// boot that Caddy no longer has: the layer4 app and its tls-mux listener
// when layer4 is true, and each route in staticIDs (by @id). Empty when all
// are there. It only reads, so the edge audit can run it every minute and
// write nothing while the edge is whole (issue #1967).
//
// A Caddy that restarts on its own (a crash, an OOM kill, systemctl restart
// caddy) starts from its base Caddyfile, without any of these: the base
// file never has them, so a missing one means Caddy lost what sandboxd put
// there.
//
// tls-mux is read from the layer4 app's own body, not with a GET of its
// path: Caddy answers 200 null for a missing last key, but 400 (invalid
// traversal) for a path under a missing one, so after a restart a GET of
// /config/apps/layer4/servers/tls-mux is an error, not "missing". The audit
// read it that way in the kind lab and never repaired the edge.
func (c *Client) MissingEdgeConfig(ctx context.Context, layer4 bool, staticIDs []string) ([]string, error) {
	if !c.enabled {
		return nil, nil
	}
	var missing []string
	if layer4 {
		app, ok, err := c.getConfigMap(ctx, "/config/apps/layer4")
		if err != nil {
			return nil, fmt.Errorf("edge audit: %w", err)
		}
		if !ok {
			missing = append(missing, "layer4")
		}
		if c.l4TLSListen != "" {
			servers, _ := app["servers"].(map[string]any)
			if mux, _ := servers[tlsMuxServerID].(map[string]any); mux == nil {
				missing = append(missing, "layer4 "+tlsMuxServerID)
			}
		}
	}
	for _, id := range staticIDs {
		ok, err := c.pathExists(ctx, "/id/"+id)
		if err != nil {
			return nil, fmt.Errorf("edge audit: %w", err)
		}
		if !ok {
			missing = append(missing, id)
		}
	}
	return missing, nil
}
