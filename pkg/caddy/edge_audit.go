package caddy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
//
// That body holds every tls-mux route and every tcp-port server, so it
// grows with the sandboxes. With a TLS listen address the healthy case is
// read first with one small GET (tlsMuxListening); only another answer
// reads the layer4 app, which after a restart is small or gone (#2014).
func (c *Client) MissingEdgeConfig(ctx context.Context, layer4 bool, staticIDs []string) ([]string, error) {
	if !c.enabled {
		return nil, nil
	}
	var missing []string
	whole := false
	if layer4 && c.l4TLSListen != "" {
		var err error
		if whole, err = c.tlsMuxListening(ctx); err != nil {
			return nil, fmt.Errorf("edge audit: %w", err)
		}
	}
	if layer4 && !whole {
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

// tlsMuxListenPath is tls-mux's listen addresses: a few bytes, however many
// routes the layer4 app holds. A body past tlsMuxListenMax does not decode,
// and the caller then reads the layer4 app.
const (
	tlsMuxListenPath = "/config/apps/layer4/servers/" + tlsMuxServerID + "/listen"
	tlsMuxListenMax  = 4 << 10
)

// tlsMuxListening reports whether Caddy has tls-mux with its listen
// addresses, which means the layer4 app and tls-mux are both there. false
// says only "not proved": Caddy answers 400 for a path under a missing key
// (layer4, its servers or tls-mux gone) and 200 null for a tls-mux with no
// listen key, and the caller then reads the layer4 app as before. A Caddy
// that does not answer, or answers 5xx, is an error.
func (c *Client) tlsMuxListening(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+tlsMuxListenPath, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return false, fmt.Errorf("get %s: %w", tlsMuxListenPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusInternalServerError {
		return false, fmt.Errorf("get %s failed: %d", tlsMuxListenPath, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	var listen []any
	if err := json.NewDecoder(io.LimitReader(resp.Body, tlsMuxListenMax)).Decode(&listen); err != nil {
		return false, nil
	}
	return len(listen) > 0, nil
}
