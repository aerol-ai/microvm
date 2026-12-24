package nodeupgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// FeatureCaddyAdminSocket is listed in `sandboxd version -o json`'s
// features by every build that reaches Caddy's admin API on a unix socket
// (SB_CADDY_ADMIN_URL=unix:///...). A build without it reaches a TCP
// address only: given a socket URL it starts, cannot reach Caddy, and
// writes no route.
const FeatureCaddyAdminSocket = "caddy-admin-socket"

// Caddy's admin API on TCP, as install.sh writes it for a node that is not
// on the socket (CADDY_ADMIN_TCP, CADDY_ADMIN_TCP_URL). Every build reaches
// it.
const (
	caddyAdminTCPListen = "localhost:2019"
	caddyAdminTCPURL    = "http://127.0.0.1:2019"
	defaultCaddyfile    = "/etc/caddy/Caddyfile"
)

// State.CaddyAdmin: whether this op moves Caddy's admin API from its socket
// back to TCP before it starts the sandboxd it installs.
const (
	caddyAdminToTCP  = "to-tcp" // planned
	caddyAdminMoving = "moving" // started: recovery finishes it
	caddyAdminMoved  = "moved"
)

var (
	// The Caddyfile's admin global option naming a unix socket, as
	// install.sh writes it: "\tadmin unix//run/aerolvm-caddy/admin.sock|0220".
	caddyfileAdminSocketRe = regexp.MustCompile(`(?m)^([ \t]*)admin[ \t]+unix/[^\s{]*`)
	// An env file's SB_CADDY_ADMIN_URL naming a unix socket, quoted or not.
	envAdminSocketRe = regexp.MustCompile(`(?m)^[ \t]*SB_CADDY_ADMIN_URL[ \t]*=[ \t]*["']?unix:.*$`)
)

// adminSocketOf is the socket a SB_CADDY_ADMIN_URL value names, or "" for
// any other address. sandboxd itself refuses a socket URL that is not an
// absolute, clean path (config.CaddyAdminSocket), so the upgrader needs no
// stricter check to know the node is on a socket.
func adminSocketOf(url string) string {
	p, ok := strings.CutPrefix(strings.TrimSpace(url), "unix://")
	if !ok || !filepath.IsAbs(p) {
		return ""
	}
	return filepath.Clean(p)
}

// planCaddyAdmin decides whether the op moves Caddy's admin API back to TCP
// before it starts the sandboxd it installs. install.sh moves a node to the
// socket only once the sandboxd there reaches it, but a rollback (or an op
// to any build without FeatureCaddyAdminSocket) puts back one that does
// not: it would start, reach no Caddy and write no route. Every build
// reaches TCP, so a revert never undoes the move: the sandboxd it puts back
// reaches both.
func (u *Upgrader) planCaddyAdmin(st *State, features []string) {
	if u.Paths.CaddyAdminSocket == "" || slices.Contains(features, FeatureCaddyAdminSocket) {
		return
	}
	st.CaddyAdmin = caddyAdminToTCP
	u.logf("%s reaches Caddy's admin API on TCP only: before it starts, the admin API moves from %s to %s",
		st.Version, u.Paths.CaddyAdminSocket, caddyAdminTCPListen)
}

// moveCaddyAdminToTCP points the Caddyfile and sandboxd's env files at the
// TCP address, then moves the running Caddy there. Files first: a Caddy
// that starts from then on reads the TCP address, so a restart is the
// fallback when the move itself fails. The running Caddy changes only
// admin.listen, through its socket, and keeps every route sandboxd wrote,
// so no public URL misses (caddymod TestAdminListenMoveKeepsRoutes); it
// answers before it closes the socket, and removes the socket file. Each
// step is safe to run again: recovery runs this on an op left at "moving".
func (u *Upgrader) moveCaddyAdminToTCP(ctx context.Context, st *State) error {
	if st.CaddyAdmin != caddyAdminMoving {
		st.CaddyAdmin = caddyAdminMoving
		if err := u.save(st); err != nil {
			return err
		}
	}
	u.at("caddy-admin-moving")
	if err := rewriteFileKeepingAttrs(u.Paths.Caddyfile, func(b []byte) []byte {
		return caddyfileAdminSocketRe.ReplaceAll(b, []byte("${1}admin "+caddyAdminTCPListen))
	}); err != nil {
		return fmt.Errorf("point %s at %s: %w", u.Paths.Caddyfile, caddyAdminTCPListen, err)
	}
	for _, env := range NodeEnvFiles(u.Paths.EnvFile) {
		if err := rewriteFileKeepingAttrs(env, func(b []byte) []byte {
			return envAdminSocketRe.ReplaceAll(b, []byte("SB_CADDY_ADMIN_URL="+caddyAdminTCPURL))
		}); err != nil {
			return fmt.Errorf("point %s at %s: %w", env, caddyAdminTCPURL, err)
		}
	}
	if u.Host.UnitActive(ctx, caddyUnit) {
		listen := u.CaddyAdminListen
		if listen == nil {
			listen = postCaddyAdminListen
		}
		if err := listen(ctx, u.Paths.CaddyAdminSocket, caddyAdminTCPListen); err != nil {
			u.logf("warning: could not move Caddy's admin API through %s (%v); restarting Caddy onto %s, and sandboxd's start writes its routes back",
				u.Paths.CaddyAdminSocket, err, u.Paths.Caddyfile)
			if err := u.Host.RestartUnit(ctx, caddyUnit); err != nil {
				return fmt.Errorf("restart caddy onto %s: %w", caddyAdminTCPListen, err)
			}
		}
	}
	st.CaddyAdmin = caddyAdminMoved
	u.logf("moved Caddy's admin API from %s to %s", u.Paths.CaddyAdminSocket, caddyAdminTCPListen)
	return u.save(st)
}

// postCaddyAdminListen sets a running Caddy's admin.listen to listen,
// through the admin socket: POST /config/admin/listen with the address as
// a JSON string. Caddy skips its Host check on a socket.
func postCaddyAdminListen(ctx context.Context, socket, listen string) error {
	body, _ := json.Marshal(listen) // a string always encodes
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/config/admin/listen", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("POST /config/admin/listen: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// rewriteFileKeepingAttrs replaces path's content with edit(content) in one
// rename, keeping its owner and mode (attrsFromInfo): sandboxd.env holds
// the PAT and is root's alone. The new file is made as the swap makes its
// own (createNew), so nothing else can open it before it is root's. A file
// that is not there, or that edit leaves as it was, is not written.
func rewriteFileKeepingAttrs(path string, edit func([]byte) []byte) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	out := edit(raw)
	if bytes.Equal(out, raw) {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp := path + ".aerolvm-new"
	if err := createNew(bytes.NewReader(out), tmp, attrsFromInfo(fi)); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}
