package config

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// maxUnixSocketPath is the longest socket path Linux can dial: sun_path
// holds 108 bytes, one of them the terminating NUL. A longer path fails
// only at the first admin call, so Load refuses it up front.
const maxUnixSocketPath = 107

// CaddyAdminSocket returns the unix socket SB_CADDY_ADMIN_URL names
// ("unix:///run/caddy/admin.sock"), or "" when it names an HTTP address.
//
// WHY a socket: Caddy's admin API can rewrite every route on the node. On a
// socket only the users the file mode and the folder let in can reach it;
// on a TCP port every local process can, whatever user it runs as. Caddy
// skips its Host check on a socket (the file permissions stand in for it),
// so the client may send any Host.
//
// Only an absolute, clean path is taken, with nothing else in the URL: a
// relative path would depend on sandboxd's working folder, and a host
// ("unix://run/...") is almost always a missing slash.
func CaddyAdminSocket(adminURL string) (string, error) {
	raw := strings.TrimSpace(adminURL)
	scheme, _, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, "unix") {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("SB_CADDY_ADMIN_URL: %w", err)
	}
	p := u.Path
	switch {
	case u.Opaque != "" || u.Host != "" || u.User != nil:
		return "", fmt.Errorf("SB_CADDY_ADMIN_URL must be unix:///absolute/path.sock (three slashes), got %q", adminURL)
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return "", fmt.Errorf("SB_CADDY_ADMIN_URL takes no query or fragment on a socket, got %q", adminURL)
	case !path.IsAbs(p) || path.Clean(p) != p || strings.HasSuffix(p, "/"):
		return "", fmt.Errorf("SB_CADDY_ADMIN_URL socket must be an absolute, clean file path, got %q", p)
	case len(p) > maxUnixSocketPath:
		return "", fmt.Errorf("SB_CADDY_ADMIN_URL socket path is %d bytes; a unix socket path can be at most %d", len(p), maxUnixSocketPath)
	}
	return p, nil
}
