package toolboxwire

import (
	"net/http"
	"strings"
)

// StripBearerSubprotocol drops a caller's credential from a WebSocket
// handshake's Sec-WebSocket-Protocol before a hop sends the request on.
// Browsers cannot set Authorization on a WebSocket, so a client sends
// "sandbox.bearer, <token>" there, and the API reads the token
// (pkg/api/apihttp BearerToken). Only the marker is offered again, so the
// upgrade still negotiates: every server end of these streams offers
// BearerSubprotocol alone. A header without the marker follows no
// convention this code knows, so it is dropped whole rather than passed on
// with a credential in it.
//
// The toolbox proxy uses it so a caller's PAT never reaches code in a
// sandbox; a cluster forward that drops the caller's credential uses it
// for the same header (internal/cluster stampCaller).
func StripBearerSubprotocol(h http.Header) {
	const key = "Sec-WebSocket-Protocol"
	vals := h.Values(key)
	if len(vals) == 0 {
		return
	}
	hasMarker := false
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) == BearerSubprotocol {
				hasMarker = true
			}
		}
	}
	h.Del(key)
	if hasMarker {
		h.Set(key, BearerSubprotocol)
	}
}
