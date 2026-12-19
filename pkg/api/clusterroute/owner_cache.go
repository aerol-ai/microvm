package clusterroute

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"maps"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// The two halves of the "not here" answer: sendRerouteable is the edge,
// which forwards a call it can send again and catches the target's "not
// here"; writeNotOwner is the target's answer. serveFromOwnerCache routes
// from an owner-cache entry (internal/cluster/owner_cache.go), and Wrap's
// lookup path uses the same pair (forward.go).

// maxReplayBody is the largest request body the edge holds so it can send a
// call a second time after a "not here". A call with a bigger or unsized body
// (a file upload) skips the cache and goes out once from a lookup, streamed
// as before. Most routed calls (reads, exec, sessions) send no body or a
// small JSON one.
const maxReplayBody = 64 << 10

// lookupRouteHintPrefix starts the token of a forward the edge routed from a
// lookup it had just made, not from its cache (rand.Text is upper-case
// base32, so the two cannot be confused). The target needs to tell them
// apart: its lease may vouch for a fresh lookup with a reading as old as the
// lease, but for a cache entry, up to 30 s old, only with one under 2 s
// (service.OwnerLeaseCheck), and it turns down an older epoch (I2) only for
// a cache entry. A target on an older build reads any token as a cache
// entry: during a rollout it looks up a little more often, and a call it
// turns down is routed again from the leader.
const lookupRouteHintPrefix = "lookup-"

func newLookupRouteHint() string { return lookupRouteHintPrefix + rand.Text() }

func routeHintFromLookup(token string) bool {
	return strings.HasPrefix(token, lookupRouteHintPrefix)
}

// cacheResult is what serveFromOwnerCache did with a call.
type cacheResult int

const (
	// cacheMiss: no usable entry, or a body too big to hold. r is untouched;
	// route it from a lookup.
	cacheMiss cacheResult = iota
	// cacheServed: a response has been written.
	cacheServed
	// cacheTurnedDown: the entry's node said "not here". Nothing was
	// written and r's body is rewound; route it again from the leader.
	cacheTurnedDown
)

// serveFromOwnerCache forwards r to the owner its cache entry names.
func serveFromOwnerCache(c cluster.Client, cache *cluster.OwnerCache, id string, w http.ResponseWriter, r *http.Request, write ErrorWriter) cacheResult {
	route, ok := cache.Get(id)
	if ok {
		// The entry may skip the tenant check only when it carries the
		// tenant and the tenant is the caller's. A foreign sandbox goes down
		// the lookup path, which answers it the way it answers an unknown id.
		if caller := strings.TrimSpace(service.OwnerRefForCreate(r.Context())); caller != "" && (!route.HasOwnerRef || route.OwnerRef != caller) {
			ok = false
		}
		// An entry for a node deleted since it was written is never used:
		// nothing there can serve the call (abandoned.go).
		if ok && cluster.NodeDeleted(c, route.Endpoint.NodeID) {
			cache.Forget(id)
			ok = false
		}
	}
	if !ok {
		cluster.RecordOwnerCacheMiss()
		return cacheMiss
	}
	body, ok, err := replayBody(r)
	if err != nil {
		write(w, http.StatusBadRequest, "read request body: "+err.Error())
		return cacheServed
	}
	if !ok {
		cluster.RecordOwnerCacheMiss()
		return cacheMiss
	}
	cluster.RecordOwnerCacheHit()
	ctx := cluster.ContextWithOwnerEpoch(r.Context(), route.Epoch)
	caught, status := sendRerouteable(ctx, c, route.Endpoint, w, r, rand.Text(), body)
	if !caught {
		switch status {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			// The target could not be reached or could not answer. Pass the
			// answer on (a retry could run the call twice) and look the
			// sandbox up next time.
			cache.Forget(id)
		}
		return cacheServed
	}
	cache.Forget(id)
	cluster.RecordOwnerCacheRetry()
	r.Body = body()
	return cacheTurnedDown
}

// sendRerouteable forwards r to target with token as its route hint, under
// ctx (r's context plus what the forward carries), on its own copy of the
// client's headers and of the body body returns, so a second send starts
// from exactly the request the client sent. It reports caught when the
// target answered "not here" with this token: the target ran nothing, the
// headers the attempt left are undone, the audit mark that a peer records
// the call is cleared, and nothing reached w. Otherwise the target's answer
// went to w as it came, and status is its final status.
func sendRerouteable(ctx context.Context, c cluster.Client, target cluster.Endpoint, w http.ResponseWriter, r *http.Request, token string, body func() io.ReadCloser) (caught bool, status int) {
	catcher := &notOwnerCatcher{w: w, token: token, before: w.Header().Clone()}
	attempt := r.WithContext(cluster.ContextWithRouteHint(ctx, token))
	attempt.Header = r.Header.Clone()
	attempt.Body = body()
	c.ForwardHTTP(target, catcher, attempt)
	if !catcher.caught {
		return false, catcher.status
	}
	h := w.Header()
	clear(h)
	maps.Copy(h, catcher.before)
	auditlog.ClearForwarded(r.Context())
	return true, 0
}

// writeNotOwner answers a forward that carries a route-hint token and that
// this node will not serve: 421 with the token in cluster.HeaderNotOwner.
func writeNotOwner(w http.ResponseWriter, r *http.Request, token string, write ErrorWriter) {
	cluster.RecordOwnerCacheNotOwner()
	// This node runs nothing; the edge routes the call again and the node
	// that answers it writes the one audit record.
	auditlog.MarkForwarded(r.Context())
	w.Header().Set(cluster.HeaderNotOwner, token)
	write(w, http.StatusMisdirectedRequest, "cluster: this node does not own the sandbox; route it again")
}

// replayBody reads r's body into memory so it can be sent twice. ok is false
// when the body is unsized or bigger than maxReplayBody; r is untouched then.
func replayBody(r *http.Request) (next func() io.ReadCloser, ok bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return func() io.ReadCloser { return http.NoBody }, true, nil
	}
	if r.ContentLength < 0 || r.ContentLength > maxReplayBody {
		return nil, false, nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		return nil, false, err
	}
	return func() io.ReadCloser { return io.NopCloser(bytes.NewReader(buf)) }, true, nil
}

// notOwnerCatcher is the ResponseWriter of a forward the edge can send again
// (sendRerouteable: routed from the owner cache, or from a lookup). It passes
// the target's answer through unchanged, except a 421 whose
// cluster.HeaderNotOwner is this request's token: that one it swallows so
// the edge can route the call again. Nothing reaches the caller before the
// status line, so a swallowed answer leaves only headers, which
// sendRerouteable restores from before.
type notOwnerCatcher struct {
	w      http.ResponseWriter
	token  string
	before http.Header
	status int // final status passed through; 0 = none yet
	caught bool
}

func (c *notOwnerCatcher) Header() http.Header { return c.w.Header() }

func (c *notOwnerCatcher) WriteHeader(code int) {
	if c.caught {
		return
	}
	h := c.w.Header()
	if c.status == 0 && code == http.StatusMisdirectedRequest && h.Get(cluster.HeaderNotOwner) == c.token {
		c.caught = true
		return
	}
	// Cluster-private: never shown to a caller, whoever set it.
	h.Del(cluster.HeaderNotOwner)
	if code >= http.StatusOK && c.status == 0 {
		c.status = code
	}
	c.w.WriteHeader(code)
}

func (c *notOwnerCatcher) Write(b []byte) (int, error) {
	if c.status == 0 && !c.caught {
		c.WriteHeader(http.StatusOK)
	}
	if c.caught {
		return len(b), nil
	}
	return c.w.Write(b)
}

// FlushError keeps a streamed answer (exec output, logs) streaming.
func (c *notOwnerCatcher) FlushError() error {
	if c.caught {
		return nil
	}
	return http.NewResponseController(c.w).Flush()
}

// Unwrap lets the reverse proxy hijack the connection for a WebSocket upgrade
// (a 101 is never a "not here").
func (c *notOwnerCatcher) Unwrap() http.ResponseWriter { return c.w }
