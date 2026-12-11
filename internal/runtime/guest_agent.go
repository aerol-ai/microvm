package runtime

import "context"

// GuestAgent is how a runtime reaches a running sandbox's own agent
// (toolboxd) over its API: the sandbox's address and its toolbox token.
//
// The service puts it on the context of a Firecracker sandbox's Stop
// (Service.stopSandboxLocked). The Firecracker driver uses it for one
// thing: a guest that cannot freeze its disk, and whose agent is too old
// to sync the disk by itself, gets `sync` over the agent's exec API before
// the pause (internal/runtime/firecracker guest_sync.go). The token lives
// in this context for that one call; nothing writes it down. A stop
// without it (a rollback stop after a failed start) skips that sync.
type GuestAgent struct {
	Address string
	// Token is never marshalled or printed: see String and GoString.
	Token string `json:"-"`
}

// String names the address only, so a GuestAgent that reaches a log line
// or an error never carries the token.
func (a GuestAgent) String() string {
	return "guest agent at " + a.Address
}

// GoString is String: %#v would otherwise print every field, the token
// too.
func (a GuestAgent) GoString() string { return a.String() }

type guestAgentKey struct{}

// WithGuestAgent carries a on ctx for a runtime Stop.
func WithGuestAgent(ctx context.Context, a GuestAgent) context.Context {
	return context.WithValue(ctx, guestAgentKey{}, a)
}

// GuestAgentFrom is the agent WithGuestAgent put on ctx; the zero value
// without one.
func GuestAgentFrom(ctx context.Context) GuestAgent {
	a, _ := ctx.Value(guestAgentKey{}).(GuestAgent)
	return a
}
