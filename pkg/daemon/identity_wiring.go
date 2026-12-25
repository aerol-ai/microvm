package daemon

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// identityRecorder is the service's identity_config writer
// (Service.RecordIdentityConfig); an interface so the wiring test can watch
// what it is handed.
type identityRecorder interface {
	RecordIdentityConfig(identity.Summary) bool
}

// approvedIdentitySource is the service's side of a split cell's approved
// identity files (service approved_identity.go).
type approvedIdentitySource interface {
	TakesApprovedIdentityFiles() bool
	UseApprovedIdentityFiles(context.Context, service.ApprovedIdentitySink) bool
}

// approvedOnlyAuthenticator is the OIDC verifier on a split cell's data
// node with no SB_IDENTITY_FILE. While it waits for its first answer a
// JWT gets 503, as on any node with no file in force; once the answer is
// that the customer approved no file, sign-in through an identity
// provider is off as in tokens-only mode, so a JWT is not this link's.
type approvedOnlyAuthenticator struct {
	w *identity.Watcher
	v *identity.Verifier
}

func (a approvedOnlyAuthenticator) Authenticate(r *http.Request, bearer string) (controlplane.Access, bool, error) {
	if !a.w.Waiting() && a.w.Current() == nil {
		return controlplane.Access{}, false, nil
	}
	return a.v.Authenticate(r, bearer)
}

// tokenAuthenticator is the avm_ token check the chain runs first (§5.2).
// A worker's or gateway's copy of the token list can run one poll behind
// the peer that forwarded a call, so a miss on a peer's forward catches up
// once before it is refused (#2025); nothing else ever polls. A function
// of its own so a test pins the catch-up: without it, #2025 comes back.
func tokenAuthenticator(lookup identity.TokenLookup, logger *slog.Logger) *identity.TokenAuthenticator {
	return identity.NewTokenAuthenticator(lookup, logger).CatchUpOnForward(api.PeerForwarded)
}

// wireIdentityFile loads the identity file (SB_IDENTITY_FILE,
// plans/identity-and-access.md §5.5) and returns the API options that put
// the OIDC verifier in the authenticator chain and its issuers in the
// sign-in discovery document. Identity off, or on without a file (tokens-
// only mode), wires nothing: no watcher, no fetches, no OIDC.
//
// A split cell's gateway or worker is the exception (#2168): it uses only
// a file the customer approved, which the service brings, so its watcher
// runs with or without a file and holds until the first answer.
//
// Nothing here blocks boot. A missing or invalid file at boot leaves OIDC
// at 503 until the poll or a SIGHUP loads a good one; an unreachable
// provider leaves its tokens at 503 until a key fetch succeeds. The PAT and
// avm_ tokens work throughout, since neither reads the file or the network.
func wireIdentityFile(ctx context.Context, cfg config.Config, rec identityRecorder, logger *slog.Logger) []api.ServerOption {
	src, _ := rec.(approvedIdentitySource)
	approved := cfg.IdentityEnabled && src != nil && src.TakesApprovedIdentityFiles()
	if !cfg.IdentityEnabled || (cfg.IdentityFile == "" && !approved) {
		return nil
	}
	w := identity.NewWatcher(cfg.IdentityFile, logger)
	if approved {
		// A split cell's gateway or worker: nothing is in force until its
		// source first answers (service approved_identity.go). Before the
		// API serves, so no request sees the Helm file unchecked.
		w.Hold()
	}
	if err := w.BootError(); err != nil {
		logger.Error("identity file invalid; sign-in through an identity provider gets 503 until it is fixed (the operator token and API tokens still work)",
			"path", cfg.IdentityFile, "error", err)
	}
	v := identity.NewVerifier(w.Current, identity.VerifierOptions{Logger: logger})
	// Every reload refetches the issuers' keys, so a SIGHUP is enough to
	// stop trusting a key the provider withdrew. Registered before the poll
	// and the SIGHUP handler start, so no reload can miss it. An approved
	// version, and the end of the wait, run it too.
	w.OnReload(v.RefetchKeys)
	if approved {
		src.UseApprovedIdentityFiles(ctx, w)
	}
	var auth api.Authenticator = v
	if cfg.IdentityFile == "" {
		auth = approvedOnlyAuthenticator{w: w, v: v}
	}
	go w.Run(ctx, identity.FilePollInterval)
	go reloadIdentityOnSIGHUP(ctx, w, logger)
	// Keys at start, through the lazy-bootstrap latch: off the boot path,
	// and a request that arrives first joins the same fetch.
	go v.Bootstrap(ctx)
	go v.Run(ctx, 0)
	go identity.RecordChanges(ctx, w, rec.RecordIdentityConfig, identity.FilePollInterval)
	return []api.ServerOption{
		api.WithCredentialAuthenticator(controlplane.PrincipalOIDC, auth),
		api.WithAuthDiscovery(func() []identitywire.DiscoveryIssuer {
			if c := w.Current(); c != nil {
				return c.DiscoveryIssuers()
			}
			return nil
		}),
		// OAuth for remote MCP (§5.14): the RFC 9728 metadata and the /mcp
		// 401 challenge follow the file in force. Only used with
		// SB_MCP_ENABLED as well.
		api.WithMCPResource(func() api.MCPResource { return mcpResource(w.Current()) }),
	}
}

// mcpResource is the /mcp OAuth resource a loaded identity file names, or
// none while no good file has loaded.
func mcpResource(c *identity.Config) api.MCPResource {
	if c == nil {
		return api.MCPResource{}
	}
	return api.MCPResource{
		Resource:             c.MCPResource,
		AuthorizationServers: c.MCPAuthorizationServers(),
		Scopes:               c.MCPScopes,
	}
}

// reloadIdentityOnSIGHUP reloads the identity file on SIGHUP, so an
// emergency deny_subjects entry applies at once instead of within a poll,
// and the reload hook refetches every issuer's keys.
// signal.Notify fans SIGHUP out to every channel registered for it, so this
// and the egress operator file's reload both run.
func reloadIdentityOnSIGHUP(ctx context.Context, w *identity.Watcher, logger *slog.Logger) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			if err := w.Reload(); err != nil {
				logger.Warn("identity file reload failed; keeping the last good file", "error", err)
			}
		}
	}
}
