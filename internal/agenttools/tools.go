// Package agenttools is the operation layer the aerolvm CLI and the aerolvm
// MCP server share (plans/mcp-server-and-agent-cli.md §5.1). It holds the
// behaviour that has to be identical in both front ends: how a "<id-or-name>"
// reference resolves, idempotent create, output bounds, and error codes.
//
// It talks to sandboxd only through the Go SDK (sdk/go/pkg/microvm) and
// imports nothing from the server tree, so the CLI stays a small static
// binary. Each front end keeps its own surface on top: the CLI has
// positional args, stdin and live output; MCP has JSON schemas and bounded
// results.
package agenttools

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// Source records which front end created a sandbox.
type Source string

const (
	SourceCLI Source = "cli"
	SourceMCP Source = "mcp"
)

// CreatedByTag is added to every sandbox the CLI or MCP server creates
// (CEO review C6) so agent usage and cleanup are visible with the existing
// tag filters. A value the caller sets explicitly wins.
const CreatedByTag = "aerolvm.created_by"

// Config builds a Tools.
type Config struct {
	// APIURL and Token default to SB_API_URL and SB_PAT_TOKEN, the same
	// variables every SDK reads.
	APIURL string
	Token  string
	// Team is sent as X-AerolVM-Team on every request and WebSocket
	// handshake (the Go SDK's MicroVMConfig.Team). Empty falls back to
	// SB_TEAM, as for every SDK.
	Team   string
	Source Source
	// HTTPClient overrides the transport: the --debug logger, the remote
	// MCP endpoint's in-process transport, and tests.
	HTTPClient *http.Client
	// Warn receives non-fatal notices, such as an existing sandbox whose
	// image differs from a create request. Nil discards them.
	Warn func(string)
	// EnvKey is the public half of the customer's env key (DER, PEM, or
	// the base64 text `aws kms get-public-key` prints): a confidential
	// create's env is sealed to it on this machine (microvm.SealEnv).
	//
	// Only the front end sets it, from the user's own settings, never
	// from a request or a tool call: the SDK checks it against the key
	// the server names, and that check is worth nothing if whoever asks
	// for the create can also choose the key. Unlike APIURL and Token it
	// has no environment fallback here: sandboxd, which builds Tools for
	// its remote MCP endpoint, has an env key setting of its own.
	EnvKey []byte
}

// Tools runs agent operations against one sandboxd.
type Tools struct {
	client  *microvm.Client
	apiURL  string
	source  Source
	warn    func(string)
	newName func() (string, error)
	envKey  []byte
	// serverSide marks Tools that run on a server (ServerSide): a
	// confidential create's env is refused there.
	serverSide bool
}

// New connects to sandboxd. Nothing is sent until the first operation.
func New(cfg Config) (*Tools, error) {
	client, err := microvm.NewClientWithConfig(&sdktypes.MicroVMConfig{
		APIUrl:     cfg.APIURL,
		PATToken:   cfg.Token,
		Team:       cfg.Team,
		HTTPClient: cfg.HTTPClient,
	})
	if err != nil {
		return nil, &Error{Code: CodeUnauthorized, Message: "no API token: set SB_PAT_TOKEN", cause: err}
	}
	source := cfg.Source
	if source == "" {
		source = SourceCLI
	}
	warn := cfg.Warn
	if warn == nil {
		warn = func(string) {}
	}
	return &Tools{client: client, apiURL: strings.TrimSpace(cfg.APIURL), source: source, warn: warn, newName: autoName,
		envKey: bytes.Clone(cfg.EnvKey)}, nil
}

// ServerSide returns a copy of t for a front end that runs on a server
// rather than on the user's machine: sandboxd's remote /mcp endpoint
// (agentmcp.New calls it for Options.Remote). Its creates refuse env for a
// confidential sandbox. Env in a tool call has already reached the server
// in the clear by then, so sealing it there would hide the leak, not
// prevent it: only a client on the user's machine (an SDK, the CLI, the
// local `aerolvm mcp`) may seal. The copy drops the env key too, so
// nothing on a server ever seals.
func (t *Tools) ServerSide() *Tools {
	cp := *t
	cp.serverSide, cp.envKey = true, nil
	return &cp
}

// Client is the underlying SDK client, for operations agenttools doesn't
// wrap (start/stop, snapshots, health).
func (t *Tools) Client() *microvm.Client { return t.client }

// Source reports which front end this Tools creates sandboxes for.
func (t *Tools) Source() Source { return t.source }
