// Package agentmcp is the AerolVM MCP tool registry (plans/mcp-server-and-
// agent-cli.md §5.3). `aerolvm mcp` serves it over stdio, and sandboxd's
// remote /mcp endpoint serves the same registry over Streamable HTTP, so a
// tool behaves the same wherever the model reaches it. Every tool runs
// through internal/agenttools, which the CLI shares.
package agentmcp

import (
	"flag"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Toolsets. Every extra tool costs the model selection accuracy and
// context, so only core is on by default.
const (
	ToolsetCore    = "core"
	ToolsetFiles   = "files"
	ToolsetProcess = "process"
)

var knownToolsets = []string{ToolsetCore, ToolsetFiles, ToolsetProcess}

// MCPRuntimes is the runtime enum sandbox_create offers. Isolate is left
// out: it has no shell or filesystem, so none of the other tools would work
// on it (eng review D11). Kata is reserved and rejected at create.
var MCPRuntimes = []string{
	models.RuntimeDocker,
	models.RuntimeGvisor,
	models.RuntimeFirecracker,
	models.RuntimeFirecrackerNitro,
	models.RuntimeWasm,
}

// Defaults for sandboxes the MCP server creates (eng review D7).
const (
	DefaultStopIfIdle    = 30 * time.Minute
	DefaultDestroyIfIdle = 24 * time.Hour
	DefaultMaxCreates    = 5
)

// Options configure one MCP server. The stdio flags (`aerolvm mcp --...`)
// and the remote endpoint's URL query parameters both fill an Options and
// call Validate, so the two front ends can't drift apart on names or rules
// (eng re-review, required by CEO review CF1). Option names below are the
// query-parameter spelling; the flags use dashes for underscores.
type Options struct {
	// Sandbox pins the server to one sandbox (name or ID): the sandbox
	// argument disappears from every tool and the fleet tools
	// (sandbox_create/list/destroy) are not registered.
	Sandbox string
	// CreateIfMissing creates the pinned sandbox, by name, on the first tool
	// call that needs it (never at startup), and recreates it if it later
	// disappears.
	CreateIfMissing bool
	Image           string
	Runtime         string
	// AllowHosts limits the created sandbox's outbound traffic to these
	// hosts, *.domain wildcards, host:port pairs and CIDRs, so the model
	// can't reach anything else (plans/egress-domain-filtering.md P2-3).
	AllowHosts []string
	// Toolsets lists the enabled toolsets; empty means core.
	Toolsets []string
	// ReadOnly registers only tools that change nothing.
	ReadOnly bool
	// Ephemeral destroys the pinned sandbox on clean shutdown (stdio only;
	// best effort, the lifecycle timers are the guarantee).
	Ephemeral bool
	// Keep turns off the idle stop/destroy defaults on created sandboxes.
	Keep bool
	// StopIfIdle and DestroyIfIdle, when set, replace the defaults, and
	// zero turns that timer off (`--stop-if-idle 0`). Nil keeps the
	// default, which Keep turns off. A value set here is always sent as
	// set: only a default is ever left out (lifecycle).
	StopIfIdle    *time.Duration
	DestroyIfIdle *time.Duration
	// RoleTag and AWSRoleARN are the cloud identity of the confidential
	// sandboxes sandbox_create makes: a role tag on the team's identity
	// allow list, and the AWS role the guest assumes. A confidential
	// sandbox on a node with the customer's KMS key needs both. They come
	// from the user's settings when the server starts (stdio flags, or
	// agenttools.RoleTagVar and AWSRoleARNVar), never from a tool call:
	// which role a sandbox runs as is the user's choice, not the model's.
	// Ordinary sandboxes get no identity: none needs one. The remote
	// endpoint takes neither.
	RoleTag    string
	AWSRoleARN string
	// MaxCreates caps successful creates per process in unpinned mode (CEO
	// review C4). Zero means unlimited; parsers default it to
	// DefaultMaxCreates.
	MaxCreates int
	// MaxOutputBytes bounds exec output per stream; zero means 16 KiB.
	MaxOutputBytes int
	// Remote marks the sandboxd /mcp endpoint: pinned only, buffered exec,
	// and a notice on every lazy create (CEO review CF2, eng re-review RR2).
	Remote bool
}

// OptionError names the option a validation failure is about, so the
// remote endpoint can answer 400 naming the parameter and the CLI can name
// the flag.
type OptionError struct {
	Param   string
	Message string
}

func (e *OptionError) Error() string { return e.Param + ": " + e.Message }

// Flag is the stdio flag spelling of the parameter.
func (e *OptionError) Flag() string { return "--" + strings.ReplaceAll(e.Param, "_", "-") }

func optErr(param, format string, args ...any) *OptionError {
	return &OptionError{Param: param, Message: fmt.Sprintf(format, args...)}
}

// Validate checks the options and normalises them in place.
func (o *Options) Validate() error {
	o.Sandbox = strings.TrimSpace(o.Sandbox)
	o.Image = strings.TrimSpace(o.Image)
	o.Runtime = strings.TrimSpace(o.Runtime)
	o.RoleTag = strings.TrimSpace(o.RoleTag)
	o.AWSRoleARN = strings.TrimSpace(o.AWSRoleARN)
	toolsets, err := normaliseToolsets(o.Toolsets)
	if err != nil {
		return err
	}
	o.Toolsets = toolsets
	if o.Remote && o.Sandbox == "" {
		return optErr("sandbox", "remote MCP requires ?sandbox=<name>")
	}
	if o.CreateIfMissing {
		if o.Sandbox == "" {
			return optErr("create_if_missing", "needs a sandbox name to create")
		}
		if err := models.ValidateSandboxName(o.Sandbox); err != nil {
			return optErr("sandbox", "%v", err)
		}
	}
	if (o.Image != "" || o.Runtime != "") && !o.CreateIfMissing && o.Sandbox != "" {
		param := "image"
		if o.Image == "" {
			param = "runtime"
		}
		return optErr(param, "only applies with create_if_missing")
	}
	if len(o.AllowHosts) > 0 && !o.CreateIfMissing {
		// Only the pinned create applies it: an unpinned server would
		// otherwise look fenced while every sandbox_create stays open.
		return optErr("allow_host", "only applies with create_if_missing")
	}
	if o.Runtime != "" && !contains(MCPRuntimes, o.Runtime) {
		return optErr("runtime", "must be one of %s", strings.Join(MCPRuntimes, ", "))
	}
	if o.Ephemeral && o.Sandbox == "" {
		return optErr("ephemeral", "needs a pinned sandbox")
	}
	if o.Ephemeral && o.Remote {
		return optErr("ephemeral", "is not available on the remote endpoint")
	}
	if o.MaxCreates < 0 {
		return optErr("max_creates", "must be 0 (unlimited) or more")
	}
	if o.MaxOutputBytes < 0 {
		return optErr("max_output_bytes", "must be positive")
	}
	for _, timer := range []struct {
		param string
		d     *time.Duration
	}{{"stop_if_idle", o.StopIfIdle}, {"destroy_if_idle", o.DestroyIfIdle}} {
		switch {
		case timer.d == nil:
		case *timer.d < 0:
			return optErr(timer.param, "must be 0 (off) or more")
		case *timer.d > models.MaxLifecycleDuration:
			return optErr(timer.param, "at most %s", models.MaxLifecycleDuration)
		}
	}
	switch {
	case o.Remote && (o.RoleTag != "" || o.AWSRoleARN != ""):
		return optErr("role_tag", "is not available on the remote endpoint")
	case o.RoleTag == "" && o.AWSRoleARN != "":
		return optErr("aws_role_arn", "needs role_tag too: the server takes an AWS role only with a role tag on your team's identity allow list")
	case o.RoleTag != "" && o.AWSRoleARN == "":
		return optErr("role_tag", "needs aws_role_arn too: a confidential sandbox's identity is an AWS role")
	}
	return nil
}

// RemoteParams are the options the remote endpoint takes as URL query
// parameters (CEO review CF1). The token stays in the Authorization header;
// stdio-only options (ephemeral, max_creates, ...) are not accepted there.
var RemoteParams = []string{"sandbox", "create_if_missing", "image", "runtime", "allow_host", "toolsets", "read_only"}

// BindFlags registers the stdio flags on fs (query names with dashes) and
// returns a parser that validates them. It and ParseQuery are the only two
// ways to build Options, and both end in Validate.
func BindFlags(fs *flag.FlagSet) func() (Options, error) {
	var (
		opts     Options
		toolsets string
	)
	fs.StringVar(&opts.Sandbox, "sandbox", "", "")
	fs.BoolVar(&opts.CreateIfMissing, "create-if-missing", false, "")
	fs.StringVar(&opts.Image, "image", "", "")
	fs.StringVar(&opts.Runtime, "runtime", "", "")
	fs.Var((*agenttools.HostList)(&opts.AllowHosts), "allow-host", "")
	fs.StringVar(&toolsets, "toolsets", ToolsetCore, "")
	fs.BoolVar(&opts.ReadOnly, "read-only", false, "")
	fs.BoolVar(&opts.Ephemeral, "ephemeral", false, "")
	fs.BoolVar(&opts.Keep, "keep", false, "")
	stopIdle := fs.Duration("stop-if-idle", DefaultStopIfIdle, "")
	destroyIdle := fs.Duration("destroy-if-idle", DefaultDestroyIfIdle, "")
	fs.StringVar(&opts.RoleTag, "role-tag", "", "")
	fs.StringVar(&opts.AWSRoleARN, "aws-role-arn", "", "")
	fs.IntVar(&opts.MaxCreates, "max-creates", DefaultMaxCreates, "")
	fs.IntVar(&opts.MaxOutputBytes, "max-output-bytes", 0, "")
	return func() (Options, error) {
		o := opts
		o.Toolsets = ParseToolsets(toolsets)
		// Only a timer given on the command line is set, so
		// `--stop-if-idle 0` means off, not the default.
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "stop-if-idle":
				o.StopIfIdle = new(*stopIdle)
			case "destroy-if-idle":
				o.DestroyIfIdle = new(*destroyIdle)
			}
		})
		return o, o.Validate()
	}
}

// ParseQuery builds Options for the remote endpoint from URL query
// parameters, parsed on every request (the endpoint is stateless). An
// unknown or stdio-only parameter is refused by name, so a typo such as
// create-if-missing fails loudly instead of being ignored.
func ParseQuery(q url.Values) (Options, error) {
	opts := Options{Remote: true}
	for key, values := range q {
		if !slices.Contains(RemoteParams, key) {
			return Options{}, optErr(key, "unknown parameter (remote MCP takes %s)", strings.Join(RemoteParams, ", "))
		}
		if len(values) != 1 {
			return Options{}, optErr(key, "give it once")
		}
		value := values[0]
		switch key {
		case "sandbox":
			opts.Sandbox = value
		case "image":
			opts.Image = value
		case "runtime":
			opts.Runtime = value
		case "allow_host":
			_ = (*agenttools.HostList)(&opts.AllowHosts).Set(value)
		case "toolsets":
			opts.Toolsets = ParseToolsets(value)
		case "create_if_missing", "read_only":
			b, err := strconv.ParseBool(value)
			if err != nil {
				return Options{}, optErr(key, "must be true or false, got %q", value)
			}
			if key == "create_if_missing" {
				opts.CreateIfMissing = b
			} else {
				opts.ReadOnly = b
			}
		}
	}
	return opts, opts.Validate()
}

// ParseToolsets splits a comma-separated toolset list ("core,files", "all").
func ParseToolsets(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func normaliseToolsets(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{ToolsetCore}, nil
	}
	set := map[string]bool{}
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		switch {
		case t == "":
		case t == "all":
			for _, k := range knownToolsets {
				set[k] = true
			}
		case contains(knownToolsets, t):
			set[t] = true
		default:
			return nil, optErr("toolsets", "unknown toolset %q (want %s or all)", t, strings.Join(knownToolsets, ", "))
		}
	}
	if len(set) == 0 {
		return []string{ToolsetCore}, nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (o *Options) hasToolset(name string) bool { return contains(o.Toolsets, name) }

func (o *Options) pinned() bool { return o.Sandbox != "" }

// lifecycle is the idle policy for one sandbox this server creates: the
// defaults (stop after 30 minutes idle, destroy after 24 hours), off with
// Keep, and any timer the user set (StopIfIdle, DestroyIfIdle), zero
// included, as set. destroyOverride is the tool call's
// destroy_if_idle_minutes. With stopAllowed false
// (agenttools.CreateSpec.StopTimersAllowed: a confidential create no node
// with stop timers would take) the default idle stop is left out, and
// only the default: a stop the user set is sent, and the server says why
// it refuses it.
func (o *Options) lifecycle(destroyOverride time.Duration, stopAllowed bool) *models.Lifecycle {
	stop, destroy := DefaultStopIfIdle, DefaultDestroyIfIdle
	if o.Keep {
		stop, destroy = 0, 0
	}
	if !stopAllowed {
		stop = 0
	}
	if o.StopIfIdle != nil {
		stop = *o.StopIfIdle
	}
	if o.DestroyIfIdle != nil {
		destroy = *o.DestroyIfIdle
	}
	if destroyOverride > 0 {
		destroy = destroyOverride
	}
	if stop == 0 && destroy == 0 {
		return nil
	}
	return &models.Lifecycle{StopIfIdleFor: stop, DestroyIfIdleFor: destroy}
}

// identity is the cloud identity this server gives a confidential
// create, or nil.
func (o *Options) identity() *models.IdentityRequest {
	if o.RoleTag == "" && o.AWSRoleARN == "" {
		return nil
	}
	return &models.IdentityRequest{RoleTag: o.RoleTag, AWSRoleARN: o.AWSRoleARN}
}

func contains(list []string, s string) bool { return slices.Contains(list, s) }
