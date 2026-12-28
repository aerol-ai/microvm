package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

func runCreate(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("create")
	var (
		name, image, runtime string
		cpu                  float64
		memoryMB             int
		stopIdle, destroy    time.Duration
		blockNetwork         bool
	)
	env, tags := kvList{}, kvList{}
	var allowHosts agenttools.HostList
	var conf confidentialFlag
	var roleTag, awsRoleARN string
	sealed := &sealedEnv{getenv: a.getenv}
	fs.Var(&conf, "confidential", "")
	fs.Var(sealed, "sealed-env", "")
	envKeyFile := bindEnvKeyFile(fs)
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&image, "image", "", "")
	fs.StringVar(&runtime, "runtime", "", "")
	fs.Float64Var(&cpu, "cpu", 0, "")
	fs.IntVar(&memoryMB, "memory-mb", 0, "")
	fs.Var(env, "env", "")
	fs.Var(tags, "tag", "")
	fs.DurationVar(&stopIdle, "stop-if-idle", 0, "")
	fs.DurationVar(&destroy, "destroy-if-idle", 0, "")
	fs.BoolVar(&blockNetwork, "block-network", false, "")
	fs.Var(&allowHosts, "allow-host", "")
	fs.StringVar(&roleTag, "role-tag", "", "")
	fs.StringVar(&awsRoleARN, "aws-role-arn", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "create", err)
	}
	if len(pos) > 0 {
		switch {
		case conf.on && slices.Contains(agenttools.ConfidentialProfiles, pos[0]):
			// --confidential is a bool flag, so a space ends it.
			return a.usageError(c, "create", "unexpected argument %q (write --confidential=%s)", pos[0], pos[0])
		case conf.on || sealed.count > 0 || strings.Contains(pos[0], "="):
			// It may be a secret: a value meant for --sealed-env
			// ("--sealed-env K v"), or K=V typed without its flag.
			// Pointed to by position only.
			return a.usageError(c, "create", "unexpected argument (the first one that is not a flag; not shown, since it may hold a secret): use --name for the name, and --sealed-env K or K=V for env")
		}
		return a.usageError(c, "create", "unexpected argument %q (use --name)", pos[0])
	}
	if blockNetwork && len(allowHosts) > 0 {
		return a.usageError(c, "create", "--block-network and --allow-host can't be combined")
	}
	if code, refused := a.checkConfidentialFlags(c, conf, sealed, env); refused {
		return code
	}
	roleTag, awsRoleARN = strings.TrimSpace(roleTag), strings.TrimSpace(awsRoleARN)
	if awsRoleARN != "" && roleTag == "" {
		return a.usageError(c, "create", "--aws-role-arn needs --role-tag: the server takes an AWS role only with a role tag on your team's identity allow list")
	}
	if k, ok := findKind(name); ok {
		// Still created: the name is valid. But `get <name>` now lists a kind.
		a.note("aerolvm: warning: %q is also a kind, so `aerolvm get %s` lists %s; reach this sandbox with `aerolvm get sb %s`",
			name, name, k.plural, name)
	}
	spec := agenttools.CreateSpec{
		Name: name, Image: image, Runtime: runtime, CPU: cpu, MemoryMB: memoryMB,
		Env: env.orNil(), Tags: tags.orNil(), BlockNetwork: blockNetwork, AllowOut: allowHosts,
	}
	if stopIdle > 0 || destroy > 0 {
		spec.Lifecycle = &models.Lifecycle{StopIfIdleFor: stopIdle, DestroyIfIdleFor: destroy}
	}
	if spec.Confidential = conf.spec(); spec.Confidential != nil {
		spec.Env = sealed.orNil()
	}
	// Any create may carry an identity, as with the SDK's IdentityOptions;
	// a confidential one with a sealed env needs the AWS role
	// (agenttools refuses it without one, before any request).
	if roleTag != "" {
		spec.Identity = &models.IdentityRequest{RoleTag: roleTag, AWSRoleARN: awsRoleARN}
	}
	// The key is read only for a sealed env, so a stale
	// AEROLVM_ENV_KEY_FILE breaks no other create.
	var envKey []byte
	if len(spec.Env) > 0 && spec.Confidential != nil {
		if envKey, err = a.envKey(*envKeyFile); err != nil {
			return a.fail(c, err, exitError)
		}
		if envKey == nil {
			return a.usageError(c, "create", "--sealed-env needs your env key's public half: pass --env-key-file or set %s", agenttools.EnvKeyFileVar)
		}
	}
	conn, err := a.resolve(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	cfg := a.toolsConfig(c, conn)
	cfg.EnvKey = envKey
	tools, err := a.newTools(cfg)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	res, err := tools.GetOrCreate(ctx, spec)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if res.SealedEnvNotApplied {
		// Said in both output modes: created=false alone is easy to read
		// as "the env took".
		a.note("aerolvm: warning: --sealed-env was not applied: sandbox %s already existed and keeps the env it was made with (destroy it and create it again to change its env)", res.Sandbox.Name)
	}
	if c.json {
		fields := map[string]any{"created": res.Created}
		if spec.SealsEnv() {
			fields["sealed_env_applied"] = !res.SealedEnvNotApplied
		}
		a.printJSON(withFields(res.Sandbox.Sandbox, fields))
		return exitOK
	}
	what, detail := "sandbox", ""
	if cs := res.Sandbox.Confidential; cs != nil {
		what, detail = "confidential sandbox", ": profile "+cs.Profile
		if cs.SealedEnv {
			detail += ", sealed env"
		}
	}
	if res.Created {
		a.note("created %s %s (%s)%s", what, res.Sandbox.Name, res.Sandbox.ID, detail)
	} else {
		a.note("using existing %s %s (%s)%s", what, res.Sandbox.Name, res.Sandbox.ID, detail)
	}
	fmt.Fprintln(a.stdout, res.Sandbox.ID)
	return exitOK
}

// checkConfidentialFlags refuses flag mixes that would send a secret in the
// clear or seal it for nothing, before any request. Plain --env with
// --confidential would reach the server in the clear (and get 409
// confidential_refused there); sealing needs the confidential field.
func (a *app) checkConfidentialFlags(c *commonFlags, conf confidentialFlag, sealed *sealedEnv, env kvList) (int, bool) {
	switch {
	case conf.problem != "":
		return a.usageError(c, "create", "%s", conf.problem), true
	case sealed.problem != "":
		return a.usageError(c, "create", "%s", sealed.problem), true
	case len(sealed.vars) > 0 && !conf.on:
		return a.usageError(c, "create", "--sealed-env needs --confidential: only a confidential sandbox opens a sealed env"), true
	case conf.on && len(env) > 0:
		return a.usageError(c, "create", "--env sends its values to the server in the clear, which a confidential sandbox refuses: use --sealed-env, which seals them on this machine"), true
	}
	return exitOK, false
}

// withFields renders v's JSON object with extra CLI fields added (§5.2
// rule 3: the wire type plus at most a few CLI fields).
func withFields(v any, extra map[string]any) map[string]any {
	raw, _ := json.Marshal(v)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	for k, val := range extra {
		out[k] = val
	}
	return out
}

func runList(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("list")
	tags := kvList{}
	var limit int
	var pageToken string
	fs.Var(tags, "tag", "")
	fs.IntVar(&limit, "limit", 0, "")
	fs.StringVar(&pageToken, "page-token", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "list", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "list", "unexpected argument %q", pos[0])
	}
	if limit < 0 {
		return a.usageError(c, "list", "--limit must be positive")
	}
	tools, err := a.tools(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	opts := []microvm.ListOption{microvm.WithTags(tags.orNil())}
	if limit > 0 {
		opts = append(opts, microvm.WithLimit(limit))
	}
	items, next, err := tools.Client().ListPage(ctx, pageToken, opts...)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	// A server without single-node paging returns every row; keep the page
	// the caller asked for.
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	if c.json {
		rows := make([]models.Sandbox, 0, len(items))
		for _, sb := range items {
			rows = append(rows, sb.Sandbox)
		}
		a.printJSON(map[string]any{"sandboxes": rows, "next_page_token": next})
		return exitOK
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tRUNTIME\tCREATED")
	for _, sb := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", sb.ID, dash(sb.Name), sb.Status, dash(sb.Runtime), sb.CreatedAt.UTC().Format(time.RFC3339))
	}
	_ = tw.Flush()
	if next != "" {
		a.note("more: aerolvm list --page-token %s", next)
	}
	return exitOK
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func runGet(ctx context.Context, a *app, args []string) int {
	c, call, pos, code := a.parseKindArgs("get", args)
	if code >= 0 {
		return code
	}
	// A kind first ("get nodes") lists that kind; any other word is a
	// sandbox, exactly as before kinds existed (get_compat_test.go).
	if code, ok := a.runKind(ctx, c, "get", call, pos); ok {
		return code
	}
	if call.output != "" {
		return a.usageError(c, "get", "-o is for kinds, as in `aerolvm get nodes -o wide`; for a sandbox use --json")
	}
	if call.selector != "" {
		return a.usageError(c, "get", "-l is for kinds: aerolvm get sandboxes -l app=web")
	}
	if len(pos) != 1 {
		return a.usageError(c, "get", "expected one sandbox")
	}
	tools, err := a.tools(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	sb, err := tools.Resolve(ctx, pos[0])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(sb.Sandbox)
		return exitOK
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "id\t%s\nname\t%s\nstatus\t%s\nruntime\t%s\nimage\t%s\ncreated\t%s\n",
		sb.ID, dash(sb.Name), sb.Status, dash(sb.Runtime), dash(sb.Image), sb.CreatedAt.UTC().Format(time.RFC3339))
	if sb.PublicURL != "" {
		fmt.Fprintf(tw, "url\t%s\n", sb.PublicURL)
	}
	_ = tw.Flush()
	return exitOK
}

func runStart(ctx context.Context, a *app, args []string) int {
	return a.eachSandbox(ctx, "start", args, func(ctx context.Context, tools *agenttools.Tools, sb *microvm.Sandbox) (any, error) {
		return tools.Client().Start(ctx, sb.ID)
	})
}

func runStop(ctx context.Context, a *app, args []string) int {
	return a.eachSandbox(ctx, "stop", args, func(ctx context.Context, tools *agenttools.Tools, sb *microvm.Sandbox) (any, error) {
		return tools.Client().Stop(ctx, sb.ID)
	})
}

// runDestroy treats a sandbox that is already gone as destroyed, so retries
// and cleanup scripts never fail on their own success (§5.2 rule 7).
func runDestroy(ctx context.Context, a *app, args []string) int {
	return a.eachSandbox(ctx, "destroy", args, destroySandbox)
}

// destroySandbox is destroy's step, shared with `delete sandbox`.
func destroySandbox(ctx context.Context, tools *agenttools.Tools, sb *microvm.Sandbox) (any, error) {
	if err := tools.Client().Destroy(ctx, sb.ID); err != nil && !agenttools.IsCode(err, agenttools.CodeNotFound) {
		return nil, err
	}
	return map[string]any{"id": sb.ID, "name": sb.Name, "destroyed": true}, nil
}

// eachSandbox runs op on every named sandbox, reporting each failure and
// carrying on, and exits 1 if any failed.
func (a *app) eachSandbox(ctx context.Context, verbName string, args []string, op func(context.Context, *agenttools.Tools, *microvm.Sandbox) (any, error)) int {
	fs, c := a.newFlagSet(verbName)
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, verbName, err)
	}
	if len(pos) == 0 {
		return a.usageError(c, verbName, "name at least one sandbox")
	}
	return a.sandboxEach(ctx, c, verbName == "destroy", pos, op, func(_ string, sb *microvm.Sandbox) {
		if sb != nil {
			fmt.Fprintln(a.stdout, sb.ID)
		}
	})
}

// sandboxEach runs op on every ref, reporting each failure and carrying on,
// and exits 1 if any failed. With gone, a ref that is already gone counts as
// done (destroy and delete). done prints a success line without --json; sb
// is nil for a ref that was already gone.
func (a *app) sandboxEach(ctx context.Context, c *commonFlags, gone bool, refs []string,
	op func(context.Context, *agenttools.Tools, *microvm.Sandbox) (any, error), done func(ref string, sb *microvm.Sandbox)) int {
	tools, err := a.tools(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	code := exitOK
	results := make([]any, 0, len(refs))
	for _, ref := range refs {
		sb, err := tools.Resolve(ctx, ref)
		if err != nil {
			if gone && agenttools.IsCode(err, agenttools.CodeNotFound) {
				a.note("%s: already gone", ref)
				results = append(results, map[string]any{"ref": ref, "destroyed": true, "already_gone": true})
				if !c.json && done != nil {
					done(ref, nil)
				}
				continue
			}
			code = a.fail(c, err, exitError)
			continue
		}
		out, err := op(ctx, tools, sb)
		if err != nil {
			code = a.fail(c, err, exitError)
			continue
		}
		results = append(results, out)
		if !c.json {
			done(ref, sb)
		}
	}
	if c.json {
		a.printJSON(jsonResults(results))
	}
	return code
}

// jsonResults prints one object for one sandbox and an array for several.
func jsonResults(results []any) any {
	for i, r := range results {
		if sb, ok := r.(*microvm.Sandbox); ok {
			results[i] = sb.Sandbox
		}
	}
	if len(results) == 1 {
		return results[0]
	}
	return results
}

func runExpose(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("expose")
	var tcp bool
	fs.BoolVar(&tcp, "tcp", false, "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "expose", err)
	}
	if len(pos) != 2 {
		return a.usageError(c, "expose", "expected <sandbox> <port>")
	}
	port, err := strconv.Atoi(pos[1])
	if err != nil || port <= 0 || port > 65535 {
		return a.usageError(c, "expose", "port must be 1-65535, got %q", pos[1])
	}
	tools, err := a.tools(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	sb, err := tools.Resolve(ctx, pos[0])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	var opts []microvm.ExposeOption
	if tcp {
		opts = append(opts, microvm.WithProtocol(sdktypes.ExposeProtocolTCP))
	}
	res, err := sb.ExposePort(ctx, port, opts...)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(res)
		return exitOK
	}
	if tcp && res.Host != "" {
		fmt.Fprintf(a.stdout, "%s:%d\n", res.Host, res.HostPort)
		return exitOK
	}
	if tcp && res.PublicURL == "" && res.HostPort > 0 {
		// An install that publishes no address for raw TCP (the Helm chart
		// with edge.exposeTCP, #2072): the port is on the pod's address.
		fmt.Fprintf(a.stdout, "%d\n", res.HostPort)
		fmt.Fprintf(a.stderr, "aerolvm: this install gives raw TCP ports no public address; from inside the cluster, connect to the pod's address on port %d\n", res.HostPort)
		return exitOK
	}
	fmt.Fprintln(a.stdout, res.PublicURL)
	return exitOK
}

func runSnapshot(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("snapshot")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "snapshot", err)
	}
	if len(pos) != 2 || strings.TrimSpace(pos[1]) == "" {
		return a.usageError(c, "snapshot", "expected <sandbox> <name>")
	}
	tools, err := a.tools(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	sb, err := tools.Resolve(ctx, pos[0])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	snap, err := tools.Client().CreateSnapshot(ctx, sb.ID, pos[1])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(snap)
		return exitOK
	}
	fmt.Fprintln(a.stdout, snap.Name)
	return exitOK
}

func runHealth(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("health")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "health", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "health", "unexpected argument %q", pos[0])
	}
	conn, err := a.resolve(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	tools, err := a.toolsFor(c, conn)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	health, err := tools.Client().Health(ctx)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	// /health answers without a token, so on its own it can't back the
	// "the token works" this verb promises.
	if err := verifyToken(ctx, tools, conn.apiURL); err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(health)
		return exitOK
	}
	fmt.Fprintf(a.stdout, "%s (sandboxd %s)\n", health.Status, health.Version)
	a.note("aerolvm: %s with the token from %s", conn.apiURL, conn.from)
	return exitOK
}

// runVersion prints the client's version, bare, and with --json
// {"version": ...}, exactly as it always has: scripts and the release check
// read it (plan D11 keeps every verb's output). The server's version is
// opt-in: --server prints kubectl's "Client Version / Server Version" lines
// and -o json prints {"client","server"}. Asked for and not reachable, the
// client's half still prints and the exit code is 1, as kubectl does.
func runVersion(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("version")
	var server bool
	var output string
	fs.BoolVar(&server, "server", false, "")
	fs.StringVar(&output, "o", "", "")
	fs.StringVar(&output, "output", "", "")
	if _, _, err := parseArgs(fs, args); err != nil {
		return a.flagError(c, "version", err)
	}
	if output != "" && output != "json" {
		return a.usageError(c, "version", "-o must be json, got %q", output)
	}
	if !server && output == "" {
		if c.json {
			a.printJSON(map[string]string{"version": versionString()})
			return exitOK
		}
		fmt.Fprintln(a.stdout, versionString())
		return exitOK
	}
	srv, _, err := a.serverVersion(ctx, c)
	if output == "json" || c.json {
		out := map[string]string{"client": versionString()}
		if err == nil {
			out["server"] = srv
		}
		a.printJSON(out)
	} else {
		fmt.Fprintf(a.stdout, "Client Version: %s\n", versionString())
		if err == nil {
			fmt.Fprintf(a.stdout, "Server Version: %s\n", dash(srv))
		}
	}
	if err != nil {
		return a.fail(c, err, exitError)
	}
	return exitOK
}
