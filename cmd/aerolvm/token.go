package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
)

// aerolvm token create|list|revoke manages scoped API tokens
// (plans/identity-and-access.md §5.4, §5.6). It calls /v1/tokens through
// callAPI, the same path as whoami. Admin only for create and revoke,
// auditor or admin for list; sandboxd decides.

// tokenRequestTimeout bounds one token call; a create is one Raft apply.
const tokenRequestTimeout = 30 * time.Second

// maxTokenResponseBytes bounds a /v1/tokens response the CLI reads.
const maxTokenResponseBytes = 16 << 20

func runToken(ctx context.Context, a *app, args []string) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "create":
		return runTokenCreate(ctx, a, args)
	case "list", "ls":
		return runTokenList(ctx, a, args)
	case "revoke", "rm":
		return runTokenRevoke(ctx, a, args)
	case "uncarry":
		return runTokenUncarry(ctx, a, args)
	case "":
		return a.usageError(nil, "token", "expected a subcommand: create, list, revoke or uncarry")
	}
	return a.usageError(nil, "token", "unknown subcommand %q: expected create, list, revoke or uncarry", sub)
}

func runTokenCreate(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("token create")
	var name, role, team, expiresIn string
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&role, "role", "", "")
	fs.StringVar(&team, "team", "", "")
	fs.StringVar(&expiresIn, "expires-in", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "token", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "token", "unexpected argument %q (use --name)", pos[0])
	}
	// Check what the server would refuse anyway, so a typo costs no round
	// trip and the message names the flag.
	switch {
	case !identitywire.ValidTokenName(name):
		return a.usageError(c, "token", "--name is required: 1 to 64 characters of A-Z, a-z, 0-9, '.', '_' and '-'")
	case !controlplane.Role(role).ValidTokenRole():
		return a.usageError(c, "token", "--role is required: viewer, runner, auditor, admin or enrollment")
	case team == "":
		return a.usageError(c, "token", "--team is required: a team name, or '*' for every team")
	case expiresIn == "":
		return a.usageError(c, "token", "--expires-in is required: every token expires (for example 90d)")
	}
	if _, err := identitywire.ParseTokenTTL(expiresIn); err != nil {
		return a.usageError(c, "token", "--expires-in must be a positive lifetime such as 90d or 720h")
	}
	var created models.CreatedAPIToken
	req := models.CreateAPITokenRequest{Name: name, Role: role, Team: team, ExpiresIn: expiresIn}
	if err := a.tokenAPI(ctx, c, http.MethodPost, "/v1/tokens", req, &created); err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(created)
		return exitOK
	}
	a.note("aerolvm: created token %s (%s, role %s on %s, expires %s).", created.ID, created.Name, created.Role,
		teamWords(created.Team), created.ExpiresAt.UTC().Format(time.RFC3339))
	a.note("aerolvm: this is the only time the token is shown; store it now.")
	fmt.Fprintln(a.stdout, created.Token)
	return exitOK
}

func runTokenList(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("token list")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "token", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "token", "unexpected argument %q", pos[0])
	}
	var list models.APITokenList
	if err := a.tokenAPI(ctx, c, http.MethodGet, "/v1/tokens", nil, &list); err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		if list.Tokens == nil {
			list.Tokens = []models.APIToken{}
		}
		a.printJSON(list)
		return exitOK
	}
	if len(list.Tokens) == 0 {
		a.note("aerolvm: no API tokens")
		return exitOK
	}
	a.printTokenTable(list.Tokens, false)
	return exitOK
}

// printTokenTable is `token list`'s table, which `get tokens` prints too;
// wide adds when each token was made.
func (a *app) printTokenTable(tokens []models.APIToken, wide bool) {
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	header := "ID\tNAME\tROLE\tTEAM\tEXPIRES\tCREATED BY"
	if wide {
		header += "\tCREATED"
	}
	fmt.Fprintln(tw, header)
	for _, t := range tokens {
		expires := t.ExpiresAt.UTC().Format("2006-01-02")
		if t.Expired {
			expires += " (expired)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s", t.ID, t.Name, t.Role, t.Team, expires, dash(t.CreatedBy))
		if wide {
			fmt.Fprintf(tw, "\t%s", t.CreatedAt.UTC().Format("2006-01-02"))
		}
		fmt.Fprintln(tw)
	}
	_ = tw.Flush()
}

func runTokenRevoke(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("token revoke")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "token", err)
	}
	if len(pos) != 1 {
		return a.usageError(c, "token", "expected one token id (tok_…)")
	}
	// A pasted token is accepted too: its id is the part before the secret.
	id, ok := identitywire.APITokenIDFrom(pos[0])
	if !ok {
		return a.usageError(c, "token", "%q is not a token id: an id looks like tok_ followed by 12 letters or digits", pos[0])
	}
	if err := a.tokenAPI(ctx, c, http.MethodDelete, "/v1/tokens/"+url.PathEscape(id), nil, nil); err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(map[string]string{"revoked": id})
		return exitOK
	}
	a.note("aerolvm: revoked %s; it no longer works anywhere once every node has synced (seconds)", id)
	return exitOK
}

// tokenUncarryResult is the answer of POST /v1/cluster/tokens/uncarry.
type tokenUncarryResult struct {
	GenerationID string   `json:"generation_id"`
	All          bool     `json:"all"`
	IDs          []string `json:"ids"`
}

// runTokenUncarry lifts tokens from the carry a restore left on every
// worker and gateway (plans/cell-generation-id.md, section 2.4): ids, or
// --all. A cluster admin call, which the SDKs do not wrap.
func runTokenUncarry(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("token uncarry")
	var all bool
	fs.BoolVar(&all, "all", false, "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "token", err)
	}
	switch {
	case all && len(pos) > 0:
		return a.usageError(c, "token", "name token ids or --all, not both")
	case !all && len(pos) == 0:
		return a.usageError(c, "token", "expected token ids (tok_…) or --all")
	}
	ids := make([]string, 0, len(pos))
	for _, p := range pos {
		id, ok := identitywire.APITokenIDFrom(p)
		if !ok {
			return a.usageError(c, "token", "%q is not a token id: an id looks like tok_ followed by 12 letters or digits", p)
		}
		ids = append(ids, id)
	}
	var out tokenUncarryResult
	body := map[string]any{"all": all}
	if len(ids) > 0 {
		body["ids"] = ids
	}
	if err := a.tokenAPI(ctx, c, http.MethodPost, "/v1/cluster/tokens/uncarry", body, &out); err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		if out.IDs == nil {
			out.IDs = []string{}
		}
		a.printJSON(out)
		return exitOK
	}
	what := strconv.Itoa(len(out.IDs)) + " token(s)"
	if out.All {
		what = "every token"
	}
	a.note("aerolvm: lifted %s from the carry of cell generation %s; nodes stop refusing them within seconds, if the restored list holds them", what, out.GenerationID)
	return exitOK
}

func teamWords(team string) string {
	if team == "*" {
		return "every team"
	}
	return "team " + team
}

// tokenAPI makes one /v1/tokens call with the CLI's connection.
func (a *app) tokenAPI(ctx context.Context, c *commonFlags, method, path string, in, out any) error {
	conn, err := a.resolve(ctx, c)
	if err != nil {
		return err
	}
	return a.callAPI(ctx, c, conn, method, path, in, out)
}

// apiRefusal is a non-2xx answer from sandboxd: the error the SDK would
// return, which agenttools classifies like any other, plus the body's
// identity fields (a 401's reason; the "no binding" 403's reason, issuer,
// name and groups).
type apiRefusal struct {
	*microvm.APIError
	body models.ErrorResponse
}

func (e *apiRefusal) Unwrap() error { return e.APIError }

// callAPI makes one identity call (/v1/whoami, /v1/tokens) directly rather
// than through the SDK's WhoAmI and Tokens: it keeps the refusal body's
// identity fields (the "no binding" 403's reason, issuer, name and groups;
// a 401's reason) and can ask whoami to explain itself, neither of which
// the SDK's surface carries. A refusal becomes the same error the SDK would
// return, so a.fail words it like every other verb's (including the "sign
// in again" hint on a 401).
func (a *app) callAPI(ctx context.Context, c *commonFlags, conn connection, method, path string, in, out any) error {
	resp, raw, err := a.apiRequest(ctx, c, conn, method, path, in)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return refusalFrom(resp, raw)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("sandboxd sent an unreadable response: %w", err)
	}
	return nil
}

// refusalFrom is a non-2xx answer as the error the SDK would return.
func refusalFrom(resp *http.Response, raw []byte) error {
	var e models.ErrorResponse
	_ = json.Unmarshal(raw, &e)
	msg := strings.TrimSpace(e.Error)
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	apiErr := &microvm.APIError{StatusCode: resp.StatusCode, Code: e.Code, Message: msg}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		apiErr.RetryAfter = time.Duration(s) * time.Second
	}
	if membershipPending(resp.StatusCode, raw) {
		// As main's PR #1074 answers it for forwarded writes: unavailable
		// for a moment, not a refusal of the caller.
		apiErr.StatusCode, apiErr.Code, apiErr.Message, apiErr.RetryAfter = http.StatusServiceUnavailable, "unavailable", membershipPendingMessage, time.Second
	}
	return &apiRefusal{APIError: apiErr, body: e}
}

// apiRequest sends one request with the connection's token and returns the
// answer whatever its status, with its body read (up to
// maxTokenResponseBytes) and closed. callAPI turns it into callAPI's
// errors; `support bundle` reads bodies that are not JSON (/v1/metrics)
// and the body of a 503 from /ready.
func (a *app) apiRequest(ctx context.Context, c *commonFlags, conn connection, method, path string, in any) (*http.Response, []byte, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, nil, err
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, tokenRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(conn.apiURL, "/")+path, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+conn.token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := a.apiHTTPClient(c, conn)
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return nil, nil, err
	}
	return resp, raw, nil
}
