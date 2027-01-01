package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/agenttools"
)

// The customer's approval of a remote cell's identity file (#2168), from
// the laptop. Aerol proposes a new file on the cell (planned); the
// customer's admin reads it and approves it at one of their gateways, which
// signs the approval with the customer's approval key. The routes are the
// gateway's /v1/identity/signin/... (pkg/api/v1/signin_approvals.go); every
// other node answers 404. The CLI keeps no server types (deps_test.go), so
// the wire shapes are declared here, as pkg/models/signin_approvals.go has
// them.
//
// The gateway runs the checks and words them. The CLI judges two things
// itself. The file it shows must hash to the SHA-256 it sends, so an
// approval names the bytes the admin read and no others. And nothing that
// came through Aerol's side of the cell reaches the terminal raw: every
// gateway string a person reads goes through visibleLine or visibleText
// first. JSON and YAML output stay the gateway's bytes, for programs.

const (
	kindSignInProposal = "signinproposal"
	signInPath         = "/v1/identity/signin"
)

const approveHelp = `Approve a change to a remote cell's identity file.

Usage: aerolvm approve signinproposal <id> [--yes --sha256 <hash>]

In a remote cell, Aerol proposes each change to the identity file: the
identity providers and group bindings for sign-in. That is planned, and
Aerol proposes none yet. No node uses a proposed file until your admin
approves it at one of your gateways. The
gateway signs the approval with your approval key, which only your gateways
hold. Point aerolvm at a gateway (aerolvm login <gateway URL>), and sign in
as an admin of every team: through your identity provider, or with an API
token. Aerol's own tokens are refused.

approve first prints the file, one line per change from the version in
use, and the gateway's checks, each as PASS or FAIL. Any FAIL stops it, and
nothing is approved. Otherwise it asks y/N. It sends the base version and
the file's SHA-256, so only the file you read is approved.

It prints one of two answers, and exits 0 for both:
  version N approved, and the cell took it
      Your nodes move to the new version.
  version N approved, not yet taken by the cell
      The gateways hold the approval and send it to the cell again on
      every pass. You need to do nothing more. "aerolvm identity-file"
      shows when the cell takes it.
Running the same command again approves nothing new: the gateway gives the
same answer. A failed check, a "no" and a refusal exit 1.

  --yes          do not ask; needs --sha256
  --sha256 HASH  the SHA-256 that "aerolvm describe signinproposal <id>"
                 printed. It stops when the proposal's file is another one.
  --json         print the gateway's answer as JSON

Read the proposals first:
  aerolvm get signinproposals
  aerolvm describe signinproposal <id>

Examples:
  aerolvm approve signinproposal p-2
  aerolvm approve signinproposal p-2 --yes --sha256 <hash>
`

const identityFileHelp = `Show the sign-in identity file a remote cell's gateways use.

Usage: aerolvm identity-file [show]
       aerolvm identity-file helm
       aerolvm identity-file approve-helm [--yes --sha256 <hash>]

show (the default) prints the version in use, who approved it and when,
the version the cell serves, and whether sign-in works. It also prints an
approval the cell has not taken yet: "approved, not yet taken by the cell",
with the time. Version 0 is the Helm file the cell was installed with.

helm prints your Helm identity file as the gateway reads it, the changes
from the version in use, and the checks. A gateway signs each change to
the Helm file by itself, as the next version. You approve nothing for it.

approve-helm is for one case only: the gateways' signer Secret was wiped,
and every gateway restarted after it. Then no gateway can check the cell's
version, and sign-in waits (show prints Recovery). approve-helm approves
the Helm file as the next version. In any other case it stops before it
asks. It works like "aerolvm approve": --yes needs --sha256, the SHA-256
that helm printed.

Run it against one of your gateways, as an admin of every team. Other
nodes answer that approvals are made at a remote cell's gateways only.

  --yes          approve-helm only: do not ask; needs --sha256
  --sha256 HASH  approve-helm only: the Helm file's SHA-256 you read
  --json         print the gateway's answer as JSON

Examples:
  aerolvm identity-file
  aerolvm identity-file helm
  aerolvm identity-file approve-helm
`

// signInProposal is one proposal in GET /v1/identity/signin/proposals.
type signInProposal struct {
	ID            string     `json:"id"`
	BaseVersion   uint64     `json:"base_version"`
	ContentSHA256 string     `json:"content_sha256"`
	Proposer      string     `json:"proposer"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Status        string     `json:"status"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
}

// signInProposalDetail is GET /v1/identity/signin/proposals/{id}.
type signInProposalDetail struct {
	signInProposal
	Content string        `json:"content"`
	Changes []string      `json:"changes"`
	Checks  []signInCheck `json:"checks"`
}

// signInCheck is one check, as the gateway words it.
type signInCheck struct {
	Pass bool   `json:"pass"`
	Text string `json:"text"`
}

// signInFile is GET /v1/identity/signin/file.
type signInFile struct {
	Version       uint64          `json:"version"`
	ContentSHA256 string          `json:"content_sha256,omitempty"`
	Source        string          `json:"source"`
	ProposalID    string          `json:"proposal_id,omitempty"`
	Approver      string          `json:"approver,omitempty"`
	ApprovedAt    *time.Time      `json:"approved_at,omitempty"`
	Waiting       bool            `json:"waiting"`
	CellVersion   *uint64         `json:"cell_version,omitempty"`
	Pending       *signInPending  `json:"pending,omitempty"`
	Recovery      *signInRecovery `json:"recovery,omitempty"`
}

// signInPending is an approval the cell has not taken yet.
type signInPending struct {
	Version    uint64     `json:"version"`
	Source     string     `json:"source"`
	ProposalID string     `json:"proposal_id,omitempty"`
	Approver   string     `json:"approver,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
}

// signInRecovery is the cell's version no gateway can check after a wiped
// signer Secret.
type signInRecovery struct {
	CellVersion uint64 `json:"cell_version"`
	CellSHA256  string `json:"cell_sha256"`
}

// signInHelm is GET /v1/identity/signin/helm.
type signInHelm struct {
	Content       string        `json:"content"`
	ContentSHA256 string        `json:"content_sha256"`
	BaseVersion   uint64        `json:"base_version"`
	BaseSHA256    string        `json:"base_sha256,omitempty"`
	Changes       []string      `json:"changes"`
	Checks        []signInCheck `json:"checks"`
}

// signInApproveRequest is the body of both approve routes.
type signInApproveRequest struct {
	BaseVersion   uint64 `json:"base_version"`
	ContentSHA256 string `json:"content_sha256"`
	BaseSHA256    string `json:"base_sha256,omitempty"`
}

// signInApproveResult is an approval's answer: 200 taken, 202 held by the
// gateways only, 409 with the checks when one failed.
type signInApproveResult struct {
	Version    uint64        `json:"version,omitempty"`
	ApprovedAt *time.Time    `json:"approved_at,omitempty"`
	Taken      bool          `json:"taken"`
	Message    string        `json:"message"`
	Checks     []signInCheck `json:"checks"`
}

// visibleLine is a gateway string as a person may see it on one line. A
// control character (tab and newline too), a format character such as the
// bidi override U+202E or a zero-width space, a line or paragraph
// separator, and bytes that are not UTF-8 print as escapes: \u{202E},
// \x{FF}. The text passed through Aerol's side of the cell. A terminal
// escape in it could write to the admin's clipboard, and a bidi control
// could show a line that reads otherwise than its bytes. The set is the
// one identity.unprintableRune refuses in an approver's name; sso.go's
// printable drops the controls from a provider's text the same way.
func visibleLine(s string) string { return visible(s, false) }

// visibleText is visibleLine for a whole file: its tabs and line ends (LF,
// or CR LF, shown as LF) stay, as identity.HiddenRune lets them.
func visibleText(s string) string { return visible(s, true) }

func visible(s string, text bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x{%02X}`, s[i])
		case text && (r == '\n' || r == '\t'):
			b.WriteRune(r)
		case text && r == '\r' && strings.HasPrefix(s[i+1:], "\n"):
			// A CR LF line end: the LF writes it.
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\u{%02X}`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func visibleLines(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = visibleLine(l)
	}
	return out
}

func visibleChecks(checks []signInCheck) []signInCheck {
	out := make([]signInCheck, len(checks))
	for i, ch := range checks {
		out[i] = signInCheck{Pass: ch.Pass, Text: visibleLine(ch.Text)}
	}
	return out
}

// The visible copies are what the human views print. The decoded values
// stay as the gateway sent them: an approval sends those, and the hash
// check reads them.

func (p signInProposal) visible() signInProposal {
	p.ID, p.ContentSHA256, p.Proposer, p.Status = visibleLine(p.ID), visibleLine(p.ContentSHA256), visibleLine(p.Proposer), visibleLine(p.Status)
	return p
}

func (d signInProposalDetail) visible() signInProposalDetail {
	d.signInProposal = d.signInProposal.visible()
	d.Content, d.Changes, d.Checks = visibleText(d.Content), visibleLines(d.Changes), visibleChecks(d.Checks)
	return d
}

func (f signInFile) visible() signInFile {
	f.ContentSHA256, f.Source, f.ProposalID, f.Approver = visibleLine(f.ContentSHA256), visibleLine(f.Source), visibleLine(f.ProposalID), visibleLine(f.Approver)
	if f.Pending != nil {
		p := *f.Pending
		p.Source, p.ProposalID, p.Approver = visibleLine(p.Source), visibleLine(p.ProposalID), visibleLine(p.Approver)
		f.Pending = &p
	}
	if f.Recovery != nil {
		r := *f.Recovery
		r.CellSHA256 = visibleLine(r.CellSHA256)
		f.Recovery = &r
	}
	return f
}

func (h signInHelm) visible() signInHelm {
	h.Content, h.ContentSHA256, h.BaseSHA256 = visibleText(h.Content), visibleLine(h.ContentSHA256), visibleLine(h.BaseSHA256)
	h.Changes, h.Checks = visibleLines(h.Changes), visibleChecks(h.Checks)
	return h
}

// signInStatusWords is the STATUS column for each status the gateway sends.
var signInStatusWords = map[string]string{
	"pending":            "Pending",
	"stale":              "Stale",
	"expired":            "Expired",
	"approved_not_taken": "ApprovedNotTaken",
}

func (p signInProposal) status() string {
	if w, ok := signInStatusWords[p.Status]; ok {
		return w
	}
	return p.Status
}

// notTaken is how every view words an approval the cell has not taken yet
// (#2168): the same words in the list, describe, identity-file and a 202,
// with the time when the gateway sent one.
func notTaken(now time.Time, at *time.Time) string {
	if at == nil {
		return "approved, not yet taken by the cell"
	}
	return "approved, not yet taken by the cell; approved at " + whenAgo(now, *at)
}

// whenUntil is a time that may lie ahead: RFC 3339 and how far away.
func whenUntil(now, t time.Time) string {
	if t.After(now) {
		return fmt.Sprintf("%s (in %s)", t.UTC().Format(time.RFC3339), age(t, now))
	}
	return whenAgo(now, t)
}

// approvalRefusal adds the fix for the refusals people meet. The gateway's
// words may quote the cell's, so they print through visibleLine too.
func approvalRefusal(err error) error {
	e := agenttools.Classify(err)
	if e.HTTPStatus == http.StatusNotFound && strings.Contains(e.Message, "remote cell's gateways only") {
		e.Hint = "point aerolvm at one of your gateways: aerolvm login <gateway URL>"
	}
	e.Message = visibleLine(e.Message)
	return e
}

func getSignInProposalsKind(ctx context.Context, a *app, c *commonFlags, call kindCall) int {
	format, code := a.getFormat(c, call.output)
	if code >= 0 {
		return code
	}
	var resp struct {
		Proposals []json.RawMessage `json:"proposals"`
		File      signInFile        `json:"file"`
	}
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/proposals", nil, &resp); err != nil {
		return a.fail(c, approvalRefusal(err), exitError)
	}
	type proposalRaw struct {
		raw json.RawMessage
		p   signInProposal
	}
	list := make([]proposalRaw, 0, len(resp.Proposals))
	for _, raw := range resp.Proposals {
		var p signInProposal
		if err := json.Unmarshal(raw, &p); err != nil {
			return a.fail(c, fmt.Errorf("sandboxd sent an unreadable sign-in proposal: %w", err), exitError)
		}
		list = append(list, proposalRaw{raw: raw, p: p})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].p.ID < list[j].p.ID })
	if len(call.names) > 0 {
		byID := map[string]proposalRaw{}
		for _, p := range list {
			byID[p.p.ID] = p
		}
		picked := list[:0:0]
		for _, name := range call.names {
			p, ok := byID[name]
			if !ok {
				return a.fail(c, &agenttools.Error{Code: agenttools.CodeNotFound, HTTPStatus: http.StatusNotFound,
					Message: fmt.Sprintf("sign-in proposal %q not found", name), Hint: "run `aerolvm get signinproposals` to list them"}, exitError)
			}
			picked = append(picked, p)
		}
		list = picked
	}
	switch format {
	case "json", "yaml":
		raws := make([]json.RawMessage, len(list))
		for i, p := range list {
			raws[i] = p.raw
		}
		a.printObjects(format, "proposals", rawItems(raws), len(call.names) == 1)
		return exitOK
	case "name":
		for _, p := range list {
			fmt.Fprintf(a.stdout, "%s/%s\n", kindSignInProposal, visibleLine(p.p.ID))
		}
		return exitOK
	}
	now := a.clock()
	if len(list) == 0 {
		a.note("aerolvm: no sign-in proposals")
	} else {
		header := "ID\tBASE\tSTATUS\tEXPIRES\tPROPOSER"
		if format == "wide" {
			header += "\tCREATED\tSHA256\tAPPROVED"
		}
		rows := make([][]string, 0, len(list))
		for _, raw := range list {
			p := raw.p.visible()
			row := []string{p.ID, strconv.FormatUint(p.BaseVersion, 10), p.status(), p.ExpiresAt.UTC().Format(time.RFC3339), dash(p.Proposer)}
			if format == "wide" {
				approved := "-"
				if p.ApprovedAt != nil {
					approved = p.ApprovedAt.UTC().Format(time.RFC3339)
				}
				row = append(row, p.CreatedAt.UTC().Format(time.RFC3339), shortSum(p.ContentSHA256), approved)
			}
			rows = append(rows, row)
		}
		table(a.stdout, header, rows)
	}
	a.noteSignInFile(now, resp.File.visible())
	return exitOK
}

// noteSignInFile says, under the list, which version the gateway uses and
// any approval the cell has not taken.
func (a *app) noteSignInFile(now time.Time, f signInFile) {
	a.note("aerolvm: this gateway uses version %s%s", currentVersion(f), approvedBy(now, f.Approver, f.ApprovedAt))
	if p := f.Pending; p != nil {
		a.note("aerolvm: version %d (%s): %s", p.Version, pendingFrom(*p), notTaken(now, p.ApprovedAt))
	}
	if f.Waiting {
		a.note("aerolvm: this gateway waits to learn which version you approved; sign-in through your identity provider gets 503 until it does")
	}
}

// approvedBy is ", approved by alice at <time>" for a version, empty for
// version 0, which no one approved.
func approvedBy(now time.Time, approver string, at *time.Time) string {
	var b strings.Builder
	if approver != "" {
		b.WriteString(", approved by " + approver)
	}
	if at != nil {
		b.WriteString(" at " + whenAgo(now, *at))
	}
	return b.String()
}

// pendingFrom names where a pending approval came from.
func pendingFrom(p signInPending) string {
	if p.ProposalID != "" {
		return p.Source + ", proposal " + p.ProposalID
	}
	return p.Source
}

// shortSum is the first 12 hex characters of a SHA-256, for a table. It
// counts runes, so a value that is not hex is never cut inside one.
func shortSum(s string) string {
	if r := []rune(s); len(r) > 12 {
		return string(r[:12])
	}
	return dash(s)
}

func describeSignInProposalKind(ctx context.Context, a *app, c *commonFlags, call kindCall) int {
	if !a.oneName(c, call) {
		return exitUsage
	}
	format, code := a.describeFormat(c, call.output)
	if code >= 0 {
		return code
	}
	raw, d, file, err := a.readSignInProposal(ctx, c, call.names[0])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if format != "" {
		a.printObjects(format, "proposals", rawItems([]json.RawMessage{raw}), true)
		return exitOK
	}
	a.writeSignInProposal(a.stdout, d.visible(), file.visible())
	return exitOK
}

// readSignInProposal reads one proposal and the file the gateway uses now,
// whose approver describe and approve name.
func (a *app) readSignInProposal(ctx context.Context, c *commonFlags, id string) (json.RawMessage, signInProposalDetail, signInFile, error) {
	var raw json.RawMessage
	var d signInProposalDetail
	var file signInFile
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/proposals/"+url.PathEscape(id), nil, &raw); err != nil {
		return nil, d, file, approvalRefusal(err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, d, file, fmt.Errorf("sandboxd sent an unreadable sign-in proposal: %w", err)
	}
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/file", nil, &file); err != nil {
		return nil, d, file, approvalRefusal(err)
	}
	return raw, d, file, nil
}

// writeSignInProposal is describe's view of a proposal, and what approve
// shows before it asks: the fields, the file, the changes, then the checks,
// so the checks sit right above the question.
func (a *app) writeSignInProposal(w io.Writer, d signInProposalDetail, file signInFile) {
	now := a.clock()
	status := d.status()
	if d.Status == "approved_not_taken" {
		status = notTaken(now, d.ApprovedAt)
	}
	fields(w, [][2]string{
		{"ID:", d.ID},
		{"Status:", status},
		{"Base version:", strconv.FormatUint(d.BaseVersion, 10)},
		{"Becomes version:", strconv.FormatUint(d.BaseVersion+1, 10)},
		{"SHA-256:", d.ContentSHA256},
		{"Proposer:", dash(d.Proposer) + " (as Aerol names it; nothing on your side checks it)"},
		{"Created:", whenAgo(now, d.CreatedAt)},
		{"Expires:", whenUntil(now, d.ExpiresAt)},
		{"Current version:", currentVersion(file)},
		{"Approved by:", currentApprover(now, file)},
	})
	writeSignInReview(w, d.BaseVersion, d.Content, d.Changes, d.Checks)
}

// currentVersion names the version a gateway uses and where it came from.
func currentVersion(f signInFile) string {
	if f.Version == 0 {
		return "0 (the Helm file the cell was installed with; no version approved yet)"
	}
	from := f.Source
	if f.ProposalID != "" {
		from += ", proposal " + f.ProposalID
	}
	return fmt.Sprintf("%d (%s)", f.Version, from)
}

// currentApprover is who approved the version a gateway uses, and when.
func currentApprover(now time.Time, f signInFile) string {
	if f.Version == 0 {
		return "-"
	}
	s := dash(f.Approver)
	if f.ApprovedAt != nil {
		s += " at " + whenAgo(now, *f.ApprovedAt)
	}
	return s
}

// writeSignInReview writes a file to approve, one line per change from the
// base, and each check as PASS or FAIL. The words carry no colour, so they
// read the same in a log.
func writeSignInReview(w io.Writer, base uint64, content string, changes []string, checks []signInCheck) {
	fmt.Fprintln(w, "\nFile:")
	for line := range strings.SplitSeq(strings.TrimRight(content, "\n"), "\n") {
		fmt.Fprintln(w, strings.TrimRight("  "+line, " "))
	}
	fmt.Fprintf(w, "\nChanges from version %d:\n", base)
	switch {
	case len(changes) == 0 && firstFail(checks) != "":
		// The gateway lists no changes for a file it cannot read.
		fmt.Fprintln(w, "  none shown: a check failed")
	case len(changes) == 0:
		fmt.Fprintln(w, "  none")
	}
	for _, l := range changes {
		fmt.Fprintln(w, "  "+l)
	}
	fmt.Fprintln(w, "\nChecks:")
	writeChecks(w, checks)
}

func writeChecks(w io.Writer, checks []signInCheck) {
	for _, ch := range checks {
		word := "FAIL"
		if ch.Pass {
			word = "PASS"
		}
		fmt.Fprintf(w, "  %s %s\n", word, ch.Text)
	}
}

// firstFail is the first failed check's words, or "".
func firstFail(checks []signInCheck) string {
	for _, ch := range checks {
		if !ch.Pass {
			return ch.Text
		}
	}
	return ""
}

func approveSignInProposalKind(ctx context.Context, a *app, c *commonFlags, call kindCall) int {
	if len(call.names) != 1 {
		return a.usageError(c, "approve", "name one sign-in proposal, as in `aerolvm approve signinproposal p-2`")
	}
	if code := a.checkApproveFlags(c, call, "aerolvm describe signinproposal "+call.names[0]); code >= 0 {
		return code
	}
	_, d, file, err := a.readSignInProposal(ctx, c, call.names[0])
	if err != nil {
		return a.fail(c, err, exitError)
	}
	shown := d.visible()
	if !(c.json && call.yes) {
		a.writeSignInProposal(a.stderr, shown, file.visible())
	}
	if code, ok := a.confirmSignInApproval(c, call, d.Checks, d.Content, d.ContentSHA256,
		fmt.Sprintf("Approve sign-in proposal %s as version %d? [y/N] ", shown.ID, d.BaseVersion+1)); !ok {
		return code
	}
	body := signInApproveRequest{BaseVersion: d.BaseVersion, ContentSHA256: d.ContentSHA256}
	return a.sendSignInApproval(ctx, c, signInPath+"/proposals/"+url.PathEscape(d.ID)+"/approve", body, kindSignInProposal+"/"+shown.ID)
}

// checkApproveFlags refuses what approve cannot do before any call: a
// script approves only the file it read, so --yes needs --sha256; and with
// no terminal there is no one to ask.
func (a *app) checkApproveFlags(c *commonFlags, call kindCall, readWith string) int {
	switch {
	case call.output != "":
		return a.usageError(c, "approve", "approve takes no -o; --json prints the answer as JSON")
	case call.sha256 != "" && !isSHA256Hex(call.sha256):
		return a.usageError(c, "approve", "--sha256 must be 64 hex characters, as `%s` prints it", readWith)
	case call.yes && call.sha256 == "":
		return a.usageError(c, "approve", "--yes needs --sha256 with the SHA-256 that `%s` printed, so a script approves only the file it read", readWith)
	case !call.yes && !a.stdinIsTTY:
		return a.usageError(c, "approve", "nothing approved: stdin is not a terminal, so there is no one to ask. Read it with `%s`, then run again with --yes --sha256 <its SHA-256>", readWith)
	}
	return -1
}

func isSHA256Hex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

// confirmSignInApproval runs the gateway's checks and the admin's: any
// FAIL ends it with no question; the file shown must hash to sum, the
// hash the approval sends; --sha256 must name the file read now; then,
// without --yes, a person answers y.
func (a *app) confirmSignInApproval(c *commonFlags, call kindCall, checks []signInCheck, content, sum, question string) (int, bool) {
	if fail := firstFail(checks); fail != "" {
		return a.fail(c, &agenttools.Error{Code: agenttools.CodeConflict, HTTPStatus: http.StatusConflict,
			Message: "nothing approved: a check failed: " + visibleLine(fail)}, exitError), false
	}
	if got := sha256.Sum256([]byte(content)); !strings.EqualFold(hex.EncodeToString(got[:]), sum) {
		return a.fail(c, &agenttools.Error{Code: agenttools.CodeConflict, HTTPStatus: http.StatusConflict,
			Message: fmt.Sprintf("nothing approved: the file shown has SHA-256 %x, but the gateway names %s", got, visibleLine(sum)),
			Hint:    "the approval would name other bytes than the ones you read; read it again, and tell your gateway's operator if this repeats"}, exitError), false
	}
	// sum is the content's hex now, so it prints as it is.
	if call.sha256 != "" && !strings.EqualFold(call.sha256, sum) {
		return a.fail(c, &agenttools.Error{Code: agenttools.CodeConflict, HTTPStatus: http.StatusConflict,
			Message: "nothing approved: the file is not the one you named: its SHA-256 is " + sum + " now", Hint: "read it again, and approve it only if you still want it"}, exitError), false
	}
	if call.yes {
		return exitOK, true
	}
	fmt.Fprint(a.stderr, "\n"+question)
	switch strings.ToLower(strings.TrimSpace(readLine(a.stdin))) {
	case "y", "yes":
		return exitOK, true
	}
	a.note("aerolvm: nothing approved")
	return exitError, false
}

// sendSignInApproval sends an approval and says how it ended. 200: the cell
// took it. 202: the gateways hold it and send it to the cell again on every
// pass, so it is done from the admin's side. 409 with checks: a check
// failed at the gateway, and nothing was approved. The POST is never
// retried here: the same approval sent again is answered as done, so a
// person who lost the answer runs the same command again.
func (a *app) sendSignInApproval(ctx context.Context, c *commonFlags, path string, body signInApproveRequest, name string) int {
	conn, err := a.resolve(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	resp, raw, err := a.apiRequest(ctx, c, conn, http.MethodPost, path, body)
	if err != nil {
		e := agenttools.Classify(err)
		e.Hint = "the gateway may have approved it: run `aerolvm identity-file` to see, or run the same command again"
		return a.fail(c, e, exitError)
	}
	var res signInApproveResult
	readable := json.Unmarshal(raw, &res) == nil
	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted:
		if !readable {
			return a.fail(c, errors.New("sandboxd sent an unreadable approval answer; run `aerolvm identity-file` to see whether it was approved"), exitError)
		}
		if c.json {
			a.printJSON(json.RawMessage(raw))
			return exitOK
		}
		if res.Taken {
			fmt.Fprintf(a.stdout, "%s: version %d approved, and the cell took it\n", name, res.Version)
			return exitOK
		}
		fmt.Fprintf(a.stdout, "%s: version %d %s\n", name, res.Version, notTaken(a.clock(), res.ApprovedAt))
		a.note("aerolvm: the gateways hold the approval and send it to the cell again on every pass; `aerolvm identity-file` shows when the cell takes it")
		return exitOK
	case resp.StatusCode == http.StatusConflict && readable && firstFail(res.Checks) != "":
		if c.json {
			a.printJSON(json.RawMessage(raw))
			return exitError
		}
		fmt.Fprintln(a.stderr, "\nChecks at the approval:")
		writeChecks(a.stderr, visibleChecks(res.Checks))
		a.note("aerolvm: %s", visibleLine(res.Message))
		return exitError
	}
	return a.fail(c, approvalRefusal(refusalFrom(resp, raw)), exitError)
}

// runApprove is `aerolvm approve <kind> <name>`.
func runApprove(ctx context.Context, a *app, args []string) int {
	c, call, pos, code := a.parseKindArgs("approve", args)
	if code >= 0 {
		return code
	}
	if len(pos) == 0 {
		return a.usageError(c, "approve", "expected a kind and a name, such as `aerolvm approve signinproposal p-2`")
	}
	if code, ok := a.runKind(ctx, c, "approve", call, pos); ok {
		return code
	}
	return a.usageError(c, "approve", "unknown kind %q: approve takes signinproposals", pos[0])
}

// runIdentityFile is `aerolvm identity-file [show|helm|approve-helm]`.
func runIdentityFile(ctx context.Context, a *app, args []string) int {
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "show":
		return runIdentityFileShow(ctx, a, args)
	case "helm":
		return runIdentityFileHelm(ctx, a, args)
	case "approve-helm":
		return runIdentityFileApproveHelm(ctx, a, args)
	}
	return a.usageError(nil, "identity-file", "unknown subcommand %q: expected show, helm or approve-helm", sub)
}

func runIdentityFileShow(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("identity-file")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "identity-file", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "identity-file", "unexpected argument %q", pos[0])
	}
	var raw json.RawMessage
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/file", nil, &raw); err != nil {
		return a.fail(c, approvalRefusal(err), exitError)
	}
	var f signInFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return a.fail(c, fmt.Errorf("sandboxd sent an unreadable identity file state: %w", err), exitError)
	}
	if c.json {
		a.printJSON(raw)
		return exitOK
	}
	f = f.visible()
	now := a.clock()
	cell := "unknown: this gateway has not read the cell yet"
	if f.CellVersion != nil {
		cell = strconv.FormatUint(*f.CellVersion, 10)
	}
	signIn := "works"
	if f.Waiting {
		signIn = "waits: this gateway does not know yet which version you approved, so sign-in through your identity provider gets 503"
	}
	pending := "-"
	if p := f.Pending; p != nil {
		pending = fmt.Sprintf("version %d (%s): %s", p.Version, pendingFrom(*p), notTaken(now, p.ApprovedAt))
		if p.Approver != "" {
			pending += ", by " + p.Approver
		}
	}
	rows := [][2]string{
		{"Version:", currentVersion(f)},
		{"SHA-256:", dash(f.ContentSHA256)},
		{"Approved by:", currentApprover(now, f)},
		{"Cell version:", cell},
		{"Sign-in:", signIn},
		{"Pending:", pending},
	}
	if r := f.Recovery; r != nil {
		rows = append(rows, [2]string{"Recovery:", fmt.Sprintf("the cell's version %d (SHA-256 %s) was approved under a key no gateway holds now", r.CellVersion, r.CellSHA256)})
	}
	fields(a.stdout, rows)
	if f.Recovery != nil {
		a.note("aerolvm: the signer Secret was wiped, and sign-in waits until you approve a file again: `aerolvm identity-file approve-helm` approves the Helm file, or approve a proposal the console makes again")
	}
	return exitOK
}

func runIdentityFileHelm(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("identity-file")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "identity-file", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "identity-file", "unexpected argument %q", pos[0])
	}
	raw, h, err := a.readSignInHelm(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(raw)
		return exitOK
	}
	writeSignInHelm(a.stdout, h.visible())
	return exitOK
}

func (a *app) readSignInHelm(ctx context.Context, c *commonFlags) (json.RawMessage, signInHelm, error) {
	var raw json.RawMessage
	var h signInHelm
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/helm", nil, &raw); err != nil {
		return nil, h, approvalRefusal(err)
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, h, fmt.Errorf("sandboxd sent an unreadable Helm identity file: %w", err)
	}
	return raw, h, nil
}

func writeSignInHelm(w io.Writer, h signInHelm) {
	base := strconv.FormatUint(h.BaseVersion, 10)
	if h.BaseSHA256 != "" {
		base += " (SHA-256 " + h.BaseSHA256 + ")"
	}
	fields(w, [][2]string{
		{"SHA-256:", h.ContentSHA256},
		{"Base version:", base},
		{"Becomes version:", strconv.FormatUint(h.BaseVersion+1, 10)},
	})
	writeSignInReview(w, h.BaseVersion, h.Content, h.Changes, h.Checks)
}

// runIdentityFileApproveHelm approves the customer's Helm identity file
// after a wiped signer Secret, the one time an admin approves it: a gateway
// signs every other Helm change by itself. It reads the gateway's state
// first, so outside that case it stops before it asks.
func runIdentityFileApproveHelm(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("identity-file")
	var call kindCall
	fs.BoolVar(&call.yes, "yes", false, "")
	fs.StringVar(&call.sha256, "sha256", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "identity-file", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "identity-file", "unexpected argument %q", pos[0])
	}
	if code := a.checkApproveFlags(c, call, "aerolvm identity-file helm"); code >= 0 {
		return code
	}
	var file signInFile
	if err := a.clusterCall(ctx, c, http.MethodGet, signInPath+"/file", nil, &file); err != nil {
		return a.fail(c, approvalRefusal(err), exitError)
	}
	if file.Recovery == nil {
		return a.fail(c, &agenttools.Error{Code: agenttools.CodeConflict, HTTPStatus: http.StatusConflict,
			Message: "nothing approved: you approve the Helm file only after a wiped signer Secret, when `aerolvm identity-file` shows Recovery",
			Hint:    "a gateway signs each change to the Helm file by itself: edit the Helm values and wait a minute"}, exitError)
	}
	_, h, err := a.readSignInHelm(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if !(c.json && call.yes) {
		writeSignInHelm(a.stderr, h.visible())
	}
	if code, ok := a.confirmSignInApproval(c, call, h.Checks, h.Content, h.ContentSHA256,
		fmt.Sprintf("Approve the Helm file as version %d? [y/N] ", h.BaseVersion+1)); !ok {
		return code
	}
	body := signInApproveRequest{BaseVersion: h.BaseVersion, BaseSHA256: h.BaseSHA256, ContentSHA256: h.ContentSHA256}
	return a.sendSignInApproval(ctx, c, signInPath+"/helm/approve", body, "Helm identity file")
}
