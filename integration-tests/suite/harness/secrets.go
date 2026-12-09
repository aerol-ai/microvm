package harness

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	microvm "github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// Shared helpers for the secrets, audit and enterprise use cases (plan §7.1).
//
// They exist so the assertions in those files stay declarative. The behaviours
// under test — seal, fan-out, failover, reseal, boot gates — are each several
// round trips of setup before anything can be asserted, and hand-rolling that
// setup per use case is how a suite ends up asserting on its own scaffolding
// instead of on the product.

// HASandboxTimeout bounds the create + min-ACK fan-out wait. A cluster create
// with failover.policy=recreate seals the credentials and waits for peer ACKs
// inside the create call, so it is legitimately slower than a plain create.
const HASandboxTimeout = 4 * time.Minute

// SecretHoldersView is GET /v1/cluster/sandboxes/{id}/secret-holders.
//
// Declared here rather than imported from internal/service so the suite stays
// a black-box client of the wire format — the same reason OwnerNodeID decodes
// its own placement shape. The server-side handler test pins the JSON field
// names; a rename there that missed this file shows up as a zero-valued
// Holders, which every caller below treats as a failure rather than a pass.
type SecretHoldersView struct {
	SandboxID      string   `json:"sandbox_id"`
	IncarnationID  string   `json:"incarnation_id"`
	Ref            string   `json:"ref"`
	Holders        []string `json:"holders"`
	SealGeneration int64    `json:"seal_generation"`
	Version        int      `json:"version"`
	PendingPut     []string `json:"pending_put"`
	PendingDelete  []string `json:"pending_delete"`
}

// Converged reports whether the fan-out has settled: every recipient holds a
// copy and nothing is owed. A holder-count assertion taken while PendingPut is
// non-empty is asserting against a moving target and will flake.
func (v SecretHoldersView) Converged() bool {
	return len(v.PendingPut) == 0 && len(v.PendingDelete) == 0
}

// SecretHoldersFor reads the recipient set for one sandbox. The error is
// returned rather than fatal so a caller can poll for convergence.
func (c *Client) SecretHoldersFor(ctx context.Context, sandboxID string) (SecretHoldersView, error) {
	var out SecretHoldersView
	err := c.GetJSON(ctx, "/v1/cluster/sandboxes/"+url.PathEscape(sandboxID)+"/secret-holders", &out)
	return out, err
}

// SecretHolders returns the recipient set, failing the test if it cannot be
// read. Sorted by the server, so two reads are directly comparable.
func SecretHolders(t *testing.T, c *Client, sandboxID string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := c.SecretHoldersFor(ctx, sandboxID)
	if err != nil {
		t.Fatalf("read secret holders for %s: %v", sandboxID, err)
	}
	return v.Holders
}

// NodeRole is one cluster member's id and role, as /v1/cluster/members
// reports them.
type NodeRole struct {
	NodeID string
	Role   string
}

// ResealDrainPlan picks the two nodes a concurrent-drain case drains, and
// the nodes that could take a sealed copy in their place.
//
// Victims are never the owner (draining it moves the sandbox, a different
// experiment) and are current holders first. A node that holds no copy owes
// no reseal when it drains, so draining only such nodes proves nothing and
// waits for a reseal that is never due. Picking by member order did exactly
// that in one live run: it drained ingress-1 and server-1 of an 8-node
// cluster whose copies sat on three workers.
//
// canHold is every member that shares a role with a current holder. An
// ingress, or a server in a cluster that runs sandboxes on workers, never
// holds a copy, so it does not count as a replacement.
func ResealDrainPlan(holders []string, members []NodeRole, owner string) (victims, canHold []string) {
	roles := make(map[string]bool)
	for _, m := range members {
		if slices.Contains(holders, m.NodeID) {
			roles[m.Role] = true
		}
	}
	var others []string
	for _, m := range members {
		if roles[m.Role] {
			canHold = append(canHold, m.NodeID)
		}
		if m.NodeID != owner && !slices.Contains(holders, m.NodeID) {
			others = append(others, m.NodeID)
		}
	}
	for _, id := range append(slices.Clone(holders), others...) {
		if id != owner && len(victims) < 2 {
			victims = append(victims, id)
		}
	}
	return victims, canHold
}

// WaitSecretHolders polls until pred is satisfied by a CONVERGED holder view.
//
// Requiring convergence is the point: without it a test that wants "three
// holders" can observe a transient two-holder view mid-fan-out and either pass
// early or fail for the wrong reason. The last view (or error) is folded into
// the returned error, because "the predicate was never satisfied" on its own
// tells whoever reads the report nothing about what the cluster was doing.
func (c *Client) WaitSecretHolders(ctx context.Context, sandboxID string, timeout time.Duration, pred func(SecretHoldersView) bool) (SecretHoldersView, error) {
	deadline := time.Now().Add(timeout)
	var last SecretHoldersView
	var lastErr error
	for {
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		v, err := c.SecretHoldersFor(rctx, sandboxID)
		cancel()
		if err == nil {
			last, lastErr = v, nil
			if v.Converged() && pred(v) {
				return v, nil
			}
		} else {
			lastErr = err
		}
		if !time.Now().Add(holdersPollInterval).Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(holdersPollInterval):
		}
	}
	if lastErr != nil {
		return last, fmt.Errorf("secret holders for %s never satisfied the predicate within %s; last error: %w", sandboxID, timeout, lastErr)
	}
	return last, fmt.Errorf("secret holders for %s never satisfied the predicate within %s; last view: %+v", sandboxID, timeout, last)
}

// holdersPollInterval and readyPollInterval are package vars so the offline
// tests can drive the polling loops without sleeping for real seconds.
var (
	holdersPollInterval = 2 * time.Second
	readyPollInterval   = 2 * time.Second
)

// AwaitSecretHolders is the fatal wrapper around WaitSecretHolders.
func AwaitSecretHolders(t *testing.T, c *Client, sandboxID string, timeout time.Duration, pred func(SecretHoldersView) bool) SecretHoldersView {
	t.Helper()
	v, err := c.WaitSecretHolders(context.Background(), sandboxID, timeout, pred)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// HASandboxSpec is the input to CreateHASandbox.
//
// The plan sketched this as CreateHASandbox(t, c, creds, env) with creds as
// mount credentials. It is a struct instead because mount credentials are only
// sealed when they ride a real MountSpec, and a MountSpec needs a live backend
// (S3/NFS/SSHFS/rclone) to mount — so making them the default carrier would
// have coupled every secrets use case to external storage the scenario may not
// have. Env is the credential carrier that always works: secretsFromRequest
// (internal/service/cluster_secrets.go) seals req.Env exactly as it seals
// mount credentials, and env is readable from inside the sandbox, which is
// what UC-117 has to prove. A scenario that does have a backend adds Mounts.
type HASandboxSpec struct {
	// Env is sealed and replicated. Use it for the secret material a use case
	// then reads back from inside the sandbox.
	Env map[string]string
	// Mounts is for the scenarios that can satisfy a real external backend;
	// MountSpec.Credentials is sealed alongside Env.
	Mounts []models.MountSpec
	// Registry is the pull credential for a private Image; sealed alongside
	// Env, and opened again by the node a failover recreates the sandbox on.
	Registry *sdktypes.RegistryAuth
	// Image defaults to DefaultImage.
	Image string
}

// CreateHASandbox creates a sandbox with failover.policy=recreate carrying the
// spec's sealed material, and waits for failover_ready.
//
// Cleanup is registered exactly as NewSandbox does, so an HA sandbox — which
// costs a sealed row on every recipient, not just its owner — is never left
// behind by a failing test.
func CreateHASandbox(t *testing.T, c *Client, spec HASandboxSpec) *microvm.Sandbox {
	t.Helper()
	public := true
	image := spec.Image
	if image == "" {
		image = DefaultImage
	}
	opts := sdktypes.CreateSandboxOptions{
		Name:               UniqueName(c.sc, t),
		Image:              image,
		AllowPublicTraffic: &public,
		Env:                spec.Env,
		Mounts:             spec.Mounts,
		Registry:           spec.Registry,
		Failover:           &sdktypes.Failover{Policy: sdktypes.FailoverPolicyRecreate},
	}

	ctx, cancel := context.WithTimeout(context.Background(), HASandboxTimeout)
	defer cancel()
	sb, err := c.SDK().Create(ctx, opts)
	if err != nil {
		t.Fatalf("create HA sandbox: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
		defer ccancel()
		if derr := c.SDK().Destroy(cctx, sb.ID); derr != nil {
			t.Logf("cleanup: destroy HA sandbox %s: %v", sb.ID, derr)
		}
	})
	AwaitFailoverReady(t, c, sb.ID, HASandboxTimeout)
	return sb
}

// WaitFailoverReady blocks until the sandbox reports failover_ready=true.
//
// A nil failover_ready means the server did not compute one (policy=none, or a
// single-node deployment), which is NOT readiness — treating it as ready would
// make every HA use case pass vacuously on a non-cluster scenario, which is
// the exact failure §6.2b warns about.
func (c *Client) WaitFailoverReady(ctx context.Context, sandboxID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	last := "never read"
	for {
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		sb, err := c.SDK().Get(rctx, sandboxID)
		cancel()
		switch {
		case err != nil:
			last = "get error: " + err.Error()
		case sb.FailoverReady == nil:
			last = "failover_ready absent (policy not recreate, or not a cluster)"
		case *sb.FailoverReady:
			return nil
		default:
			last = "failover_ready=false"
		}
		if !time.Now().Add(readyPollInterval).Before(deadline) {
			return fmt.Errorf("sandbox %s never became failover-ready within %s (%s)", sandboxID, timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(readyPollInterval):
		}
	}
}

// AwaitFailoverReady is the fatal wrapper around WaitFailoverReady.
func AwaitFailoverReady(t *testing.T, c *Client, sandboxID string, timeout time.Duration) {
	t.Helper()
	if err := c.WaitFailoverReady(context.Background(), sandboxID, timeout); err != nil {
		t.Fatal(err)
	}
}

// AuditQuery are the query parameters of GET /v1/sandboxes/{id}/audit, as
// parseSecretAuditQuery (pkg/api/v1/audit_handler.go) reads them. There is no
// "local" switch on the public route — the peer-local slice lives behind the
// mTLS-gated /v1/cluster/internal path, so UC-134's honesty check reads the
// coverage block of a fanned-out answer rather than asking for a local one.
type AuditQuery struct {
	Limit  int
	Cursor string
	Kind   string
	// IncarnationID scopes a post-delete read. Required for a retained-ACL
	// match: the server has no any-incarnation fallback, by design, so that a
	// recreated id cannot read the previous incarnation's events.
	IncarnationID string
}

func (q AuditQuery) encode() string {
	v := url.Values{}
	if q.Limit > 0 {
		v.Set("limit", fmt.Sprint(q.Limit))
	}
	if q.Cursor != "" {
		v.Set("cursor", q.Cursor)
	}
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if q.IncarnationID != "" {
		v.Set("incarnation_id", q.IncarnationID)
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

// AuditCoverage mirrors the coverage block of a SecretAuditPage.
type AuditCoverage struct {
	Answered []string `json:"answered"`
	Missing  []string `json:"missing"`
	Partial  bool     `json:"partial"`
}

// AuditPage is GET /v1/sandboxes/{id}/audit. The event type is imported from
// pkg/auditlog rather than redeclared: it is the on-the-wire record AND the
// hash-chained on-disk record, so a field added there must reach the suite or
// the export/witness use cases would silently stop checking it.
type AuditPage struct {
	Events     []auditlog.Event `json:"events"`
	Coverage   AuditCoverage    `json:"coverage"`
	NextCursor string           `json:"next_cursor"`
}

// AuditPageFor reads one page of a sandbox's audit history.
func (c *Client) AuditPageFor(ctx context.Context, sandboxID string, q AuditQuery) (AuditPage, error) {
	var page AuditPage
	path := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/audit" + q.encode()
	err := c.GetJSON(ctx, path, &page)
	return page, err
}

// AuditEvents is the fatal wrapper around AuditPageFor.
func AuditEvents(t *testing.T, c *Client, sandboxID string, q AuditQuery) AuditPage {
	t.Helper()
	page, err := TryAuditEvents(c, sandboxID, q)
	if err != nil {
		t.Fatalf("read audit events for %s: %v", sandboxID, err)
	}
	return page
}

// TryAuditEvents is AuditEvents without the t.Fatal, for callers polling
// through a fault they injected themselves.
//
// UC-134 stops a node and then reads audit coverage. The ingress can briefly
// answer 502 while it still holds a route to the machine that just went away
// — an artifact of the fault, not the audit read being dishonest, which is
// the only thing UC-134 asserts. Fataling on the first 502 failed the case
// 15s into a 3-minute poll and blamed audit for an ingress hiccup.
func TryAuditEvents(c *Client, sandboxID string, q AuditQuery) (AuditPage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return c.AuditPageFor(ctx, sandboxID, q)
}

// AllAuditPages walks every page via next_cursor and returns the flattened
// history.
//
// maxPages bounds a server that keeps handing back a cursor, and a cursor that
// repeats is an immediate error rather than a loop: both are pagination bugs
// that would otherwise hang the suite instead of failing one use case, and a
// hung run costs the whole fleet's uptime, not one red row.
func (c *Client) AllAuditPages(ctx context.Context, sandboxID string, pageSize, maxPages int) ([]auditlog.Event, error) {
	var all []auditlog.Event
	q := AuditQuery{Limit: pageSize}
	for i := 0; i < maxPages; i++ {
		// The page budget bounds the number of REQUESTS; the context bounds
		// the TIME. Without the second, a flaky edge multiplies each page's
		// retries by maxPages and the walk outlives the suite itself — which
		// is how UC-149 hung past the 60m test timeout.
		if err := ctx.Err(); err != nil {
			return all, fmt.Errorf("audit pagination for %s stopped after %d page(s): %w", sandboxID, i, err)
		}
		page, err := c.AuditPageFor(ctx, sandboxID, q)
		if err != nil {
			return all, err
		}
		all = append(all, page.Events...)
		if page.NextCursor == "" {
			return all, nil
		}
		if page.NextCursor == q.Cursor {
			return all, fmt.Errorf("audit pagination for %s did not advance: cursor %q repeated", sandboxID, page.NextCursor)
		}
		q.Cursor = page.NextCursor
	}
	return all, fmt.Errorf("audit pagination for %s did not terminate within %d pages", sandboxID, maxPages)
}

// AllAuditEvents is the fatal wrapper around AllAuditPages.
func AllAuditEvents(t *testing.T, c *Client, sandboxID string, pageSize, maxPages int) []auditlog.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	events, err := c.AllAuditPages(ctx, sandboxID, pageSize, maxPages)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// CountAuditEvents counts events whose Kind matches.
func CountAuditEvents(events []auditlog.Event, kind string) int {
	n := 0
	for _, ev := range events {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

// AssertNoPlaintext fails the test if any secret appears in haystack under any
// encoding a leak plausibly takes.
//
// One place knows every shape, deliberately. A per-use-case `strings.Contains`
// check catches only the raw form, and the interesting leaks are the ones that
// went through a JSON encoder, a base64 envelope or a URL query on the way out
// — exactly the paths that make a value stop looking like itself. what names
// the haystack so a failure says where the leak was, not just that there was
// one.
func AssertNoPlaintext(t *testing.T, what string, haystack string, secrets ...string) {
	t.Helper()
	if form, ok := FindPlaintextLeak(haystack, secrets...); ok {
		// Never print the secret itself: this runs against live deployments
		// and the output lands in a CI log and a published report.
		t.Fatalf("%s leaked a secret in %s form (haystack %d bytes)", what, form, len(haystack))
	}
}

// FindPlaintextLeak returns the name of the first encoding under which a
// secret appears in haystack. Separated from the assertion so the encoding
// table itself is unit-testable offline — this is the one piece of the suite
// whose bugs are silent, because a form it fails to check is a leak that
// reports as a pass.
func FindPlaintextLeak(haystack string, secrets ...string) (string, bool) {
	for _, s := range secrets {
		if strings.TrimSpace(s) == "" {
			continue
		}
		forms := plaintextForms(s)
		// Deterministic order, so the reported form does not vary run to run.
		for _, form := range sortedKeys(forms) {
			if enc := forms[form]; enc != "" && strings.Contains(haystack, enc) {
				return form, true
			}
		}
	}
	return "", false
}

// plaintextForms returns the encodings a secret could survive into an output
// as. Keep this exhaustive rather than clever — a missing form is a leak the
// sweep will not see.
func plaintextForms(s string) map[string]string {
	forms := map[string]string{
		"raw":          s,
		"base64-std":   base64.StdEncoding.EncodeToString([]byte(s)),
		"base64-raw":   base64.RawStdEncoding.EncodeToString([]byte(s)),
		"base64-url":   base64.URLEncoding.EncodeToString([]byte(s)),
		"hex":          hex.EncodeToString([]byte(s)),
		"url-query":    url.QueryEscape(s),
		"url-path":     url.PathEscape(s),
		"json-escaped": jsonInner(s),
	}
	// A JSON-escaped value identical to the raw one adds nothing and would
	// report the same hit twice under two names.
	if forms["json-escaped"] == s {
		delete(forms, "json-escaped")
	}
	if forms["url-query"] == s {
		delete(forms, "url-query")
	}
	if forms["url-path"] == s {
		delete(forms, "url-path")
	}
	return forms
}

// jsonInner returns the JSON string encoding of s without its quotes, which is
// the form a secret takes when it is nested inside a larger serialized body.
func jsonInner(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}

// SortedCopy returns a sorted copy, for comparing holder sets the server did
// not sort (e.g. one assembled from several reads).
func SortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// itestEnvOverrideFile and itestEnvDropIn are where WithNodeEnv puts its
// overrides.
//
// A separate drop-in, never an edit to cluster.env. systemd applies
// EnvironmentFile assignments in order and the last one wins, and drop-ins load
// in lexical filename order, so "zz-" lands after cluster-init's "cluster.conf"
// and after the base sandboxd.env. Restoring is then a file delete, which
// cannot half-succeed — whereas an in-place edit of cluster.env that is
// interrupted (a test timeout, a killed run) leaves a node holding a corrupted
// cluster identity that no later test can repair.
const (
	itestEnvOverrideFile = "/etc/sandboxd/itest-override.env"
	itestEnvDropIn       = "/etc/systemd/system/sandboxd.service.d/zz-itest-override.conf"
)

// KillNodeDaemon stops sandboxd on a node and returns a restore func.
//
// This is the portable way to kill an owner. EC2 stop-instances does NOT
// work on the spot instances the cluster scenarios use:
//
//	UnsupportedOperation: You can't stop the Spot Instance '...' because it
//	is associated with a one-time Spot Instance request.
//
// UC-117 failed on exactly that the first time it ran — the kill never
// happened, so nothing failed over and the case reported a product problem
// that was really an AWS API constraint. The hetero scenarios are
// on-demand, which is why the design never hit it.
//
// Stopping the daemon is also the fault these cases actually model: SWIM
// marks the owner dead and placement reassigns. Since C8 a stop announces a
// restart, so the leader waits SB_CLUSTER_RESTART_WINDOW (120 s) instead of
// the 30 s grace before it reassigns; the failover deadlines here are
// minutes. A case that times the failover against the grace crashes the
// daemon instead (CrashStopSandboxdScript, as chaosHardKill does). The box keeps answering
// SSH, which is what makes the restore reliable — and a restore that works
// is worth more here than fidelity to a power cut, because a node this
// suite cannot bring back poisons every case after it.
//
// The node leaves the API pool once its daemon is stopped (MarkNodeDown),
// as it would leave a health-checked load balancer's pool, so the case's own
// polls reach a surviving node instead of 502ing through the victim's Caddy
// for the whole outage. It rejoins the pool only after the restart AND the
// rejoin check succeed; a node that did not come back stays out of it.
func KillNodeDaemon(t *testing.T, node IntegrationNode) func() {
	t.Helper()
	RequireNodeSSH(t, node)
	target, _ := SSHTarget(node)

	if out, err := SSHRun(t, target, "sudo systemctl stop sandboxd"); err != nil {
		t.Fatalf("stop sandboxd on %s: %v\n%s", node.Name, err, out)
	}
	MarkNodeDown(node.PublicIP)
	restored := false
	return func() {
		if restored {
			return
		}
		restored = true
		if out, err := SSHRun(t, target, "sudo systemctl start sandboxd"); err != nil {
			t.Errorf("RESTORE FAILED: sandboxd is left stopped on %s and every later case in this run is suspect: %v\n%s", node.Name, err, out)
			return
		}
		if NodeRejoinCheck != nil {
			if err := NodeRejoinCheck(t, node); err != nil {
				t.Errorf("RESTORE FAILED on %s — restarted but did not rejoin: %v", node.Name, err)
				return
			}
		}
		MarkNodeUp(node.PublicIP)
	}
}

// PickRestartableNode returns a node it is SAFE to restart.
//
// Not the seed, where there is any alternative. Restarting the seed of a
// SWIM cluster orphans the joiners into their own partition and they do NOT
// heal: the live S2 run left node1 seeing only itself while nodes 2 and 3
// gossiped happily with each other, and every subsequent create failed
// "cluster: peer InternalURL required (mTLS fail-closed)".
//
// PickSSHNode deliberately PREFERS the seed — it is the right choice for
// reading state — so every case that restarts a node and reached for it was
// picking the one node that breaks the cluster.
//
// That product bug is fixed (internal/cluster/gossip_peer_cache.go, proven by
// UC-170); sparing the seed remains the right default so a case not about
// the control plane is not charged for a seed rejoin.
//
// On a single node there is nothing to orphan, so the seed is returned.
//
// Not the ingress either, where there is any alternative. On the hetero
// topology the first non-seed node in the target list is ingress-1 — the only
// public entry point — so "restart a joiner" meant "take the front door
// down": T18 scenario 1 restarted it for one case after another, and every
// create in between answered 502. A worker (or a mixed node) is the victim
// whose absence costs one member and nothing else.
func PickRestartableNode(targets *IntegrationTargets) (IntegrationNode, bool) {
	if targets == nil {
		return IntegrationNode{}, false
	}
	// Lower rank = safer to restart.
	rank := func(n IntegrationNode) int {
		switch {
		case n.Seed:
			return 3
		case strings.EqualFold(strings.TrimSpace(n.Role), "ingress"):
			return 2
		case strings.EqualFold(strings.TrimSpace(n.Role), "server"):
			return 1 // a non-seed voter: 2 of 3 keep quorum, but still a voter
		default:
			return 0 // worker, mixed, or unspecified
		}
	}
	var best IntegrationNode
	bestRank, found := 4, false
	for _, n := range targets.Nodes {
		if _, ok := SSHTarget(n); !ok {
			continue
		}
		if r := rank(n); r < bestRank {
			best, bestRank, found = n, r, true
		}
	}
	return best, found
}

// NodeRejoinCheck, when set, must block until the node is fully back in
// service — not merely until its unit is active.
//
// This exists because "systemctl is-active" is a lie at cluster scope. A
// restarted sandboxd is active seconds before it has rejoined SWIM and
// re-advertised its InternalURL, and during that window placement can pick
// it and every create fails "cluster: peer InternalURL required (mTLS
// fail-closed)".
//
// The live S2 run is what proved it: UC-137/148/149 restart a node, test
// files run in alphabetical order so they land before cluster_test.go, and
// TestClusterForms then found 2 of 3 members. 79 cases failed — nearly every
// sandbox create in the suite, including long-standing ones that have
// nothing to do with secrets. A helper that degrades the fleet and returns
// is worse than one that fails.
//
// The suite sets this in TestMain; the harness stays cluster-agnostic.
var NodeRejoinCheck func(t *testing.T, node IntegrationNode) error

// NodeBootResult is what a node did when restarted under an env override.
//
// Started is false for the boot-gate cases (§I), which is a PASS there, not an
// infrastructure failure — so the restart itself must not be fatal and the
// refusal message has to be observable. Journal carries it.
type NodeBootResult struct {
	Started bool
	Status  string
	Journal string
}

// RefusedWith reports whether the node refused to start AND the journal names
// the given reason. Both halves matter: a node that failed to start for an
// unrelated reason (a bad binary, a full disk) would otherwise satisfy a
// boot-gate assertion that only checked Started==false.
func (r NodeBootResult) RefusedWith(substr string) bool {
	return !r.Started && strings.Contains(r.Journal, substr)
}

// WithNodeEnv sets env vars on one node, restarts sandboxd, runs fn with the
// boot outcome, and ALWAYS restores the original configuration.
//
// The restore is the whole point. §I deliberately boots nodes with configs the
// enterprise validator refuses, and a case that fails partway through — an
// assertion, a timeout, a panic — must not leave a node down: every later use
// case in the run would fail against a degraded fleet, and the reported cause
// would be whatever ran next rather than what actually broke. The restore runs
// from a defer, so it survives t.Fatal (which is a runtime.Goexit) and panics
// alike, and a restore that itself fails is reported loudly because a stranded
// node invalidates the rest of the run.
//
// Setting no variables is allowed and means "restart the node unchanged",
// which is how UC-159 checks that a node rejoins cleanly.
//
// The node is out of the API pool (MarkNodeDown) from each restart until it
// is active and has rejoined, so a refused boot is invisible to fn's API
// requests the way it would be behind a health-checked load balancer.
func WithNodeEnv(t *testing.T, node IntegrationNode, kv map[string]string, fn func(NodeBootResult)) {
	t.Helper()
	// Before the mutation, not after: an unreachable node must skip cleanly
	// rather than fail the apply and then fail the restore too, which reads
	// as "the node was left down" when nothing was ever changed.
	RequireNodeSSH(t, node)
	target, ok := SSHTarget(node)
	if !ok {
		t.Fatalf("node %s has no SSH address", node.Name)
	}

	// Restore first, defer second, apply third: registering the cleanup before
	// the mutation means a failure inside the apply itself is still cleaned up.
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		// reset-failed first: a refused config crash-loops the unit into
		// systemd's start limit, and a limited unit ignores `restart` until
		// the counter is cleared. T18 lost ingress-1 — and every create
		// after it (502) — to a restore that removed the bad override and
		// then asked a start-limited unit to start.
		out, err := SSHRun(t, target, "sudo rm -f "+itestEnvDropIn+" "+itestEnvOverrideFile+
			" && sudo systemctl daemon-reload && sudo systemctl reset-failed sandboxd && sudo systemctl restart sandboxd")
		// Out of the API pool until it is back. Marked whatever the command
		// returned: a restore that failed partway leaves the node in a state
		// nobody checked, and an unchecked node stays out of rotation the
		// way it would fail a load balancer's health check.
		MarkNodeDown(node.PublicIP)
		if err != nil {
			t.Errorf("RESTORE FAILED on %s — the node may be left down and the rest of this run is suspect: %v\n%s", node.Name, err, out)
			return
		}
		if !awaitUnitActive(t, target, "sandboxd", 3*time.Minute) {
			t.Errorf("RESTORE FAILED on %s — sandboxd did not come back active after the override was removed; the rest of this run is suspect", node.Name)
			return
		}
		// Active is not the same as back in the cluster. Returning here with
		// the node still outside the member list hands every later case a
		// degraded fleet, and the report blames whichever one runs next.
		if NodeRejoinCheck != nil {
			if err := NodeRejoinCheck(t, node); err != nil {
				t.Errorf("RESTORE FAILED on %s — the unit is active but the node has not rejoined: %v. Every later case in this run is suspect.", node.Name, err)
				return
			}
		}
		MarkNodeUp(node.PublicIP)
	}
	defer restore()

	if err := applyNodeEnvOverride(t, target, kv); err != nil {
		t.Fatalf("apply env override on %s: %v", node.Name, err)
	}

	// The restart is expected to fail for the boot-gate cases, so its exit
	// status is information, not an error. systemctl restart blocks until the
	// unit settles either way.
	_, _ = SSHRun(t, target, "sudo systemctl restart sandboxd")
	// A refused boot leaves the node down for all of fn, and even a good one
	// is down until it has rejoined: out of the API pool meanwhile, so fn's
	// requests are not 502s from this node's Caddy.
	MarkNodeDown(node.PublicIP)
	res := NodeBootResult{Started: awaitUnitActive(t, target, "sandboxd", 90*time.Second)}
	// When the node came up, wait for it to be usable before fn runs — a
	// case that asserts against a node still outside the cluster measures
	// the rejoin window, not what it set out to test.
	if res.Started {
		rejoined := true
		if NodeRejoinCheck != nil {
			if err := NodeRejoinCheck(t, node); err != nil {
				t.Logf("node %s is active but not yet fully rejoined under the override, so it stays out of the API pool: %v", node.Name, err)
				rejoined = false
			}
		}
		if rejoined {
			MarkNodeUp(node.PublicIP)
		}
	}
	status, _ := SSHRun(t, target, "sudo systemctl is-active sandboxd || true")
	res.Status = strings.TrimSpace(status)
	journal, _ := SSHRun(t, target, "sudo journalctl -u sandboxd --no-pager -n 120 || true")
	res.Journal = journal

	fn(res)
}

// awaitUnitActive polls systemctl is-active. It returns false rather than
// failing so callers can treat "did not start" as either an assertion or an
// error, depending on which they are testing.
func awaitUnitActive(t *testing.T, target, unit string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := SSHRun(t, target, "sudo systemctl is-active "+unit+" || true")
		// The LAST line, not the whole capture: SSHRun merges stderr, so any
		// banner or warning ssh emits would otherwise be compared against
		// "active" and never match, waiting out the full timeout and
		// reporting a healthy node as failed to start.
		switch lastNonEmptyLine(out) {
		case "active":
			return unitStaysActive(t, target, unit, unitStableWindow)
		case "failed":
			// Terminal: systemd has given up. Polling on would just burn the
			// remaining timeout for an answer that cannot change.
			return false
		}
		if err != nil {
			t.Logf("is-active %s on %s: %v", unit, target, err)
		}
		time.Sleep(unitPollInterval)
	}
	return false
}

// unitStableWindow is how long a unit must stay up to count as started.
// A variable so the harness's own tests need not wait it out.
var unitStableWindow = 20 * time.Second

// unitPollInterval is how often awaitUnitActive and unitStaysActive ask
// systemctl is-active. A package var, as holdersPollInterval is, so the
// offline tests need not sleep real seconds (fastPolls); the live suite
// keeps this value. A 2 s poll keeps a 20 s window ten polls long.
var unitPollInterval = 2 * time.Second

// unitStaysActive reports whether unit stays active, with no new restarts,
// for window. sandboxd is Type=simple with Restart=always: a daemon its boot
// gate refuses is "active" for the moment between each restart and its exit,
// and reading that one moment as a start made a held gate look like it
// failed OPEN (UC-265 on single-node-secrets-enterprise, where the journal
// showed "sandboxd exited with error: secret audit witness mismatch" on
// every restart).
func unitStaysActive(t *testing.T, target, unit string, window time.Duration) bool {
	t.Helper()
	restarts := func() string {
		out, _ := SSHRun(t, target, "systemctl show -p NRestarts --value "+unit+" || true")
		return lastNonEmptyLine(out)
	}
	before := restarts()
	for deadline := time.Now().Add(window); time.Now().Before(deadline); time.Sleep(unitPollInterval) {
		out, _ := SSHRun(t, target, "sudo systemctl is-active "+unit+" || true")
		if lastNonEmptyLine(out) != "active" {
			return false
		}
	}
	return restarts() == before
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PeerSecretProbe is the result of asking one node whether it holds a sealed
// copy, over the mTLS-gated internal route, using that node's OWN client
// certificate.
//
// This is the only way to answer "is the row actually on that node?". The
// operator holders view reports the recipient set the owner INTENDS; it cannot
// tell you whether the bytes arrived. A test that checks only the intent would
// pass against a fan-out that silently delivered nothing.
type PeerSecretProbe struct {
	Node   string
	Status int
	Err    error
	// HandshakeRejected means the connection was torn down before any HTTP
	// status existed — the server demanded a client certificate and got
	// none, so mTLS refused at the transport layer.
	//
	// For an AUTHENTICATED probe that is a failure (our own certificate
	// should work). For UC-114 it is the PASS: a refusal delivered below
	// HTTP is stronger than a 403, and treating it as a probe error hid
	// the product doing exactly the right thing.
	HandshakeRejected bool
}

// Present reports whether the node holds a copy. The route answers 200/204 for
// a held row and 404 for an absent one; anything else is neither and is
// reported as an error by the caller rather than silently read as "absent".
func (p PeerSecretProbe) Present() bool { return p.Status == 200 || p.Status == 204 }

// Refused reports an authentication or authorization rejection, which is
// distinct from both "holds it" and "does not hold it". The internal routes
// need an operator token AND a peer certificate; missing either answers 401,
// and reading that as "absent" would turn a broken probe into evidence that
// the fan-out was correctly scoped.
func (p PeerSecretProbe) Refused() bool { return p.Status == 401 || p.Status == 403 }

// Absent reports a definitive "this node does not hold it".
func (p PeerSecretProbe) Absent() bool { return p.Status == 404 }

// internalCurlPrefix sources the node's cluster env and builds a curl that
// presents the node's own client certificate. Run under sudo: node.key is
// 0600 root, which is the point of it.
// The peer certificate carries DNS SANs (aerolvm-cluster-node and
// node:<id>), but SB_CLUSTER_INTERNAL_ADVERTISE is an https://<ip>:port URL.
// Dialing the IP therefore fails hostname verification — curl exit 60,
// "SSL peer certificate ... not OK" — which is what UC-112 reported as a
// probe error on a perfectly good listener.
//
// --resolve maps the certificate's own hostname onto that IP, so the CA and
// the hostname BOTH verify. Disabling verification with -k would have hidden
// the very property UC-151/153 exist to prove.
// sandboxd.env is sourced too, for SB_PAT_TOKEN: the internal routes are
// internalOp = op(withInternalMTLS(...)), so they need BOTH an operator
// token and a peer certificate. Sending only the certificate answers 401,
// which reads like a rejected identity when it is really a missing header.
const internalCurlPrefix = `sudo bash -c 'set -a; . /etc/sandboxd/sandboxd.env 2>/dev/null || true; . /etc/sandboxd/cluster.env; set +a; ` +
	`base="${SB_CLUSTER_INTERNAL_ADVERTISE%/}"; ` +
	`hostport="${base#https://}"; ip="${hostport%%:*}"; port="${hostport##*:}"; ` +
	`base="https://aerolvm-cluster-node:$port"; ` +
	`curl -sS -o /dev/null -w "\nPROBE_CODE=%{http_code}\n" --max-time 20 --resolve "aerolvm-cluster-node:$port:$ip" `

// peerProbeCredentials is what an AUTHENTICATED peer call must carry: the
// operator token and the node's own client certificate. internalOp is
// op(withInternalMTLS(...)) — either one missing answers 401.
const peerProbeCredentials = `-H "Authorization: Bearer $SB_PAT_TOKEN" ` +
	`--cert "$SB_CLUSTER_TLS_DIR/node.crt" --key "$SB_CLUSTER_TLS_DIR/node.key" --cacert "$SB_CLUSTER_TLS_DIR/ca.crt" `

// probeCurlSuffix closes the `bash -c` and appends curl's OWN exit code.
//
// A refused TLS handshake and a broken probe both produce http_code 000 with
// empty-ish output, and only the first is a pass for UC-114. Guessing from
// emptiness would let `curl: command not found` read as "the server refused
// me" — the exact false pass this suite exists to prevent. curl's exit code
// separates them without ambiguity: 35/56/58/60 are TLS/connection failures,
// 127/2 are a broken invocation.
//
// Both values are emitted as NAMED markers rather than as trailing fields.
// curl -sS writes its own diagnostics into the same stream, so "the last
// whitespace-separated field" is not the status:
//
//	curl: (00056) OpenSSL SSL_read: … tlsv13 alert certificate required
//
// landed next to the code and the parser read a status of "". A marker
// cannot collide with curl's prose.
const probeCurlSuffix = `; printf "\nPROBE_RC=%s\n" "$?"'`

// curlTLSRejectionExits are the exit codes that mean "the peer would not
// complete a TLS conversation with this identity". 56 (failure receiving
// network data) is what a server demanding a client certificate produces
// when none is offered: it tears the connection down mid-handshake.
var curlTLSRejectionExits = map[int]bool{35: true, 56: true, 58: true, 60: true, 77: true}

// ProbePeerSecret asks node whether it holds the sealed row for a sandbox at
// or above minGeneration.
//
// min_generation and incarnation_id are REQUIRED by the handler
// (clusterInternalSecretHead): it answers 400 "invalid min_generation"
// without them, which the first version of this probe hit on every call
// because it sent neither. They are not decoration — "does this node hold a
// copy" is only meaningful for a specific incarnation at a specific
// generation, since a reseal supersedes the previous one and a recreated
// sandbox id is a different tenancy.
//
// Both come straight off the holders view, so a caller cannot ask a question
// the cluster would answer inconsistently.
func ProbePeerSecret(t *testing.T, node IntegrationNode, view SecretHoldersView) PeerSecretProbe {
	t.Helper()
	RequireNodeSSH(t, node)
	target, ok := SSHTarget(node)
	if !ok {
		return PeerSecretProbe{Node: node.Name, Err: fmt.Errorf("node %s has no SSH address", node.Name)}
	}
	gen := view.SealGeneration
	if gen < 1 {
		// The handler rejects <= 0. A view with no generation means the
		// caller probed before the seal landed; say that rather than send a
		// request that answers 400 and reads as "not held".
		return PeerSecretProbe{Node: node.Name, Err: fmt.Errorf("holders view for %s has seal_generation %d; nothing to probe for yet", view.SandboxID, gen)}
	}
	q := fmt.Sprintf("?min_generation=%d&incarnation_id=%s", gen, url.QueryEscape(view.IncarnationID))
	script := internalCurlPrefix + peerProbeCredentials +
		`-I "$base/v1/cluster/internal/secrets/` + view.SandboxID + q + `"` + probeCurlSuffix
	out, err := SSHRun(t, target, script)
	return peerProbeFromOutput(node.Name, out, err)
}

// ProbePeerSecretUnauthenticated makes the same request WITHOUT a client
// certificate, from the same node. The identity, not the network position, is
// what must be refused: a caller that can reach the port is not thereby
// entitled to the fleet's sealed material.
func ProbePeerSecretUnauthenticated(t *testing.T, node IntegrationNode, view SecretHoldersView, bearer string) PeerSecretProbe {
	t.Helper()
	RequireNodeSSH(t, node)
	target, ok := SSHTarget(node)
	if !ok {
		return PeerSecretProbe{Node: node.Name, Err: fmt.Errorf("node %s has no SSH address", node.Name)}
	}
	auth := ""
	if bearer != "" {
		auth = `-H "Authorization: Bearer ` + bearer + `" `
	}
	q := fmt.Sprintf("?min_generation=%d&incarnation_id=%s", maxInt64(view.SealGeneration, 1), url.QueryEscape(view.IncarnationID))
	script := internalCurlPrefix + `--cacert "$SB_CLUSTER_TLS_DIR/ca.crt" ` + auth +
		`-I "$base/v1/cluster/internal/secrets/` + view.SandboxID + q + `"` + probeCurlSuffix
	out, err := SSHRun(t, target, script)
	return peerProbeFromOutput(node.Name, out, err)
}

// peerProbeFromOutput turns curl's status output into a probe. A curl that
// could not connect at all is an error, NOT a 0 status read as "absent".
func peerProbeFromOutput(nodeName, out string, err error) PeerSecretProbe {
	p := PeerSecretProbe{Node: nodeName, Err: err}

	code, haveCode := probeMarkerInt(out, "PROBE_CODE=")
	curlExit, haveExit := probeMarkerInt(out, "PROBE_RC=")
	if !haveCode && !haveExit {
		if p.Err == nil {
			p.Err = fmt.Errorf("peer probe on %s produced no PROBE_CODE/PROBE_RC marker (output %q)", nodeName, out)
		}
		return p
	}
	p.Status = code

	if code != 0 {
		// A transport error alongside a real HTTP status is curl's exit code
		// for the status itself; the status is the answer.
		p.Err = nil
		return p
	}

	// No HTTP status came back. Whether that is a refusal or a broken probe
	// is curl's exit code to say, not ours to infer.
	if haveExit && curlTLSRejectionExits[curlExit] {
		p.HandshakeRejected = true
		if p.Err == nil {
			p.Err = fmt.Errorf("peer probe on %s: TLS refused (curl exit %d)", nodeName, curlExit)
		}
		return p
	}
	if p.Err == nil {
		p.Err = fmt.Errorf("peer probe on %s could not connect (curl exit %d, no HTTP status)", nodeName, curlExit)
	}
	return p
}

// probeMarkerInt reads the LAST occurrence of a NAME=<int> marker. Last, not
// first, because sourcing the node's env files can echo before curl runs.
func probeMarkerInt(out, marker string) (int, bool) {
	idx := strings.LastIndex(out, marker)
	if idx < 0 {
		return 0, false
	}
	rest := out[idx+len(marker):]
	end := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' })
	if end == 0 {
		return 0, false
	}
	if end > 0 {
		rest = rest[:end]
	}
	v, convErr := strconv.Atoi(strings.TrimSpace(rest))
	if convErr != nil {
		return 0, false
	}
	return v, true
}

// WithClusterEnv applies an env override to EVERY SSH-reachable node and
// restores them all, seed first in both directions.
//
// Seed-first is not cosmetic. Rolling-restarting all three SWIM members with
// the seed LAST once split a live cluster 2+1: the joiners came up while the
// seed was still down, found no one to gossip with, and orphaned themselves;
// recovery needed a second restart of the joiners. Bringing the seed back
// first means every joiner always has a live rendezvous to rejoin.
//
// fn runs once, after every node has been restarted, and receives the per-node
// boot outcomes keyed by node name. A node whose boot was refused stays out
// of the API pool (MarkNodeDown) while fn runs.
func WithClusterEnv(t *testing.T, targets *IntegrationTargets, kv map[string]string, fn func(map[string]NodeBootResult)) {
	t.Helper()
	if targets == nil {
		t.Fatal("nil integration targets; run via integration-tests/run.sh")
	}
	nodes := seedFirst(targets.Nodes)
	if len(nodes) == 0 {
		t.Fatal("no SSH-reachable nodes to configure")
	}

	// Seed first in BOTH directions, applied explicitly rather than by
	// nesting WithNodeEnv calls.
	//
	// Nesting looked tidy and was wrong: nested defers unwind LIFO, so with
	// [seed, j1, j2] the restore order is j2, j1, seed — seed LAST, which is
	// the exact ordering that orphans the joiners. They come back, find no
	// seed, and form their own partition; when the seed finally restarts it
	// re-bootstraps standalone (SB_CLUSTER_BOOTSTRAP=true) and never rejoins
	// them. The live S2 cluster ended 1+2 that way, and restarting the lone
	// seed did not heal it — only restarting the joiners does.
	//
	// So the restores run seed-first too, from one deferred loop.
	results := make(map[string]NodeBootResult, len(nodes))
	restored := false
	restoreAll := func() {
		if restored {
			return
		}
		restored = true
		for _, n := range nodes { // seed first
			target, ok := SSHTarget(n)
			if !ok {
				continue
			}
			out, err := SSHRun(t, target, "sudo rm -f "+itestEnvDropIn+" "+itestEnvOverrideFile+
				" && sudo systemctl daemon-reload && sudo systemctl reset-failed sandboxd && sudo systemctl restart sandboxd")
			MarkNodeDown(n.PublicIP)
			if err != nil {
				t.Errorf("RESTORE FAILED on %s — the rest of this run is suspect: %v\n%s", n.Name, err, out)
				continue
			}
			if !awaitUnitActive(t, target, "sandboxd", 3*time.Minute) {
				t.Errorf("RESTORE FAILED on %s — sandboxd did not come back active", n.Name)
				continue
			}
			if NodeRejoinCheck != nil {
				if err := NodeRejoinCheck(t, n); err != nil {
					t.Errorf("RESTORE FAILED on %s — active but not rejoined: %v", n.Name, err)
					continue
				}
			}
			MarkNodeUp(n.PublicIP)
		}
	}
	defer restoreAll()

	for _, n := range nodes { // seed first
		target, ok := SSHTarget(n)
		if !ok {
			continue
		}
		if err := applyNodeEnvOverride(t, target, kv); err != nil {
			t.Fatalf("apply env override on %s: %v", n.Name, err)
		}
		_, _ = SSHRun(t, target, "sudo systemctl restart sandboxd")
		MarkNodeDown(n.PublicIP)
		res := NodeBootResult{Started: awaitUnitActive(t, target, "sandboxd", 90*time.Second)}
		// Back in the API pool once the unit holds active, which is when a
		// /health check would pass. There is deliberately no rejoin wait
		// here: the fleet restarts back to back, as it always has, and a
		// rejoin wait per node would turn this into a rolling restart.
		if res.Started {
			MarkNodeUp(n.PublicIP)
		}
		status, _ := SSHRun(t, target, "sudo systemctl is-active sandboxd || true")
		res.Status = lastNonEmptyLine(status)
		journal, _ := SSHRun(t, target, "sudo journalctl -u sandboxd --no-pager -n 120 || true")
		res.Journal = journal
		results[n.Name] = res
	}

	fn(results)
}

// seedFirst returns the SSH-reachable nodes with the seed at the front.
func seedFirst(in []IntegrationNode) []IntegrationNode {
	var seeds, rest []IntegrationNode
	for _, n := range in {
		if _, ok := SSHTarget(n); !ok {
			continue
		}
		if n.Seed {
			seeds = append(seeds, n)
		} else {
			rest = append(rest, n)
		}
	}
	return append(seeds, rest...)
}

// The audit receiver (integration-tests/cmd/audit-receiver) runs as a systemd
// unit on one node and serves HTTPS, because enterprise mode refuses a plain
// http webhook URL.
//
// The suite reaches it over SSH + loopback rather than across the network.
// That needs no security-group opening, no DNS, and no second TLS trust
// decision in the test process — and the receiver's control endpoints
// (/_probe, /_stats, /_chaos) are deliberately unauthenticated, so not
// exposing them to the internet is the point.
const receiverUnitFile = "/etc/systemd/system/aerol-audit-receiver.service"

// FindReceiverNode returns the node running the audit receiver.
func FindReceiverNode(t *testing.T, targets *IntegrationTargets) (IntegrationNode, bool) {
	t.Helper()
	if targets == nil {
		return IntegrationNode{}, false
	}
	// Seed first: that is where the mixed scenarios put it.
	//
	// An unreachable fleet must not be reported as "no receiver provisioned"
	// — those are different facts and the caller skips with a different
	// message — so the reachability probe runs first and short-circuits.
	for _, node := range seedFirst(targets.Nodes) {
		target, _ := SSHTarget(node)
		if reachable, _, _ := probeNodeSSH(t, target); !reachable {
			continue
		}
		out, err := SSHRun(t, target, "test -f "+receiverUnitFile+" && echo YES || echo NO")
		if err == nil && strings.Contains(out, "YES") {
			return node, true
		}
	}
	return IntegrationNode{}, false
}

// ReceiverRequest runs an HTTP request against the audit receiver from the
// node it runs on. Returns the body.
//
// --insecure is correct here and nowhere else: the request never leaves the
// loopback interface, and the receiver's certificate is issued for the
// `aerol-audit-receiver` /etc/hosts alias rather than for 127.0.0.1. What is
// being tested is the exporter's delivery, not this curl's trust chain.
func ReceiverRequest(t *testing.T, node IntegrationNode, method, path string) (string, error) {
	t.Helper()
	RequireNodeSSH(t, node)
	target, ok := SSHTarget(node)
	if !ok {
		return "", fmt.Errorf("node %s has no SSH address", node.Name)
	}
	script := `sudo bash -c 'port=$(grep -o -- "--addr :[0-9]*" ` + receiverUnitFile + ` | head -1 | cut -d: -f2); ` +
		`[ -n "$port" ] || { echo "NOPORT" >&2; exit 4; }; ` +
		`curl -sS --insecure --max-time 30 -X ` + method + ` "https://127.0.0.1:$port` + path + `"'`
	out, err := SSHRun(t, target, script)
	if err != nil {
		return out, fmt.Errorf("receiver %s %s on %s: %w (%s)", method, path, node.Name, err, strings.TrimSpace(out))
	}
	return out, nil
}

// ReceiverStats is GET /_stats on the audit receiver.
type ReceiverStats struct {
	Batches    int `json:"batches"`
	Records    int `json:"records"`
	Duplicates int `json:"duplicates"`
	Rejected   int `json:"rejected"`
	FailNext   int `json:"fail_next"`
}

// ReceiverStatsFor reads the receiver's counters.
func ReceiverStatsFor(t *testing.T, node IntegrationNode) (ReceiverStats, error) {
	t.Helper()
	var st ReceiverStats
	body, err := ReceiverRequest(t, node, "GET", "/_stats")
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &st); err != nil {
		return st, fmt.Errorf("decode receiver stats %q: %w", strings.TrimSpace(body), err)
	}
	return st, nil
}

// ReceiverRecords reads the last n records the receiver accepted.
func ReceiverRecords(t *testing.T, node IntegrationNode, n int) ([]auditlog.Event, error) {
	t.Helper()
	body, err := ReceiverRequest(t, node, "GET", "/_probe/"+strconv.Itoa(n))
	if err != nil {
		return nil, err
	}
	var out []auditlog.Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &out); err != nil {
		return nil, fmt.Errorf("decode receiver records: %w", err)
	}
	return out, nil
}

// AwaitReceiverRecords polls until pred is satisfied by the receiver's last n
// records, so a case asserts on delivery rather than on timing.
func AwaitReceiverRecords(t *testing.T, node IntegrationNode, n int, timeout time.Duration, pred func([]auditlog.Event) bool) []auditlog.Event {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []auditlog.Event
	var lastErr error
	for time.Now().Before(deadline) {
		recs, err := ReceiverRecords(t, node, n)
		if err == nil {
			last, lastErr = recs, nil
			if pred(recs) {
				return recs
			}
		} else {
			lastErr = err
		}
		time.Sleep(5 * time.Second)
	}
	if lastErr != nil {
		t.Fatalf("the receiver never delivered records satisfying the predicate within %s; last error: %v", timeout, lastErr)
	}
	t.Fatalf("the receiver never delivered records satisfying the predicate within %s (%d records seen)", timeout, len(last))
	return last
}

// sshReachable caches, per node, whether this machine can actually SSH in.
// One probe per node per run: the answer cannot change mid-run, and a failing
// SSH costs the connect timeout every time it is retried.
var (
	sshReachableMu sync.Mutex
	sshReachable   = map[string]bool{}
)

// RequireNodeSSH skips the test unless this machine can SSH into the node.
//
// Roughly a third of the security use cases inspect state that has no API:
// the sealed row on a peer, the on-disk store, the workerd jail, the audit
// JSONL. Without node access they cannot be evaluated at all — and that is a
// fact about the OPERATOR'S machine, not about the product. Reporting it as a
// red row sends whoever reads the matrix looking for a defect that is not
// there; reporting it as a silent pass is worse.
//
// So it is a skip, and the message names the exact cause and the fix. The
// report then shows ⚪ "could not reach the fleet" rather than a green cell
// for an assertion that never ran.
func RequireNodeSSH(t *testing.T, node IntegrationNode) {
	t.Helper()
	target, ok := SSHTarget(node)
	if !ok {
		t.Skipf("node %s has no SSH address in the Terraform targets", node.Name)
	}
	if reachable, out, err := probeNodeSSH(t, target); !reachable {
		t.Skipf("no SSH access to %s (%s): %v. This case inspects node state that has no API — the sealed row on a peer, the on-disk store, the workerd jail, the audit JSONL — so it cannot be evaluated from here. Set AEROL_SSH_IDENTITY_FILE to the private key matching the deployment's ssh_public_key_path (Terraform defaults to ~/.ssh/id_rsa.pub), or add that key to your agent.\n%s",
			node.Name, target, err, strings.TrimSpace(out))
	}
}

// NodeSSHReachable reports whether node answers SSH from here, without the
// skip RequireNodeSSH does: for a case that can still run without that
// node, only with a weaker check (a fresh token awaited on the API domain
// alone, say).
func NodeSSHReachable(t *testing.T, node IntegrationNode) bool {
	t.Helper()
	target, ok := SSHTarget(node)
	if !ok {
		return false
	}
	reachable, _, _ := probeNodeSSH(t, target)
	return reachable
}

// probeNodeSSH runs the reachability probe once per target and caches the
// answer. Separated from RequireNodeSSH so the decision can be tested without
// a t.Skip, which a parent test cannot observe.
func probeNodeSSH(t *testing.T, target string) (reachable bool, out string, err error) {
	t.Helper()
	sshReachableMu.Lock()
	cached, seen := sshReachable[target]
	sshReachableMu.Unlock()
	if seen {
		return cached, "", nil
	}
	out, err = SSHRun(t, target, "echo aerol-ssh-ok")
	reachable = err == nil && strings.Contains(out, "aerol-ssh-ok")
	sshReachableMu.Lock()
	sshReachable[target] = reachable
	sshReachableMu.Unlock()
	return reachable, out, err
}

// lastNonEmptyLine returns the final non-blank line of a command's output.
// Every parse of an SSH result goes through this rather than trusting the
// whole capture, because SSHRun merges stderr.
func lastNonEmptyLine(out string) string {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if v := strings.TrimSpace(lines[i]); v != "" {
			return v
		}
	}
	return ""
}

// applyNodeEnvOverride writes the transient drop-in and reloads systemd. It
// does NOT restart the unit — the caller decides when, because the cluster
// helper must sequence restarts seed-first across several nodes.
func applyNodeEnvOverride(t *testing.T, target string, kv map[string]string) error {
	t.Helper()
	var b strings.Builder
	b.WriteString("# Written by the integration suite. Transient.\n")
	for _, k := range sortedKeys(kv) {
		// No quoting: systemd EnvironmentFile takes the rest of the line
		// verbatim, and quoting here would make the value arrive with quotes.
		fmt.Fprintf(&b, "%s=%s\n", k, kv[k])
	}
	script := fmt.Sprintf(`set -e
sudo install -d -m 0755 /etc/systemd/system/sandboxd.service.d
sudo install -d -m 0750 /etc/sandboxd
sudo tee %s >/dev/null <<'AEROL_ITEST_ENV'
%sAEROL_ITEST_ENV
sudo chmod 0600 %s
sudo tee %s >/dev/null <<'AEROL_ITEST_DROPIN'
[Service]
EnvironmentFile=%s
AEROL_ITEST_DROPIN
sudo systemctl daemon-reload`, itestEnvOverrideFile, b.String(), itestEnvOverrideFile, itestEnvDropIn, itestEnvOverrideFile)

	if out, err := SSHRun(t, target, script); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
