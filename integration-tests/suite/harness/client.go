package harness

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	microvm "github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// DefaultImage is the small, always-available image used by lifecycle/network
// use cases that don't care what runs inside. It is the ECR Public copy of
// Docker's official alpine:3.20 (the same digest): Docker Hub limits
// anonymous pulls per IP, and a paid live run failed half way on
// toomanyrequests (#1793). run.sh pins the warm pools to the same image
// (lib/common.sh AEROL_TEST_IMAGE), since a create from any other name
// misses them; safety/test_images_test.go keeps the two equal.
const DefaultImage = "public.ecr.aws/docker/library/alpine:3.20"

// Client wraps the Go SDK so every test shares one configured client and the
// resource-hygiene helpers (unique naming + guaranteed cleanup). Using the
// real SDK is deliberate: the suite doubles as Go-SDK integration coverage.
type Client struct {
	sc     *Scenario
	sdk    *microvm.Client
	timing *serverTimingTransport
}

// NewClient builds a Client for the scenario. Fails the test immediately if the
// SDK can't be constructed — there's no point continuing without an API client.
func NewClient(t *testing.T, sc *Scenario) *Client {
	t.Helper()
	// Wrap the SDK's transport so we can read the server's self-reported create
	// duration (Server-Timing) without touching any create call. Transparent: it
	// only observes the response header, never alters the request or response.
	// The base is the shared API-pool transport, so a node a case took down
	// (MarkNodeDown) stops receiving this client's requests.
	timing := &serverTimingTransport{base: SharedTransport()}
	sdk, err := microvm.NewClientWithConfig(&sdktypes.MicroVMConfig{
		APIUrl:     sc.BaseURL,
		PATToken:   sc.PAT,
		HTTPClient: &http.Client{Transport: timing},
	})
	if err != nil {
		t.Fatalf("build SDK client: %v", err)
	}
	return &Client{sc: sc, sdk: sdk, timing: timing}
}

// LastServerCreateMS returns the server-reported create duration (ms) from the
// most recent create's Server-Timing header, then clears it. ok is false when
// the last create carried no such header (e.g. an older server). This lets a
// benchmark measure server-side create time, excluding client<->cluster network.
func (c *Client) LastServerCreateMS() (float64, bool) {
	return c.timing.takeCreateMS()
}

// LastCreateReadinessSource returns readiness;desc= from the latest create.
func (c *Client) LastCreateReadinessSource() (string, bool) {
	return c.timing.takeCreateReadinessSource()
}

// LastServerCreateStages returns every <name>;dur= Server-Timing pair from
// the most recent create (create, runtime_wait, fc_verify, fc_driver, …),
// then clears it. ok is false when the last create carried no header. The
// bench folds these into the per-stage breakdown of the JSON artifact.
func (c *Client) LastServerCreateStages() (map[string]float64, bool) {
	return c.timing.takeCreateStages()
}

// SDK exposes the underlying client for use cases that need a method this
// wrapper doesn't surface yet.
func (c *Client) SDK() *microvm.Client { return c.sdk }

// Require skips the test unless the scenario satisfies the use case's
// capabilities. The skip message names the missing capabilities so the report
// (and a human) can see exactly why it didn't run.
func Require(t *testing.T, sc *Scenario, ucID string, alsoCovers ...string) UseCase {
	t.Helper()
	uc, ok := Lookup(ucID)
	if !ok {
		t.Fatalf("unknown use case %q (not in registry)", ucID)
	}
	// Emit a stable marker so the report generator can map this (flat-named)
	// test back to its UC id. The tests aren't named TestX/UC-NN subtests, so
	// the id never reaches the test-event name; this log line — captured by
	// `go test -json` for pass/fail/skip alike — is how report/gen.go joins a
	// result row to its UC. Keep the "ucid=" prefix in sync with gen.go's regex.
	//
	// alsoCovers lets a parent test that fans out into UC-named subtests claim
	// those UCs too. Otherwise, when the parent is capability-skipped on its
	// primary UC, the subtests never run and their UCs read as "missing" (a
	// hard-fail) instead of "skip". The gate below still keys off the primary.
	t.Logf("ucid=%s", ucID)
	for _, id := range alsoCovers {
		t.Logf("ucid=%s", id)
	}
	if !sc.Satisfies(uc) {
		// Distinguish the two skip reasons: a missing requirement reads as
		// "this scenario can't do that", an exclusion as "this scenario is the
		// wrong profile for that". Reporting an exclusion as a missing
		// capability sends whoever reads the matrix looking for a cap to add.
		if blocking := sc.BlockingCaps(uc); len(blocking) > 0 {
			t.Skipf("scenario %q holds excluded capabilities %v for %s (not applicable to this profile)", sc.Name, blocking, ucID)
		}
		t.Skipf("scenario %q lacks capabilities %v for %s", sc.Name, sc.MissingCaps(uc), ucID)
	}
	return uc
}

// NewSandbox creates a sandbox with a unique, scenario-scoped name and
// registers a t.Cleanup that destroys it. This is the hygiene contract: no test
// leaks a sandbox into the shared deployment. Returns the running sandbox.
func (c *Client) NewSandbox(t *testing.T, opts sdktypes.CreateSandboxOptions) *microvm.Sandbox {
	t.Helper()
	if opts.Image == "" {
		opts.Image = DefaultImage
	}
	// The server create default is private: no <id>.<domain> route until the
	// first expose_port flips the sandbox public. Most UCs only need a running
	// sandbox (exec/files/sessions), so the harness opts in at create unless a
	// test sets the flag itself. Networking UCs that assert the private-default
	// contract (UC-30/32/97) call c.SDK().Create directly with the flag omitted.
	if opts.AllowPublicTraffic == nil {
		public := true
		opts.AllowPublicTraffic = &public
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	sb, err := c.sdk.Create(ctx, opts)
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		// Best-effort: a leaked sandbox skews later tests and costs money, but a
		// cleanup failure shouldn't itself fail an otherwise-green test — log it.
		cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
		defer ccancel()
		if derr := c.sdk.Destroy(cctx, sb.ID); derr != nil {
			t.Logf("cleanup: destroy sandbox %s: %v", sb.ID, derr)
		}
	})
	return sb
}

// OwnerNodeID returns the cluster node that currently owns sandboxID, read from
// the FSM placement view (/v1/cluster/placements/{id} → owner.node_id). It is
// how a test establishes co-location, e.g. neighbor-isolation, which is a
// same-bridge (same-node) property. The error is reported faithfully so a
// caller can distinguish "not yet placed / transient" (retry) from a stable
// answer; a single-node Noop deployment (no placement endpoint) surfaces as an
// error, which the caller treats as "one node, one bridge" after retries.
func (c *Client) OwnerNodeID(ctx context.Context, sandboxID string) (string, error) {
	var pl struct {
		Owner struct {
			NodeID string `json:"node_id"`
		} `json:"owner"`
	}
	if err := c.GetJSON(ctx, "/v1/cluster/placements/"+sandboxID, &pl); err != nil {
		return "", err
	}
	return pl.Owner.NodeID, nil
}

// UniqueName returns a deployment-unique sandbox name for a test, so parallel
// or repeated runs never collide: "<scenario>-<test>-<unixnano>".
func UniqueName(sc *Scenario, t *testing.T) string {
	t.Helper()
	// Lowercased and slash-free: the name flows into sandbox names AND snapshot
	// image refs, and Docker rejects an image repository with uppercase or '/'
	// segments ("invalid reference format ... must be lowercase"). t.Name() is
	// CamelCase (and '/'-separated for subtests), so sanitize here once.
	raw := fmt.Sprintf("%s-%s-%d", sc.Name, t.Name(), time.Now().UnixNano())
	return strings.ToLower(strings.ReplaceAll(raw, "/", "-"))
}
