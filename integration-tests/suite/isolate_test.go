//go:build integration

package suite

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/integration-tests/suite/harness"
	"github.com/aerol-ai/microvm/pkg/models"
	microvm "github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// The isolate runtime (plans/isolate-runtime.md) has no image and no registry —
// a sandbox references a JS/TS bundle uploaded to the /v1/js-bundles catalogue,
// and its fetch handler is driven by mapping a toolbox exec command to a fetch
// URL path (internal/runtime/isolate/exec.go). These UCs are the repeatable live
// coverage that make the runtime — and specifically the per-sandbox egress
// attribution shipped in PR #340 (July 2026) — non-experimental. They gate on CapIsolate, so
// they skip (not-applicable) on any scenario whose node was not provisioned
// --with-isolate.

// uploadBundle uploads a JS bundle to the owner-scoped catalogue and returns the
// module_ref the upload answered with, which is the reference every create must
// pass. In cluster mode that ref is node-bound ("node:<worker>:sha256:<digest>")
// and a bare name or digest is refused, because the bundle lives only on the
// worker that received it. Upload is content-addressed and idempotent, so
// re-running with the same name+source resolves to the same digest rather than
// accumulating bundles.
func uploadBundle(t *testing.T, c *harness.Client, name, source string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out models.JSBundle
	if err := c.PostJSON(ctx, "/v1/js-bundles", models.CreateJSBundleRequest{
		Name:   name,
		Source: source,
	}, &out); err != nil {
		t.Fatalf("upload bundle %q: %v", name, err)
	}
	if out.Digest == "" || out.ModuleRef == "" {
		t.Fatalf("upload bundle %q: response missing digest or module_ref: %+v", name, out)
	}
	return out.ModuleRef
}

// jsBundleListed polls GET /v1/js-bundles until digest appears or 5s pass. In
// cluster mode the Raft leader caches the aggregate for two seconds
// (docs/src/content/docs/isolate-sandbox.mdx, "Cluster mode"), so a list that
// lands inside another list's cache window can predate the upload. It returns
// the last list length for the failure message.
func jsBundleListed(ctx context.Context, t *testing.T, c *harness.Client, digest string) (int, bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	n := 0
	for {
		var list []models.JSBundle
		if err := c.GetJSON(ctx, "/v1/js-bundles", &list); err != nil {
			t.Fatalf("list: %v", err)
		}
		n = len(list)
		for _, b := range list {
			if b.Digest == digest {
				return n, true
			}
		}
		if time.Now().After(deadline) {
			return n, false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// newIsolateSandbox creates a runtime=isolate sandbox referencing a bundle and
// registers cleanup. It deliberately does NOT go through harness.NewSandbox:
// that helper injects a default docker Image and flips AllowPublicTraffic on,
// neither of which fits the host-mediated isolate boot path (the bundle IS the
// image; ingress is a separate expose_port call). Mirrors the proven API recipe
// in pkg/daemon/isolate_api_integration_test.go.
func newIsolateSandbox(t *testing.T, c *harness.Client, moduleRef, tenant string, opts sdktypes.CreateSandboxOptions) *microvm.Sandbox {
	t.Helper()
	opts.Runtime = models.RuntimeIsolate
	opts.ModuleRef = moduleRef
	opts.TenantID = tenant
	if opts.Name == "" {
		opts.Name = harness.UniqueName(sc, t)
	}
	if opts.MemoryMB == 0 {
		opts.MemoryMB = 128
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sb, err := c.SDK().Create(ctx, opts)
	if err != nil {
		t.Fatalf("create isolate sandbox: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
		defer ccancel()
		if derr := c.SDK().Destroy(cctx, sb.ID); derr != nil {
			t.Logf("cleanup: destroy isolate sandbox %s: %v", sb.ID, derr)
		}
	})
	return sb
}

// execFetch drives the sandbox's fetch handler: the isolate driver maps an exec
// command to a GET on http://isolate<command>, returning the handler's response
// body as stdout. Returns the stdout.
func execFetch(t *testing.T, sb *microvm.Sandbox, urlPath string) string {
	t.Helper()
	out, err := execFetchErr(sb, urlPath)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// execFetchErr is execFetch that hands the error back, for a check that
// decides the verdict itself (UC-109's V8 mode check).
func execFetchErr(sb *microvm.Sandbox, urlPath string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	res, err := sb.ExecCommand(ctx, urlPath)
	if err != nil {
		return "", fmt.Errorf("exec-fetch %q on %s: %w", urlPath, sb.ID, err)
	}
	return res.Stdout, nil
}

// UC-103 — an isolate sandbox runs end-to-end: upload a bundle, create a
// runtime=isolate sandbox referencing it, and confirm its fetch handler serves
// via toolbox exec. Proves workerd installed + group spawned + bundle loaded.
func TestIsolateRuntimeRuns(t *testing.T) {
	harness.Require(t, sc, "UC-103")
	c := client(t)

	ref := uploadBundle(t, c, "itest-isolate-hello",
		`export default { async fetch() { return new Response("isolate-ok"); } };`)

	sb := newIsolateSandbox(t, c, ref, "itest-runs", sdktypes.CreateSandboxOptions{})
	waitRunning(t, sb)

	if got := execFetch(t, sb, "/"); got != "isolate-ok" {
		t.Fatalf("fetch handler = %q, want %q", got, "isolate-ok")
	}
}

// egressProbeBundle returns the searchParam target ("t") and reports the inner
// fetch's HTTP status (or the thrown error). A policy denial surfaces as an
// upstream 403 from the egress proxy → body "status=403"; an allowed fetch is
// 200 (reachable) or a throw/502 (allowed but unreachable), never 403.
const egressProbeBundle = `export default { async fetch(req) {
  const u = new URL(req.url);
  try {
    const r = await fetch(u.searchParams.get("t"));
    return new Response("status=" + r.status);
  } catch (e) {
    return new Response("throw=" + (e && e.message ? e.message : String(e)));
  }
}};`

// UC-104 — per-sandbox egress attribution (the §4 redesign, PR #340, July 2026).
// Two isolate sandboxes in the SAME tenant group get DIFFERENT egress policies
// enforced: an allow-listed sandbox reaches its allowed host but is refused a
// non-allowed one, while a block-all sandbox in the same group is refused
// everything. Attribution is the egress slot socket — a forged header on the
// outbound is irrelevant — so this is the live proof that egress is enforced
// per sandbox, not group-wide, and is no longer deny-all.
func TestIsolatePerSandboxEgress(t *testing.T) {
	harness.Require(t, sc, "UC-104")
	c := client(t)

	ref := uploadBundle(t, c, "itest-isolate-egress", egressProbeBundle)

	const tenant = "itest-egress" // both sandboxes share ONE workerd group
	allow := newIsolateSandbox(t, c, ref, tenant, sdktypes.CreateSandboxOptions{
		NetworkAllowOut: []string{"example.com"},
	})
	block := newIsolateSandbox(t, c, ref, tenant, sdktypes.CreateSandboxOptions{
		NetworkBlockAll: true,
	})
	waitRunning(t, allow)
	waitRunning(t, block)

	probe := func(sb *microvm.Sandbox, target string) string {
		return execFetch(t, sb, "/?t="+url.QueryEscape(target))
	}

	// Allow-listed sandbox → allowed host: PERMITTED (never a 403 policy denial).
	if got := probe(allow, "https://example.com/"); strings.Contains(got, "status=403") {
		t.Fatalf("allow→example.com = %q, want permitted (not a 403 policy denial)", got)
	}
	// Allow-listed sandbox → NON-allowed host: DENIED by its own allowlist.
	if got := probe(allow, "https://not-allowed.example/"); !strings.Contains(got, "status=403") {
		t.Fatalf("allow→not-allowed = %q, want status=403 (allowlist enforced)", got)
	}
	// Block-all sandbox in the SAME group → allowed host still DENIED, proving
	// the policy is attributed per sandbox, not applied group-wide.
	if got := probe(block, "https://example.com/"); !strings.Contains(got, "status=403") {
		t.Fatalf("block→example.com = %q, want status=403 (block-all)", got)
	}
}

// UC-105 — the js-bundle catalogue CRUD the isolate runtime uploads through:
// upload returns a digest, list + get surface it, delete removes it (and a
// follow-up get 404s). Owner-scoping + in-use-refusal edges are covered offline;
// this is the live round-trip.
func TestIsolateJSBundleCatalogue(t *testing.T) {
	harness.Require(t, sc, "UC-105")
	c := client(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Unique name so the delete at the end is unconditional (no live sandbox
	// pins it) and repeated runs don't fight over one catalogue entry.
	name := harness.UniqueName(sc, t)
	var created models.JSBundle
	if err := c.PostJSON(ctx, "/v1/js-bundles", models.CreateJSBundleRequest{
		Name:   name,
		Source: `export default { async fetch() { return new Response("catalogue"); } };`,
	}, &created); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if created.Digest == "" {
		t.Fatal("upload returned empty digest")
	}

	// List includes it.
	if n, ok := jsBundleListed(ctx, t, c, created.Digest); !ok {
		t.Fatalf("list %d bundles, none matched digest %s", n, created.Digest)
	}

	// Get by module_ref round-trips. Item operations take the ref the upload
	// returned: in cluster mode it names the worker holding the bundle, and a
	// bare digest sent to another node is a 404 there.
	var got models.JSBundle
	if err := c.GetJSON(ctx, "/v1/js-bundles/"+created.ModuleRef, &got); err != nil {
		t.Fatalf("get %s: %v", created.ModuleRef, err)
	}
	if got.Digest != created.Digest {
		t.Fatalf("get digest = %s, want %s", got.Digest, created.Digest)
	}

	// Delete removes it; a follow-up get must 404.
	if err := c.Delete(ctx, "/v1/js-bundles/"+created.ModuleRef); err != nil {
		t.Fatalf("delete %s: %v", created.ModuleRef, err)
	}
	if err := c.GetJSON(ctx, "/v1/js-bundles/"+created.ModuleRef, &models.JSBundle{}); err == nil {
		t.Fatalf("get after delete succeeded; want not-found for %s", created.ModuleRef)
	}
}

// jailedBundle answers "jailed-ok", and on /wasm the type of the WebAssembly
// global: "object" when V8 runs with its JIT, "undefined" under --jitless,
// where V8 has no WebAssembly.
const jailedBundle = `export default { async fetch(req) {
  if (new URL(req.url).pathname === "/wasm") return new Response(typeof WebAssembly);
  return new Response("jailed-ok");
}};`

// UC-109 — the workerd jail on a real host. Creates an isolate sandbox (so a
// group process exists and is serving), then inspects that process over SSH:
// it must run as the jail uid, with no_new_privs, under an enforcing seccomp
// filter, rooted in its group chroot, in its own cgroup — and still answer a
// fetch. This is the only place all five properties are proven together.
// It also checks that the group's V8 runs in the mode the node's
// SB_ISOLATE_JITLESS asks for, so single-node-isolate-jail-jitless proves
// the jitless filter and V8 together.
func TestIsolateJailRealizedOnHost(t *testing.T) {
	harness.Require(t, sc, "UC-109")
	targets := harness.LoadIntegrationTargets()
	node, ok := harness.PickSSHNode(targets)
	if !ok {
		t.Skip("UC-109 needs an SSH-reachable node")
	}
	target, _ := harness.SSHTarget(node)
	c := client(t)

	ref := uploadBundle(t, c, "itest-isolate-jailed", jailedBundle)
	sb := newIsolateSandbox(t, c, ref, "itest-jail", sdktypes.CreateSandboxOptions{})
	waitRunning(t, sb)
	if got := execFetch(t, sb, "/"); got != "jailed-ok" {
		t.Fatalf("fetch through the jailed group = %q, want %q", got, "jailed-ok")
	}

	// Every workerd on the node must be confined; there is at least one.
	script := `set -e
pids=$(pgrep -x workerd || true)
if [ -z "$pids" ]; then echo "NO_WORKERD"; exit 0; fi
for pid in $pids; do
  echo "PID $pid"
  sudo grep -E '^(Uid|Gid|NoNewPrivs|Seccomp):' /proc/$pid/status
  echo "ROOT $(sudo readlink /proc/$pid/root)"
  echo "CGROUP $(sudo cat /proc/$pid/cgroup)"
  echo "CWD $(sudo readlink /proc/$pid/cwd)"
done
` + harness.IsolateJailEnvScript
	out, err := harness.SSHRun(t, target, script)
	if err != nil {
		t.Fatalf("inspect workerd on %s: %v\n%s", target, err, out)
	}
	if strings.Contains(out, "NO_WORKERD") {
		t.Fatalf("no workerd process on the node after a successful isolate create:\n%s", out)
	}
	// Both checks below judge the node on these values: the jail uid, and
	// the V8 mode SB_ISOLATE_JITLESS asks for. A read that failed must stop
	// the test with that reason, or it reads as "not set".
	env, err := harness.ParseIsolateJailEnv(out)
	if err != nil {
		t.Fatalf("read the node's isolate settings: %v\n%s", err, out)
	}
	jailUID := env["SB_ISOLATE_JAIL_UID"]
	chrootBase := env["SB_ISOLATE_JAIL_CHROOT_BASE"]
	if chrootBase == "" {
		chrootBase = "/srv/isolate-jail"
	}
	cgroupRoot := strings.TrimPrefix(env["SB_ISOLATE_JAIL_CGROUP_ROOT"], "/sys/fs/cgroup")
	if cgroupRoot == "" {
		cgroupRoot = "/aerolvm-isolate"
	}
	if jailUID == "" || jailUID == "0" {
		t.Fatalf("node has no non-root SB_ISOLATE_JAIL_UID:\n%s", out)
	}
	seen := 0
	for _, block := range strings.Split(out, "PID ")[1:] {
		seen++
		lines := strings.Split(block, "\n")
		pid := strings.TrimSpace(lines[0])
		want := func(prefix, contains, what string) {
			for _, l := range lines {
				if strings.HasPrefix(l, prefix) {
					if !strings.Contains(l, contains) {
						t.Errorf("workerd %s: %s = %q, want %q", pid, what, l, contains)
					}
					return
				}
			}
			t.Errorf("workerd %s: %s line missing:\n%s", pid, what, block)
		}
		want("Uid:", "\t"+jailUID+"\t"+jailUID+"\t"+jailUID, "real/effective/saved uid = jail uid")
		want("NoNewPrivs:", "1", "no_new_privs")
		want("Seccomp:", "2", "seccomp filter mode")
		want("ROOT ", chrootBase+"/", "chroot under the jail base")
		want("CGROUP ", cgroupRoot+"/aerolvm-isolate-", "own cgroup under the isolate root")
		want("CWD ", "/run", "cwd is the in-jail run dir")
	}
	if seen == 0 {
		t.Fatalf("no workerd process inspected:\n%s", out)
	}

	// The setting reaches V8 only through the group's config (v8Flags), and
	// in #2358 it never did: a node set to jitless ran its groups with the
	// JIT. So ask the jailed group itself. The mode to want comes from the
	// scenario, not the node, so a setting that never landed fails the
	// jitless row instead of passing it as a second JIT row. As for
	// sandboxd, the last line in sandboxd.env wins (env keeps the last).
	answer, fetchErr := execFetchErr(sb, "/wasm")
	if err := harness.CheckIsolateJitMode(sc.Has(harness.CapIsolateJitless), env["SB_ISOLATE_JITLESS"], answer, fetchErr); err != nil {
		t.Errorf("V8 mode of the jailed group: %v", err)
	}
}
