package main

import (
	"context"
	"strings"
	"testing"
)

// With --no-probes verify makes no probe sandbox, so it needs no AerolVM
// API login: the probe row is a skip that says why, never a pass, and
// every other row is read as before.
func TestK8sVerifyNoProbes(t *testing.T) {
	f := goodK8s()
	o := k8sOpts
	o.noProbes = true
	checks := k8sVerify(context.Background(), f.env(), o)
	if len(f.commands) != 0 || len(f.holds) != 0 {
		t.Fatalf("--no-probes made probe sandboxes: commands %v, holds %v", f.commands, f.holds)
	}
	probe := strings.Replace(k8sRuleProbe, "<runtime>", "docker or gvisor", 1)
	got := k8sResults(checks)
	if got[probe] != "skip: "+k8sNoProbesSkip {
		t.Fatalf("the probe row is %q, want a skip that says --no-probes", got[probe])
	}
	for _, c := range checks {
		if c.Name != probe && c.Result != k8sPass {
			t.Errorf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	// TestK8sVerifyPasses has 13 rows, one per probe runtime among them:
	// here the two probe rows are one skip.
	if len(checks) != 12 {
		t.Fatalf("%d checks, want 12: %+v", len(checks), checks)
	}
}

// In pod mode the cross-worker gateway rule tries each gateway from probe
// sandboxes: with --no-probes it holds none and skips.
func TestK8sCrossWorkerGatewaysNoProbes(t *testing.T) {
	f, pm, policies := crossFixture(t)
	o := k8sCrossOpts
	o.noProbes = true
	got := k8sCrossWorkerGateways(context.Background(), f.env(), o, pm, policies, nil)
	if got.Name != k8sRuleCrossGateway || got.Result != k8sSkip || got.Detail != k8sNoProbesSkip {
		t.Fatalf("got %s %q, want a skip that says --no-probes", got.Result, got.Detail)
	}
	if len(f.holds) != 0 {
		t.Fatalf("--no-probes held probe sandboxes: %v", f.holds)
	}
}

// The command takes --no-probes and refuses it with a flag that asks for
// a probe; without a login it still passes, as no probe needs one.
func TestK8sVerifyNoProbesCommand(t *testing.T) {
	h := newHarness(t)
	f := goodK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "verify", "--no-probes", "--json"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	if len(f.commands) != 0 || !strings.Contains(h.stdout.String(), "--no-probes: no probe sandbox was made") {
		t.Fatalf("probes %v; output %s", f.commands, h.stdout.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--no-probes", "--sealed-probe"}, "--sealed-probe makes a probe sandbox: leave out --no-probes"},
		{[]string{"--no-probes", "--probe-runtimes", "gvisor"}, "--probe-runtimes names the runtimes to probe"},
	} {
		h := newHarness(t)
		if code := h.run(append([]string{"k8s", "verify"}, tc.args...)...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Errorf("%v: exit %d, stderr %q; want exit %d with %q", tc.args, code, h.stderr.String(), exitUsage, tc.want)
		}
	}
}
