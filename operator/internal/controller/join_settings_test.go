package controller

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// joinCell is a three-server control-only cell, its version reached, with
// the given join settings.
func joinCell(j *v1.ControlOnlyJoinSpec) *v1.AerolCluster {
	c := limitsCell()
	c.Status.Version = c.Spec.Version
	c.Spec.Orchestrator.ControlOnly.Join = j
	return c
}

func envList(env []corev1.EnvVar) []string {
	var out []string
	for _, e := range env {
		out = append(out, e.Name+"="+e.Value)
	}
	return out
}

// targetCell is a cell whose servers are to run t (status.joinProxyTarget),
// as syncJoinProxy leaves it.
func targetCell(j *v1.ControlOnlyJoinSpec, t *v1.JoinProxySettings) *v1.AerolCluster {
	c := joinCell(j)
	c.Status.JoinProxyTarget = t
	return c
}

// The servers get the join settings from status.joinProxyTarget, not the
// spec (a spec alone renders nothing until a pass sets the target), only
// with ranges, and then always with the mode, required when unset: "" and
// "required" are one setting, so writing the default out restarts
// nothing.
func TestJoinSettingsEnv(t *testing.T) {
	spec := &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "required"}
	for _, tc := range []struct {
		name   string
		target *v1.JoinProxySettings
		want   []string
	}{
		{"no target", nil, nil},
		{"no ranges", &v1.JoinProxySettings{}, nil},
		{"a mode with no ranges", &v1.JoinProxySettings{ProxyHeader: "optional"}, nil},
		{"ranges", &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}},
			[]string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES=10.40.102.0/28,10.40.102.16/28", "SB_CLUSTER_JOIN_PROXY_HEADER=required"}},
		{"ranges, required", &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.4"}, ProxyHeader: "required"},
			[]string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES=10.40.102.4", "SB_CLUSTER_JOIN_PROXY_HEADER=required"}},
		{"ranges, optional: a step the spec's required waits for", &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.4"}, ProxyHeader: "optional"},
			[]string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES=10.40.102.4", "SB_CLUSTER_JOIN_PROXY_HEADER=optional"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := envList(serverSettingsEnv(targetCell(spec, tc.target))); !slices.Equal(got, tc.want) {
				t.Fatalf("env = %q, want %q", got, tc.want)
			}
		})
	}
	// A cell that is not control-only gets none: its servers are not
	// behind the link routers.
	c := testCluster()
	c.Spec.Orchestrator = &v1.OrchestratorSpec{}
	c.Status.JoinProxyTarget = &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.4"}}
	if env := serverSettingsEnv(c); env != nil {
		t.Fatalf("a cell of its own = %v", env)
	}
	unset := wantCellLimits(joinCell(nil))
	if got := wantCellLimits(targetCell(nil, &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.4"}})); got != wantCellLimits(targetCell(nil, &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.4"}, ProxyHeader: "required"})) || got == unset {
		t.Fatalf("the want with the default mode written out moved, or equals the unset want: %q", got)
	}
}

// The pod the operator makes carries the target on its agent, from
// serverSettingsEnv, which the roll reads too: here optional, a step on
// the way to the spec's required.
func TestJoinSettingsReachThePod(t *testing.T) {
	c := pinControlOnly(startedControlOnly(targetCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}},
		&v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"})))
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	env := podEnv(pod, []string{envJoinTrustedProxies, envJoinProxyHeader})
	if env[envJoinTrustedProxies] != "10.40.102.0/28" || env[envJoinProxyHeader] != "optional" {
		t.Fatalf("the agent's join settings = %v", env)
	}
	if want, have := podWantAndHave(c, server("prod-server-0", v1.StateServing), pod); want != have {
		t.Fatalf("a pod just made differs: want %q, have %q", want, have)
	}
}

// An operator upgrade to this version, on a cell that sets no join
// settings, restarts no server: a pod the old operator made (no join
// variable) reads as in sync with the new want. The old pod's env is
// written out here, not made by this code, so a new variable that always
// renders would fail. Through three passes of the roll, with every other
// setting a server reads.
func TestJoinSettingsUpgradeRestartsNothing(t *testing.T) {
	c := joinCell(nil)
	co := c.Spec.Orchestrator.ControlOnly
	co.LinkEndpoints = []string{"link.cell-1.example:443"}
	co.Fleet = &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "key-one"}
	// The settings part of a server's env as v0.8.2's operator made it.
	old := []corev1.EnvVar{
		{Name: "SB_CLUSTER_LINK_LISTEN", Value: "0.0.0.0:7443"},
		{Name: envLinkEndpoints, Value: "link.cell-1.example:443"},
		{Name: envFleetCellID, Value: "use1-acme-7"},
		{Name: envFleetTicketKey, Value: "key-one"},
	}
	names := []string{"prod-server-0", "prod-server-1", "prod-server-2"}
	var objs []client.Object
	for _, n := range names {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a", old...))
	}
	g := newCellRig(t, c, objs...)
	g.api.members = voters("prod-server-0", names...)
	for pass := range 3 {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if uid := g.podUID(t, n); uid != n+"-a" {
				t.Fatalf("pass %d: %s's pod is %q: an upgrade with no join settings restarted it", pass, n, uid)
			}
		}
		if st, _ := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil || len(g.events()) != 0 || g.api.transfers != 0 {
			t.Fatalf("pass %d: condition %s, record %+v, transfers %d", pass, st, g.c.Status.CellLimitsRoll, g.api.transfers)
		}
	}
}

// rollAll runs the roll until every server was made again, one per pass,
// standing in for the node controller (a new pod from the spec's env).
// It returns the servers in the order they were restarted, and checks
// each pass's event names exactly the settings that differ.
func rollAll(t *testing.T, g *cellRig, names []string, round string, differ string) []string {
	t.Helper()
	ctx := context.Background()
	var order []string
	for range names {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		var ended []string
		for _, n := range names {
			if g.podUID(t, n) == "" {
				ended = append(ended, n)
			}
		}
		if len(ended) != 1 {
			t.Fatalf("%s: a pass ended %q, want one server", round, ended)
		}
		if st, msg := g.cond(t); st != "False/Rolling" && st != "False/Waiting" {
			t.Fatalf("%s: mid-roll condition %s %q", round, st, msg)
		}
		ev := g.events()
		if len(ev) != 1 || !strings.Contains(ev[0], "restarting "+ended[0]) || !strings.Contains(ev[0], "(settings that differ: "+differ+");") {
			t.Fatalf("%s: events = %q, want the restart of %s naming %s", round, ev, ended[0], differ)
		}
		order = append(order, ended[0])
		env := append([]corev1.EnvVar{{Name: "SB_CLUSTER_LINK_LISTEN", Value: "0.0.0.0:7443"}}, serverSettingsEnv(g.c)...)
		if err := g.cl.Create(ctx, limitsPod(ended[0], ended[0]+"-"+round, env...)); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil || !strings.Contains(msg, "every server runs settings=sha256:") {
		t.Fatalf("%s: after the roll: condition %s %q, record %+v", round, st, msg, g.c.Status.CellLimitsRoll)
	}
	return order
}

// Setting the ranges restarts each server once, one at a time, the
// leader last after it hands its leadership on, a pass after the target
// changes; the CellLimitsInSync condition says True once every server
// runs them. The next step, the mode to required, waits here: this cell
// has no link Service, so the routers never send the header.
func TestJoinSettingsRoll(t *testing.T) {
	ctx := context.Background()
	names := []string{"prod-server-0", "prod-server-1", "prod-server-2"}
	var objs []client.Object
	for _, n := range names {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a"))
	}
	g := newCellRig(t, joinCell(nil), objs...)
	g.api.members = voters("prod-server-0", names...)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" {
		t.Fatalf("before: condition %s on a cell with nothing to run", st)
	}

	g.c.Spec.Orchestrator.ControlOnly.Join = &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}, ProxyHeader: "optional"}
	if err := g.cl.Update(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	// The pass that sets the target restarts nothing: the node controller
	// reads it first.
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, "changed in this pass") || g.podUID(t, "prod-server-1") != "prod-server-1-a" {
		t.Fatalf("the pass that set the target: condition %s %q", st, msg)
	}
	order := rollAll(t, g, names, "b", "SB_CLUSTER_JOIN_TRUSTED_PROXIES, SB_CLUSTER_JOIN_PROXY_HEADER")
	if order[2] != "prod-server-0" || g.api.transfers != 1 {
		t.Fatalf("order %q, transfers %d: the leader goes last, after one transfer", order, g.api.transfers)
	}
	for _, n := range names {
		var p corev1.Pod
		if err := g.cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: n}, &p); err != nil {
			t.Fatal(err)
		}
		if env := podEnv(&p, []string{envJoinTrustedProxies, envJoinProxyHeader}); env[envJoinTrustedProxies] != "10.40.102.0/28,10.40.102.16/28" || env[envJoinProxyHeader] != "optional" {
			t.Fatalf("%s runs %v", n, env)
		}
	}

	// Then required: this cell has no link Service, so the routers send no
	// header, and no server is made required (join_proxy_status_test.go
	// walks the step with the label on).
	g.c.Spec.Orchestrator.ControlOnly.Join.ProxyHeader = "required"
	if err := g.cl.Update(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if uid := g.podUID(t, n); uid != n+"-b" {
				t.Fatalf("%s's pod is %q: a server was made required with no routers sending the header", n, uid)
			}
		}
	}
	if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, "the servers run proxyHeader optional until every server takes the PROXY header") || g.c.Status.JoinProxyTarget.ProxyHeader != "optional" {
		t.Fatalf("condition %s %q, target %+v", st, msg, g.c.Status.JoinProxyTarget)
	}
}

// A join settings change waits while anything else moves the servers: a
// rollout running or paused, an upgrade not reached, a server held for
// maintenance. Nothing ends meanwhile, and the condition says why.
func TestJoinSettingsRollWaits(t *testing.T) {
	names := []string{"prod-server-0", "prod-server-1", "prod-server-2"}
	for _, tc := range []struct {
		name string
		edit func(g *cellRig)
		want string
	}{
		{"a rollout running", func(g *cellRig) { g.c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StateRunning} }, "rollout r1 is " + upgradewire.StateRunning},
		{"a rollout paused", func(g *cellRig) { g.c.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: upgradewire.StatePaused} }, "rollout r1 is " + upgradewire.StatePaused},
		{"an upgrade not reached", func(g *cellRig) { g.c.Status.Version = "v0.7.1" }, "the cell runs v0.7.1 and spec.version asks for v0.7.2"},
		{"a server in maintenance", func(g *cellRig) {
			setNode(t, g, "prod-server-2", func(n *v1.AerolNode) { n.Annotations = map[string]string{v1.AnnotationMaintenance: "true"} })
		}, "held for maintenance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objs []client.Object
			for _, n := range names {
				objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a"))
			}
			g := newCellRig(t, joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}), objs...)
			g.api.members = voters("prod-server-0", names...)
			tc.edit(g)
			for range 2 {
				if err := g.sync(t); err != nil {
					t.Fatal(err)
				}
			}
			if st, msg := g.cond(t); st != "False/Waiting" || !strings.Contains(msg, tc.want) || !strings.Contains(msg, "3 of 3 servers") {
				t.Fatalf("condition = %s %q, want Waiting: %s", st, msg, tc.want)
			}
			for _, n := range names {
				if uid := g.podUID(t, n); uid != n+"-a" {
					t.Fatalf("%s's pod = %q: nothing may end while the roll waits", n, uid)
				}
			}
			if g.c.Status.CellLimitsRoll != nil || g.api.transfers != 0 {
				t.Fatalf("record %+v, transfers %d", g.c.Status.CellLimitsRoll, g.api.transfers)
			}
		})
	}
}

// The operator refuses join settings a server would refuse at start, so a
// bad one never reaches a server's env and crash-loops it, and the cell
// restarts nothing. The CRD's pattern refuses most at admission; this
// also holds an object written before it, and what the pattern cannot
// tell (an IPv4-mapped range).
func TestCheckJoinSettings(t *testing.T) {
	for _, tc := range []struct {
		name string
		join *v1.ControlOnlyJoinSpec
		want string
	}{
		{"unset", nil, ""},
		{"nothing", &v1.ControlOnlyJoinSpec{}, ""},
		{"ranges and addresses", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.0.0/16", "10.40.102.4", "2001:db8::/48", "2001:db8::4"}, ProxyHeader: "optional"}, ""},
		{"required", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "required"}, ""},
		{"a bad mode", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "sometimes"}, `join.proxyHeader "sometimes" is not required or optional`},
		{"every IPv4 address", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"0.0.0.0/0"}}, `trustedProxies[0]: "0.0.0.0/0" trusts every address`},
		{"every IPv6 address", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "::/0"}}, `trustedProxies[1]: "::/0" trusts every address`},
		{"two in one entry", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28 10.40.102.16/28"}}, "is not one address or CIDR range"},
		{"IPv4 wider than /16", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.0.0/15"}}, "is wider than /16"},
		{"IPv6 wider than /48", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"2001:db8::/47"}}, "is wider than /48"},
		{"an IPv4-mapped range", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"::ffff:a28:6600/124"}}, "is an IPv4-mapped range"},
		{"an IPv4-mapped address", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"::ffff:a28:6604"}}, "is an IPv4-mapped range"},
		{"a name", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"routers"}}, `"routers" is not an address or a CIDR range`},
		{"a zone", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"fe80::1%eth0"}}, "is not an address or a CIDR range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := checkJoinSettings(tc.join)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			// Through the cell's own check, as the reconcile refuses it.
			c := joinCell(tc.join)
			if spec := refuseSpec(c); !strings.Contains(spec, tc.want) || (tc.want == "") != (spec == "") {
				t.Fatalf("refuseSpec = %q, want %q", spec, tc.want)
			}
		})
	}
}
