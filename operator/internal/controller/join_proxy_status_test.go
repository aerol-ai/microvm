package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

var joinServers = []string{"prod-server-0", "prod-server-1", "prod-server-2"}

// joinWorld is a three-server control-only cell with its link Service,
// whose servers the test restarts as the node controller would: a pod
// ended by the roll is made again from the spec, and its server then
// gossips the token of the settings it starts with.
type joinWorld struct {
	*cellRig
	now time.Time
	// made counts the servers made again in a step; seq names each new
	// pod, never twice.
	made, seq int
	// ev is the last pass's events (each pass drains them, so the fake
	// recorder never fills).
	ev []string
}

func newJoinWorld(t *testing.T, j *v1.ControlOnlyJoinSpec, podEnv []corev1.EnvVar, capable bool) *joinWorld {
	t.Helper()
	c := joinCell(j)
	var objs []client.Object
	for _, n := range joinServers {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a", podEnv...))
	}
	objs = append(objs,
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: LinkService("prod"), Namespace: testNS, Labels: map[string]string{LabelCluster: "prod"}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: APIService("prod"), Namespace: testNS, Labels: map[string]string{LabelCluster: "prod"}}})
	w := &joinWorld{cellRig: newCellRig(t, c, objs...), now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	w.r.Now = func() time.Time { return w.now }
	w.api.members = voters("prod-server-0", joinServers...)
	if capable {
		tok := joinproxy.EnvToken(envMap(podEnv)[envJoinTrustedProxies], envMap(podEnv)[envJoinProxyHeader])
		for i := range w.api.members {
			w.api.members[i].JoinProxy = tok
		}
	}
	return w
}

func joinEnv(trusted, header string) []corev1.EnvVar {
	return []corev1.EnvVar{{Name: envJoinTrustedProxies, Value: trusted}, {Name: envJoinProxyHeader, Value: header}}
}

func (w *joinWorld) setJoin(t *testing.T, j *v1.ControlOnlyJoinSpec) {
	t.Helper()
	w.c.Spec.Orchestrator.ControlOnly.Join = j
	if err := w.cl.Update(context.Background(), w.c); err != nil {
		t.Fatal(err)
	}
}

// pass runs one pass of the roll, then makes again any server it ended.
// It returns the server ended, or "".
func (w *joinWorld) pass(t *testing.T) string {
	t.Helper()
	if err := w.sync(t); err != nil {
		t.Fatal(err)
	}
	w.ev = w.events()
	ended := ""
	for _, n := range joinServers {
		if w.podUID(t, n) != "" {
			continue
		}
		ended = n
		w.made++
		w.seq++
		env := append([]corev1.EnvVar{{Name: "SB_CLUSTER_LINK_LISTEN", Value: "0.0.0.0:7443"}}, serverSettingsEnv(w.c)...)
		if err := w.cl.Create(context.Background(), limitsPod(n, fmt.Sprintf("%s-%d", n, w.seq), env...)); err != nil {
			t.Fatal(err)
		}
		e := envMap(env)
		for i := range w.api.members {
			if w.api.members[i].NodeID == n {
				w.api.members[i].JoinProxy = joinproxy.EnvToken(e[envJoinTrustedProxies], e[envJoinProxyHeader])
			}
		}
	}
	return ended
}

func (w *joinWorld) label(t *testing.T) (string, bool) {
	t.Helper()
	var svc corev1.Service
	if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: LinkService("prod")}, &svc); err != nil {
		t.Fatal(err)
	}
	v, ok := svc.Labels[LabelJoinProxyHeader]
	return v, ok
}

// rollAll runs passes until every server was made again in this step
// (w.made, which the caller zeroes) and the cell is in sync, checking the
// label after each pass against the servers made again before it (the
// pass reads the pods before it ends one).
func (w *joinWorld) rollAll(t *testing.T, step string, check func(pass, madeBefore int, label string, on bool)) {
	t.Helper()
	for i := range 12 {
		before := w.made
		w.pass(t)
		l, on := w.label(t)
		check(i, before, l, on)
		if st, _ := w.cond(t); w.made == len(joinServers) && (st == "True/InSync" || st == "") {
			return
		}
	}
	st, msg := w.cond(t)
	t.Fatalf("%s: %d servers made again and the cell says %s %q", step, w.made, st, msg)
}

// The label's timing across the whole rollout and the way back: it comes
// on only once every server takes the header, never goes off while the
// mode moves between optional and required, and comes off before the
// first server stops trusting the routers, which waits the grace.
func TestJoinProxyLabelTiming(t *testing.T) {
	a := []string{"10.40.102.0/28", "10.40.102.16/28"}
	w := newJoinWorld(t, nil, nil, false)
	if w.pass(t) != "" {
		t.Fatal("a cell with no join settings restarted a server")
	}
	if _, on := w.label(t); on || w.c.Status.JoinProxy != nil {
		t.Fatalf("no settings: label on %v, status %+v", on, w.c.Status.JoinProxy)
	}

	// unset → optional: off until the last server runs them.
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a, ProxyHeader: "optional"})
	w.rollAll(t, "unset → optional", func(pass, before int, l string, on bool) {
		if on && before < len(joinServers) {
			t.Fatalf("pass %d: label %q on with %d of 3 servers made again", pass, l, before)
		}
	})
	w.pass(t)
	if l, on := w.label(t); !on || l != "optional" {
		t.Fatalf("every server runs optional: label %q, %v", l, on)
	}
	if s := w.c.Status.JoinProxy; s == nil || s.ProxyHeader != "optional" || strings.Join(s.TrustedProxies, ",") != "10.40.102.0/28,10.40.102.16/28" || s.ObservedGeneration != w.c.Generation {
		t.Fatalf("status = %+v", s)
	}

	// optional → required: no server goes required until the label has
	// been on for the grace; then on throughout, required once a server
	// needs it, each restart naming only the mode.
	onAt := w.c.Status.JoinProxyHeaderOnAt
	if onAt == nil {
		t.Fatal("the label is on with no time recorded")
	}
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a, ProxyHeader: "required"})
	if w.pass(t) != "" {
		t.Fatal("a server went required in the pass the label came on")
	}
	if st, msg := w.cond(t); st != "False/Waiting" || !strings.Contains(msg, "a server goes to proxyHeader required from "+onAt.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339)) {
		t.Fatalf("condition %s %q", st, msg)
	}
	w.now = onAt.Add(joinProxyLabelGrace - time.Second)
	if w.pass(t) != "" {
		t.Fatal("a server went required within the grace")
	}
	w.now = onAt.Add(joinProxyLabelGrace)
	if ended := w.pass(t); ended == "" || len(w.ev) != 1 || !strings.Contains(w.ev[0], "(settings that differ: SB_CLUSTER_JOIN_PROXY_HEADER);") {
		t.Fatalf("at the grace: %q restarted, events %q", ended, w.ev)
	}
	w.made = 1
	w.rollAll(t, "optional → required", func(pass, before int, l string, on bool) {
		if !on {
			t.Fatalf("pass %d: the label came off during optional → required", pass)
		}
		if before > 0 && l != "required" {
			t.Fatalf("pass %d: %d servers run required and the label says %q", pass, before, l)
		}
	})
	if s := w.c.Status.JoinProxy; s == nil || s.ProxyHeader != "required" {
		t.Fatalf("status = %+v", s)
	}
	// The default written out: the same settings, no restart.
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a})
	for range 2 {
		if ended := w.pass(t); ended != "" {
			t.Fatalf("%s restarted for the default written out", ended)
		}
	}

	// required → optional: on throughout, required until the last one.
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a, ProxyHeader: "optional"})
	w.made = 0
	w.rollAll(t, "required → optional", func(pass, before int, l string, on bool) {
		if !on {
			t.Fatalf("pass %d: the label came off during required → optional", pass)
		}
		if before < len(joinServers) && l != "required" {
			t.Fatalf("pass %d: a server still runs required and the label says %q", pass, l)
		}
	})
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("every server runs optional: label %q", l)
	}

	// optional → unset: off first; no server restarts until the grace.
	w.setJoin(t, nil)
	if w.pass(t) != "" {
		t.Fatal("a server restarted in the pass that took the label off")
	}
	if _, on := w.label(t); on {
		t.Fatal("the label is still on")
	}
	off := w.c.Status.JoinProxyHeaderOffAt
	if st, msg := w.cond(t); off == nil || !off.Time.Equal(w.now) || st != "False/Waiting" || !strings.Contains(msg, "the link routers stop sending the PROXY header first") {
		t.Fatalf("off at %v, condition %s %q", off, st, msg)
	}
	w.now = w.now.Add(joinProxyLabelGrace - time.Second)
	if w.pass(t) != "" {
		t.Fatal("a server restarted within the grace")
	}
	w.now = w.now.Add(time.Second)
	w.made = 0
	w.rollAll(t, "optional → unset", func(pass, _ int, _ string, on bool) {
		if on {
			t.Fatalf("pass %d: the label came back on the way back", pass)
		}
	})
	if w.c.Status.JoinProxy != nil || w.c.Status.JoinProxyHeaderOffAt != nil {
		t.Fatalf("after: status %+v, off at %v", w.c.Status.JoinProxy, w.c.Status.JoinProxyHeaderOffAt)
	}
}

// A server whose running build says it takes no header keeps the label
// off, whatever its pod's env says; the label goes on once it says so,
// and off again if a server later says it takes none (an image rolled
// back). The label is on the link Service only, and the operator's own
// Service write keeps it.
func TestJoinProxyLabelNeedsEveryServer(t *testing.T) {
	a := &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}
	env := joinEnv("10.40.102.0/28", "optional")
	w := newJoinWorld(t, a, env, true)
	w.api.members[1].JoinProxy = ""
	w.pass(t)
	if _, on := w.label(t); on || w.c.Status.JoinProxy != nil {
		t.Fatalf("a server without the capability: label on %v, status %+v", on, w.c.Status.JoinProxy)
	}
	w.api.members[1].JoinProxy = w.api.members[0].JoinProxy
	w.pass(t)
	if l, on := w.label(t); !on || l != "optional" || w.c.Status.JoinProxy == nil {
		t.Fatalf("every server capable: label %q %v, status %+v", l, on, w.c.Status.JoinProxy)
	}
	var api corev1.Service
	if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: APIService("prod")}, &api); err != nil || api.Labels[LabelJoinProxyHeader] != "" {
		t.Fatalf("the API Service's labels: %v, %v", api.Labels, err)
	}
	if err := w.r.ensureLinkService(context.Background(), w.c); err != nil {
		t.Fatal(err)
	}
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("the operator's own Service write took the label: %q", l)
	}
	// A server not listed (gossip not caught up) leaves the label as it is.
	w.api.members = w.api.members[:2]
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("a server not listed took the label off: %q", l)
	}
	// The members unread: as it is too.
	w.api.members = voters("prod-server-0", joinServers...)
	w.api.membersErr = errors.New("down")
	w.pass(t)
	if l, _ := w.label(t); l != "optional" || w.c.Status.JoinProxy != nil {
		t.Fatalf("members unread: label %q, status %+v", l, w.c.Status.JoinProxy)
	}
	w.api.membersErr = nil
	// Every listed server alive, one saying it takes none: off.
	w.pass(t)
	if _, on := w.label(t); on {
		t.Fatal("servers that say they take no header left the label on")
	}
}

// Narrowing the trust of servers that run required waits, with the label
// as it is: the spec must say optional first.
func TestJoinProxyNarrowFromRequiredWaits(t *testing.T) {
	for _, tc := range []struct {
		name string
		to   *v1.ControlOnlyJoinSpec
	}{
		{"unset", nil},
		{"narrower", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}}, joinEnv("10.40.102.0/28,10.40.102.16/28", "required"), true)
			w.pass(t)
			if l, _ := w.label(t); l != "required" {
				t.Fatalf("before: label %q", l)
			}
			w.setJoin(t, tc.to)
			w.now = w.now.Add(time.Hour)
			for range 3 {
				if ended := w.pass(t); ended != "" {
					t.Fatalf("%s restarted", ended)
				}
			}
			if l, _ := w.label(t); l != "required" {
				t.Fatalf("the label changed to %q: the routers must keep sending to required servers", l)
			}
			if st, msg := w.cond(t); st != "False/Waiting" || !strings.Contains(msg, "set proxyHeader to optional with the ranges the servers trust now") || w.c.Status.JoinProxyHeaderOffAt != nil {
				t.Fatalf("condition %s %q, off at %v", st, msg, w.c.Status.JoinProxyHeaderOffAt)
			}
		})
	}
	// Widening is no narrowing: it rolls with the label on.
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, joinEnv("10.40.102.0/28", "required"), true)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}})
	if w.pass(t) == "" {
		t.Fatal("widening the ranges restarted nothing")
	}
	if l, _ := w.label(t); l != "required" {
		t.Fatalf("widening: label %q", l)
	}
}

// status.joinProxy is set only while every live server serves, runs its
// pod's settings (its token says so) and all agree.
func TestJoinProxyStatus(t *testing.T) {
	env := joinEnv("10.40.102.0/28 10.40.102.16/28", "")
	for _, tc := range []struct {
		name string
		edit func(w *joinWorld)
		ok   bool
	}{
		{"all agree", func(*joinWorld) {}, true},
		{"a server not serving", func(w *joinWorld) {
			setNode(t, w.cellRig, "prod-server-2", func(n *v1.AerolNode) { n.Status.State = v1.StatePending })
		}, false},
		{"a server not alive", func(w *joinWorld) { w.api.members[2].Alive = false }, false},
		{"a server not listed", func(w *joinWorld) { w.api.members = w.api.members[:2] }, false},
		{"a server running other settings", func(w *joinWorld) { w.api.members[1].JoinProxy = "o:ef0c6a94f7e3c89b" }, false},
		{"a pod with other settings", func(w *joinWorld) {
			var p corev1.Pod
			if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-1"}, &p); err != nil {
				t.Fatal(err)
			}
			p.Spec.Containers[0].Env = joinEnv("10.40.102.0/28", "")
			if err := w.cl.Update(context.Background(), &p); err != nil {
				t.Fatal(err)
			}
			w.api.members[1].JoinProxy = joinproxy.EnvToken("10.40.102.0/28", "")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}}, env, true)
			tc.edit(w)
			if err := w.sync(t); err != nil {
				t.Fatal(err)
			}
			s := w.c.Status.JoinProxy
			if !tc.ok {
				if s != nil {
					t.Fatalf("status = %+v, want none", s)
				}
				return
			}
			if s == nil || s.ProxyHeader != "required" || strings.Join(s.TrustedProxies, ",") != "10.40.102.0/28,10.40.102.16/28" {
				t.Fatalf("status = %+v", s)
			}
		})
	}
}

// A cell that runs its own servers gets status.joinProxy from its pods
// (the chart's template) and no label or hold: it has no link routers.
func TestJoinProxyOwnServers(t *testing.T) {
	c := testCluster()
	c.Status.Version = c.Spec.Version
	env := joinEnv("10.40.102.0/28", "optional")
	var objs []client.Object
	for _, n := range joinServers {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a", env...))
	}
	g := newCellRig(t, c, objs...)
	g.api.members = voters("prod-server-0", joinServers...)
	for i := range g.api.members {
		g.api.members[i].JoinProxy = joinproxy.EnvToken("10.40.102.0/28", "optional")
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if s := g.c.Status.JoinProxy; s == nil || s.ProxyHeader != "optional" {
		t.Fatalf("status = %+v", s)
	}
	if hold := g.r.syncJoinProxy(context.Background(), g.c, liveServers(nodesOf(t, g)), g.api.members, true); hold != "" {
		t.Fatalf("hold %q on a cell with no link routers", hold)
	}
}

func nodesOf(t *testing.T, g *cellRig) []v1.AerolNode {
	t.Helper()
	var list v1.AerolNodeList
	if err := g.cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// NodeRecord counts a server's join proxy token at the length a server
// sends, so the name check never measures less than a node gossips.
func TestRecordJoinProxyLength(t *testing.T) {
	if tok := joinproxy.EnvToken("10.40.102.0/28", "optional"); len(recordJoinProxy) != len(tok) {
		t.Fatalf("recordJoinProxy is %d bytes, a token %d (%q)", len(recordJoinProxy), len(tok), tok)
	}
}

// A label that cannot be taken off holds every restart and starts no
// grace: the grace runs only from a pass where the label is off. A label
// that cannot be put on, a link Service or pods that cannot be read, say
// so and change nothing.
func TestJoinProxyWriteFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	build := func(t *testing.T, j *v1.ControlOnlyJoinSpec, label string, funcs interceptor.Funcs) (*ClusterReconciler, *v1.AerolCluster, []v1.AerolNode) {
		t.Helper()
		c := bootstrapped(joinCell(j))
		labels := map[string]string{LabelCluster: "prod"}
		if label != "" {
			labels[LabelJoinProxyHeader] = label
		}
		objs := []client.Object{c, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: LinkService("prod"), Namespace: testNS, Labels: labels}}}
		var nodes []v1.AerolNode
		for _, n := range joinServers {
			s := server(n, v1.StateServing)
			nodes = append(nodes, *s)
			objs = append(objs, s, limitsPod(n, n+"-a", joinEnv("10.40.102.0/28", "optional")...))
		}
		cl := newFakeClientWith(t, funcs, objs...)
		return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(10), Now: func() time.Time { return now }}, c, nodes
	}
	members := voters("prod-server-0", joinServers...)
	for i := range members {
		members[i].JoinProxy = joinproxy.EnvToken("10.40.102.0/28", "optional")
	}
	failServices := interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if _, ok := obj.(*corev1.Service); ok {
			return errors.New("denied")
		}
		return cl.Update(ctx, obj, opts...)
	}}

	r, c, nodes := build(t, nil, "optional", failServices)
	if hold := r.syncJoinProxy(ctx, c, nodes, members, true); !strings.Contains(hold, "could not be taken off the link Service: denied") || c.Status.JoinProxyHeaderOffAt != nil {
		t.Fatalf("a failed removal: hold %q, off at %v", hold, c.Status.JoinProxyHeaderOffAt)
	}

	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, "", failServices)
	if hold := r.syncJoinProxy(ctx, c, nodes, members, true); hold != "" || c.Status.JoinProxy == nil {
		t.Fatalf("a failed label: hold %q, status %+v", hold, c.Status.JoinProxy)
	}

	failGet := func(kind string) interceptor.Funcs {
		return interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, svc := obj.(*corev1.Service); (kind == "service") == svc {
				if _, pod := obj.(*corev1.Pod); svc || pod {
					return errors.New("unreachable")
				}
			}
			return cl.Get(ctx, key, obj, opts...)
		}}
	}
	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "", failGet("service"))
	if hold := r.syncJoinProxy(ctx, c, nodes, members, true); !strings.Contains(hold, "the link Service could not be read: unreachable") {
		t.Fatalf("the Service unread: hold %q", hold)
	}
	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "", failGet("pod"))
	c.Status.JoinProxy = &v1.JoinProxyStatus{ProxyHeader: "optional"}
	if hold := r.syncJoinProxy(ctx, c, nodes, members, true); !strings.Contains(hold, "the servers' pods could not be read: unreachable") || c.Status.JoinProxy != nil {
		t.Fatalf("the pods unread: hold %q, status %+v", hold, c.Status.JoinProxy)
	}
}

func (w *joinWorld) setLabel(t *testing.T, v string) {
	t.Helper()
	var svc corev1.Service
	if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: LinkService("prod")}, &svc); err != nil {
		t.Fatal(err)
	}
	if v == "" {
		delete(svc.Labels, LabelJoinProxyHeader)
	} else {
		svc.Labels[LabelJoinProxyHeader] = v
	}
	if err := w.cl.Update(context.Background(), &svc); err != nil {
		t.Fatal(err)
	}
}

// required straight from no header (the chart's default mode) makes no
// server required: the label cannot come on while no server takes the
// header, so the roll waits for optional first, however long. Then the
// rollout's own steps go through.
func TestJoinProxyToRequiredWaits(t *testing.T) {
	w := newJoinWorld(t, nil, nil, false)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})
	for range 3 {
		w.now = w.now.Add(time.Hour)
		if ended := w.pass(t); ended != "" {
			t.Fatalf("%s was made required with no label on", ended)
		}
	}
	if _, on := w.label(t); on {
		t.Fatal("the label came on with no server taking the header")
	}
	if st, msg := w.cond(t); st != "False/Waiting" || !strings.Contains(msg, joinProxyHoldToRequired) {
		t.Fatalf("condition %s %q", st, msg)
	}
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"})
	w.rollAll(t, "then optional", func(pass, before int, l string, on bool) {
		if on && before < len(joinServers) {
			t.Fatalf("pass %d: label %q with %d of 3 servers made again", pass, l, before)
		}
	})
}

// While servers run required, a server that says it takes no header does
// not take the label off (that would make every required server refuse
// the routers' joins): the label stays, and the cell warns, once, naming
// the server, until it says it takes the header again. Each cause reaches
// the operator as the same fact, a listed, alive server with no token:
// its gossip record cut to fit, its join listener not started, or a
// release from before the header. Under optional the same fact takes the
// label off (TestJoinProxyLabelNeedsEveryServer).
func TestJoinProxyRequiredKeepsTheLabel(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(m *aerolapi.Node)
	}{
		{"its record cut to fit", func(m *aerolapi.Node) { m.JoinProxy = "" }},
		{"its join listener not started", func(m *aerolapi.Node) { m.JoinProxy = "" }},
		{"rolled back below this release", func(m *aerolapi.Node) { m.JoinProxy, m.Version = "", "v0.8.2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, joinEnv("10.40.102.0/28", "required"), true)
			w.pass(t)
			if l, _ := w.label(t); l != "required" {
				t.Fatalf("before: label %q", l)
			}
			tok := w.api.members[1].JoinProxy
			tc.edit(&w.api.members[1])
			var warnings int
			for range 2 {
				w.pass(t)
				for _, e := range w.ev {
					if strings.Contains(e, "JoinProxyHeaderNotTaken") {
						warnings++
					}
				}
				if l, _ := w.label(t); l != "required" {
					t.Fatalf("the label is %q: the required servers would refuse the routers' joins", l)
				}
			}
			cond := meta.FindStatusCondition(w.c.Status.Conditions, CondJoinProxyHeaderTaken)
			if cond == nil || cond.Reason != "ServerTakesNoHeader" || !strings.Contains(cond.Message, "required: prod-server-1.") || warnings != 1 {
				t.Fatalf("condition %+v, %d warnings", cond, warnings)
			}
			w.api.members[1].JoinProxy = tok
			w.pass(t)
			if meta.FindStatusCondition(w.c.Status.Conditions, CondJoinProxyHeaderTaken) != nil {
				t.Fatal("the warning stayed after the server took the header again")
			}
		})
	}
}

// A label someone sets by hand (anyone who may edit Services in the
// cell's namespace) is put right in the next pass: taken off while the
// servers do not all take the header, put back when taken off while they
// do, and given the servers' mode.
func TestJoinProxyHandSetLabel(t *testing.T) {
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, nil, false)
	w.setLabel(t, "required")
	w.pass(t)
	if l, on := w.label(t); on {
		t.Fatalf("a hand-set label %q stayed while no server takes the header", l)
	}

	w = newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28", "optional"), true)
	w.pass(t)
	w.setLabel(t, "")
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("a label taken off by hand is %q after a pass", l)
	}
	w.setLabel(t, "required")
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("a hand-set value stayed: %q", l)
	}
}
