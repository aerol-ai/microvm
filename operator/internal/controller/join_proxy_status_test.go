package controller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

var joinServers = []string{"prod-server-0", "prod-server-1", "prod-server-2"}

// joinWorld is a three-server control-only cell with its link Service,
// whose servers the test restarts as the node controller would: a pod
// ended by the roll is made again from status.joinProxyTarget
// (serverSettingsEnv), and its server then gossips the token of the
// settings it starts with. Each pass checks the orders the label and the
// target keep (checkMade, pass).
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

func (w *joinWorld) label(t *testing.T) (string, bool) {
	t.Helper()
	var svc corev1.Service
	if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: LinkService("prod")}, &svc); err != nil {
		t.Fatal(err)
	}
	v, ok := svc.Labels[LabelJoinProxyHeader]
	return v, ok
}

// running is each server's pod settings (trusted ranges, required), for
// the servers that have a pod.
func (w *joinWorld) running(t *testing.T) map[string]serverJoin {
	t.Helper()
	out := map[string]serverJoin{}
	for _, n := range joinServers {
		var p corev1.Pod
		if err := w.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: n}, &p); err != nil {
			continue
		}
		env := podEnv(&p, []string{envJoinTrustedProxies, envJoinProxyHeader})
		s := serverJoin{pod: &p, raw: env[envJoinTrustedProxies], token: joinproxy.EnvToken(env[envJoinTrustedProxies], env[envJoinProxyHeader])}
		if s.token != "" {
			s.trusted, _ = joinproxy.ParseTrusted(s.raw)
			s.optional = joinproxy.TokenOptional(s.token)
		}
		out[n] = s
	}
	return out
}

// checkMade holds the two orders for a server made again with env, while
// the others run as in others: a required server only once the label has
// said required for the grace, so the routers send the header first; fewer
// ranges than another server trusts only once the label has been off for
// the grace, so the routers have stopped sending it.
func (w *joinWorld) checkMade(t *testing.T, name string, env map[string]string, others map[string]serverJoin) {
	t.Helper()
	tok := joinproxy.EnvToken(env[envJoinTrustedProxies], env[envJoinProxyHeader])
	label, on := w.label(t)
	wasRequired := false
	for _, s := range others {
		wasRequired = wasRequired || (len(s.trusted) > 0 && !s.optional)
	}
	if tok != "" && !joinproxy.TokenOptional(tok) && !wasRequired {
		// A router sends to an optional cell only with its switch on, so
		// only the label saying required, for the grace, proves it sends.
		at := w.c.Status.JoinProxyHeaderRequiredAt
		if !on || label != "required" || at == nil || w.now.Before(at.Add(joinProxyLabelGrace)) {
			t.Fatalf("%s made required at %s with the label %q (required since %v): the routers may not send the header yet", name, w.now, label, at)
		}
	}
	made, _ := joinproxy.ParseTrusted(env[envJoinTrustedProxies])
	for n, s := range others {
		if n == name || len(s.trusted) == 0 || joinproxy.Covers(made, s.trusted) {
			continue
		}
		off := w.c.Status.JoinProxyHeaderOffAt
		if on || off == nil || w.now.Before(off.Add(joinProxyLabelGrace)) {
			t.Fatalf("%s made trusting %q, fewer ranges than %s's %q, at %s with the label %q (off at %v)", name, env[envJoinTrustedProxies], n, s.raw, w.now, label, off)
		}
	}
}

// pass runs one pass of the roll, then makes again any server it ended,
// checking the orders. It returns the server ended, or "".
func (w *joinWorld) pass(t *testing.T) string {
	t.Helper()
	before := w.running(t)
	labelBefore, _ := w.label(t)
	if err := w.sync(t); err != nil {
		t.Fatal(err)
	}
	// As the reconcile ends every pass: the status written, so a spec
	// edit (setJoin) reads it back as the operator left it.
	if err := w.cl.Status().Update(context.Background(), w.c); err != nil {
		t.Fatal(err)
	}
	w.ev = w.events()
	// A label that was on never comes off while a server runs required.
	if labelBefore != "" {
		for n, s := range before {
			if len(s.trusted) > 0 && !s.optional {
				if _, on := w.label(t); !on {
					t.Fatalf("the label came off while %s runs required", n)
				}
			}
		}
	}
	ended := ""
	for _, n := range joinServers {
		if w.podUID(t, n) != "" {
			continue
		}
		ended = n
		w.made++
		w.seq++
		env := append([]corev1.EnvVar{{Name: "SB_CLUSTER_LINK_LISTEN", Value: "0.0.0.0:7443"}}, serverSettingsEnv(w.c)...)
		w.checkMade(t, n, envMap(env), w.running(t))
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

// settle runs passes, the clock moving step each, until every server was
// made again (w.made reaching want) and the cell says it is in sync, then
// one more pass for the label. It fails past max passes.
func (w *joinWorld) settle(t *testing.T, name string, step time.Duration, want int) {
	t.Helper()
	for range 40 {
		w.now = w.now.Add(step)
		w.pass(t)
		if st, _ := w.cond(t); w.made >= want && (st == "True/InSync" || st == "") {
			w.pass(t)
			return
		}
	}
	st, msg := w.cond(t)
	t.Fatalf("%s: %d servers made again and the cell says %s %q", name, w.made, st, msg)
}

func (w *joinWorld) runs(t *testing.T, trusted, header string) {
	t.Helper()
	want := joinproxy.EnvToken(trusted, header)
	for n, s := range w.running(t) {
		if s.token != want {
			t.Fatalf("%s runs %q %q, want %q %q", n, s.raw, s.token, trusted, header)
		}
	}
}

// The label's timing and the target's steps across the whole rollout and
// the way back, the orders checked at every pod made again: the label
// comes on only once every server takes the header, never goes off while
// a server runs required; a server goes required only once the label has
// been on for the grace, and trusts fewer ranges only once it has been
// off for the grace.
func TestJoinProxyLabelTiming(t *testing.T) {
	a := []string{"10.40.102.0/28", "10.40.102.16/28"}
	w := newJoinWorld(t, nil, nil, false)
	if w.pass(t) != "" {
		t.Fatal("a cell with no join settings restarted a server")
	}
	if _, on := w.label(t); on || w.c.Status.JoinProxy != nil || w.c.Status.JoinProxyTarget != nil {
		t.Fatalf("no settings: label on %v, status %+v, target %+v", on, w.c.Status.JoinProxy, w.c.Status.JoinProxyTarget)
	}

	// unset → optional.
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a, ProxyHeader: "optional"})
	if w.pass(t) != "" {
		t.Fatal("the pass that set the target restarted a server")
	}
	w.settle(t, "unset → optional", time.Second, 3)
	w.runs(t, "10.40.102.0/28,10.40.102.16/28", "optional")
	if l, on := w.label(t); !on || l != "optional" {
		t.Fatalf("every server runs optional: label %q, %v", l, on)
	}
	if s := w.c.Status.JoinProxy; s == nil || s.ProxyHeader != "optional" || strings.Join(s.TrustedProxies, ",") != "10.40.102.0/28,10.40.102.16/28" || s.ObservedGeneration != w.c.Generation {
		t.Fatalf("status = %+v", s)
	}

	// optional → required, after hours of optional (a28cba2): the label
	// says required in the pass the spec does, and the target waits the
	// grace from then, not from when the label came on hours ago; then
	// each server goes required, each restart naming only the mode.
	w.now = w.now.Add(5 * time.Hour)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: a, ProxyHeader: "required"})
	t0 := w.now
	if w.pass(t) != "" {
		t.Fatal("a server went required in the pass the spec asked for it")
	}
	if l, _ := w.label(t); l != "required" || w.c.Status.JoinProxyHeaderRequiredAt == nil || !w.c.Status.JoinProxyHeaderRequiredAt.Time.Equal(t0) {
		t.Fatalf("the spec asks for required: label %q, required since %v, want now", l, w.c.Status.JoinProxyHeaderRequiredAt)
	}
	if st, msg := w.cond(t); st != "False/Waiting" || !strings.Contains(msg, "the servers run proxyHeader optional until "+t0.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339)) {
		t.Fatalf("within the grace: condition %s %q", st, msg)
	}
	w.now = t0.Add(joinProxyLabelGrace - time.Second)
	if w.pass(t) != "" || w.c.Status.JoinProxyTarget.ProxyHeader != "optional" {
		t.Fatalf("within the grace: target %+v", w.c.Status.JoinProxyTarget)
	}
	w.made = 0
	w.now = t0.Add(joinProxyLabelGrace)
	if w.pass(t) != "" || w.c.Status.JoinProxyTarget.ProxyHeader != "required" {
		t.Fatalf("at the grace: target %+v, and no restart in the pass it changes", w.c.Status.JoinProxyTarget)
	}
	for i := 0; w.made == 0 && i < 4; i++ {
		w.pass(t)
	}
	if w.made != 1 || len(w.ev) != 1 || !strings.Contains(w.ev[0], "(settings that differ: SB_CLUSTER_JOIN_PROXY_HEADER);") {
		t.Fatalf("the first restart to required: %d made, events %q", w.made, w.ev)
	}
	w.settle(t, "optional → required", time.Second, 3)
	w.runs(t, "10.40.102.0/28,10.40.102.16/28", "required")
	if l, _ := w.label(t); l != "required" || w.c.Status.JoinProxy == nil || w.c.Status.JoinProxy.ProxyHeader != "required" {
		t.Fatalf("every server runs required: label %q, status %+v", l, w.c.Status.JoinProxy)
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
	w.settle(t, "required → optional", time.Second, 3)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("every server runs optional: label %q", l)
	}

	// optional → unset: the label comes off first; the target keeps the
	// ranges until the grace after it, saying so.
	w.setJoin(t, nil)
	if w.pass(t) != "" {
		t.Fatal("a server restarted in the pass that took the label off")
	}
	off := w.c.Status.JoinProxyHeaderOffAt
	if _, on := w.label(t); on || off == nil || !off.Time.Equal(w.now) {
		t.Fatalf("label on %v, off at %v", on, off)
	}
	if st, msg := w.cond(t); st != "False/Waiting" || !strings.Contains(msg, "the servers trust fewer ranges from "+off.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339)) {
		t.Fatalf("within the grace: condition %s %q", st, msg)
	}
	w.made = 0
	w.settle(t, "optional → unset", 30*time.Second, 3)
	w.runs(t, "", "")
	if w.c.Status.JoinProxy != nil || w.c.Status.JoinProxyHeaderOffAt != nil || w.c.Status.JoinProxyTarget != nil {
		t.Fatalf("after: status %+v, off at %v, target %+v", w.c.Status.JoinProxy, w.c.Status.JoinProxyHeaderOffAt, w.c.Status.JoinProxyTarget)
	}
}

// required straight from no header (the chart's default mode) goes
// through optional on its own: no server is made required until every
// server took the header as optional, the label came on saying required,
// and the grace passed from then.
func TestJoinProxyStagesRequired(t *testing.T) {
	w := newJoinWorld(t, nil, nil, false)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})
	// The label comes on already saying required (a28cba2): the grace
	// counts from that pass.
	first := ""
	for i := 0; first == "" && i < 20; i++ {
		w.now = w.now.Add(20 * time.Second)
		w.pass(t)
		first, _ = w.label(t)
	}
	if at := w.c.Status.JoinProxyHeaderRequiredAt; first != "required" || at == nil || !at.Time.Equal(w.now) {
		t.Fatalf("the label came on as %q, required since %v, want required from now", first, at)
	}
	w.settle(t, "none → required", 20*time.Second, 6)
	w.runs(t, "10.40.102.0/28", "required")
	if l, _ := w.label(t); l != "required" {
		t.Fatalf("label %q", l)
	}
}

// The way back from required, to fewer ranges or none, goes through
// optional on its own, the label kept while a server runs required, then
// off, then the grace, then the fewer ranges. Widening under required
// keeps the label on and rolls.
func TestJoinProxyNarrowFromRequired(t *testing.T) {
	for _, tc := range []struct {
		name          string
		to            *v1.ControlOnlyJoinSpec
		trusted, mode string
	}{
		{"unset", nil, "", ""},
		{"fewer ranges, optional", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, "10.40.102.0/28", "optional"},
		{"fewer ranges, required", &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "10.40.102.0/28", "required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}}, joinEnv("10.40.102.0/28,10.40.102.16/28", "required"), true)
			w.pass(t)
			if l, _ := w.label(t); l != "required" {
				t.Fatalf("before: label %q", l)
			}
			w.setJoin(t, tc.to)
			if w.pass(t) != "" {
				t.Fatal("a server restarted in the pass the target changed")
			}
			if tg := w.c.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "optional" || strings.Join(tg.TrustedProxies, ",") != "10.40.102.0/28,10.40.102.16/28" {
				t.Fatalf("first step: target %+v, want the ranges the servers trust, optional", tg)
			}
			w.made = 0
			w.settle(t, tc.name, 20*time.Second, 6)
			w.runs(t, tc.trusted, tc.mode)
		})
	}

	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, joinEnv("10.40.102.0/28", "required"), true)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}})
	w.made = 0
	w.settle(t, "widening under required", time.Second, 3)
	w.runs(t, "10.40.102.0/28,10.40.102.16/28", "required")
	if l, _ := w.label(t); l != "required" {
		t.Fatalf("widening: label %q", l)
	}
}

// Widening under optional takes the label off while any server does not
// trust the new range yet, so no router sends a header a server would
// refuse; it comes back on once every server does.
func TestJoinProxyWideningUnderOptional(t *testing.T) {
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28", "optional"), true)
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("before: label %q", l)
	}
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}, ProxyHeader: "optional"})
	w.pass(t)
	if _, on := w.label(t); on {
		t.Fatal("the label stayed on while the servers do not trust the new range")
	}
	w.made = 0
	w.settle(t, "widening", time.Second, 3)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("after: label %q", l)
	}
}

// A server made again by anything but the roll (an eviction, a drain, a
// person) gets the target, not the spec: optional while the spec's
// required waits for the grace, the wider ranges while the fewer wait for
// theirs (P2-2). The node controller makes it through Stamp, which reads
// serverSettingsEnv.
func TestJoinProxyRemadeGetsTheTarget(t *testing.T) {
	stamped := func(t *testing.T, w *joinWorld) map[string]string {
		t.Helper()
		c := pinControlOnly(startedControlOnly(w.c.DeepCopy()))
		return podEnv(stampedServer(t, c, "prod-server-1", "evicted"), []string{envJoinTrustedProxies, envJoinProxyHeader})
	}
	// Staging: the label on for less than the grace, the spec required.
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28", "optional"), true)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})
	w.pass(t)
	if env := stamped(t, w); env[envJoinProxyHeader] != "optional" {
		t.Fatalf("a pod made mid-staging runs %v, want optional", env)
	}
	// The way back: the label off for less than the grace.
	w = newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28", "10.40.102.16/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28,10.40.102.16/28", "optional"), true)
	w.pass(t)
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"})
	w.pass(t)
	w.now = w.now.Add(joinProxyLabelGrace - time.Second)
	w.pass(t)
	if env := stamped(t, w); env[envJoinTrustedProxies] != "10.40.102.0/28,10.40.102.16/28" {
		t.Fatalf("a pod made within the grace runs %v, want the wider ranges", env)
	}
}

// A server whose running build says it takes no header keeps the label
// off while the servers run optional, whatever its pod's env says; the
// label goes on once it says so, and off again if a server later says it
// takes none (an image rolled back). The label is on the link Service
// only, and the operator's own Service write keeps it.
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
// (the chart's template) and no label, target or hold: it has no link
// routers, and its servers take a change when their pods are made again.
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
	// Times left from when it was control-only go (a28cba2, #2811).
	at := metav1.Now()
	g.c.Status.JoinProxyHeaderRequiredAt, g.c.Status.JoinProxyHeaderOnAt = &at, &at
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if s := g.c.Status.JoinProxy; s == nil || s.ProxyHeader != "optional" {
		t.Fatalf("status = %+v", s)
	}
	if g.c.Status.JoinProxyHeaderRequiredAt != nil || g.c.Status.JoinProxyHeaderOnAt != nil {
		t.Fatalf("times kept on a cell of its own: required since %v, on at %v", g.c.Status.JoinProxyHeaderRequiredAt, g.c.Status.JoinProxyHeaderOnAt)
	}
	if p := g.r.syncJoinProxy(context.Background(), g.c, liveServers(nodesOf(t, g)), g.api.members, true); p != (joinProxyPass{}) || g.c.Status.JoinProxyTarget != nil {
		t.Fatalf("pass %+v, target %+v on a cell with no link routers", p, g.c.Status.JoinProxyTarget)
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

// A cell whose servers' gossip records would lose the token says so
// (NamesTooLong): no server could say it takes the header, so the label
// would never come on, and no other reason would show.
func TestJoinProxyNamesTooLong(t *testing.T) {
	c := joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})
	if joinProxyNamesTooLong(c) {
		t.Fatal("the test cell's names are too long")
	}
	long := c.DeepCopy()
	long.Name = strings.Repeat("n", 80)
	if !joinProxyNamesTooLong(long) {
		t.Fatal("an 80-character cell name keeps the token")
	}
	r := &ClusterReconciler{Recorder: record.NewFakeRecorder(4)}
	r.joinProxyWarning(long, []string{"prod-server-1"}, true)
	if cond := meta.FindStatusCondition(long.Status.Conditions, CondJoinProxyHeaderTaken); cond == nil || cond.Reason != "NamesTooLong" {
		t.Fatalf("condition %+v", cond)
	}
	r.joinProxyWarning(long, nil, false)
	if meta.FindStatusCondition(long.Status.Conditions, CondJoinProxyHeaderTaken) != nil {
		t.Fatal("the warning stayed")
	}
}

// A label that cannot be taken off starts no grace and keeps the target's
// wider ranges; a label that cannot be put on starts no clock toward
// required; a link Service or pods that cannot be read hold the roll.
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
	p := r.syncJoinProxy(ctx, c, nodes, members, true)
	if tg := c.Status.JoinProxyTarget; c.Status.JoinProxyHeaderOffAt != nil || tg == nil || strings.Join(tg.TrustedProxies, ",") != "10.40.102.0/28" ||
		!strings.Contains(p.why, "only once the join proxy label is off") {
		t.Fatalf("a failed removal: off at %v, target %+v, pass %+v", c.Status.JoinProxyHeaderOffAt, tg, p)
	}

	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "", failServices)
	p = r.syncJoinProxy(ctx, c, nodes, members, true)
	if tg := c.Status.JoinProxyTarget; c.Status.JoinProxyHeaderOnAt != nil || tg == nil || tg.ProxyHeader != "optional" || c.Status.JoinProxy == nil {
		t.Fatalf("a failed label: on at %v, target %+v, status %+v", c.Status.JoinProxyHeaderOnAt, tg, c.Status.JoinProxy)
	}

	failGet := func(kind string) interceptor.Funcs {
		return interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			_, svc := obj.(*corev1.Service)
			_, pod := obj.(*corev1.Pod)
			if (kind == "service" && svc) || (kind == "pod" && pod) {
				return errors.New("unreachable")
			}
			return cl.Get(ctx, key, obj, opts...)
		}}
	}
	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "", failGet("service"))
	if p := r.syncJoinProxy(ctx, c, nodes, members, true); !strings.Contains(p.hold, "the link Service could not be read: unreachable") {
		t.Fatalf("the Service unread: %+v", p)
	}
	r, c, nodes = build(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, "", failGet("pod"))
	c.Status.JoinProxy = &v1.JoinProxyStatus{ProxyHeader: "optional"}
	if p := r.syncJoinProxy(ctx, c, nodes, members, true); !strings.Contains(p.hold, "the servers' pods could not be read: unreachable") || c.Status.JoinProxy != nil {
		t.Fatalf("the pods unread: %+v, status %+v", p, c.Status.JoinProxy)
	}
}

// canonicalRanges and sameTarget, at their edges.
func TestJoinProxyTargetHelpers(t *testing.T) {
	r := []netip.Prefix{netip.MustParsePrefix("10.40.102.16/28"), netip.MustParsePrefix("10.40.102.5/28"), netip.MustParsePrefix("10.40.102.0/28")}
	if got := strings.Join(canonicalRanges(r), ","); got != "10.40.102.0/28,10.40.102.16/28" {
		t.Fatalf("canonicalRanges = %q", got)
	}
	a := &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}
	for _, tc := range []struct {
		x, y *v1.JoinProxySettings
		same bool
	}{
		{nil, nil, true},
		{nil, &v1.JoinProxySettings{}, true},
		{&v1.JoinProxySettings{ProxyHeader: "optional"}, nil, true},
		{a, nil, false},
		{nil, a, false},
		{a, &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, true},
		{a, &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "required"}, false},
	} {
		if sameTarget(tc.x, tc.y) != tc.same {
			t.Errorf("sameTarget(%+v, %+v) != %v", tc.x, tc.y, tc.same)
		}
	}
}

// No server pod is made without the join target while the spec asks for
// trusted proxies (a new cell, or a status wiped): the node controller
// waits, and says so; the cluster pass seeds the target, and the pod then
// gets it (Fable's P2).
func TestServerWaitsForTheJoinTarget(t *testing.T) {
	ctx := context.Background()
	// The cluster's own CA: an external one makes the pod wait for its
	// certificate first.
	c := startedControlOnly(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}))
	srv := node("prod-server-1", v1.RoleServer, "", "z-b")
	g := newNodeRig(t, c, srv, machine("m1"))
	g.reconcile(srv.Name)
	if g.pod(testNS, srv.Name) != nil {
		t.Fatal("a server pod was made with no join target")
	}
	var n v1.AerolNode
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: srv.Name}, &n); err != nil {
		t.Fatal(err)
	}
	if n.Status.State != v1.StatePending || !strings.Contains(n.Status.Reason, "join target") {
		t.Fatalf("the server says %s %q", n.Status.State, n.Status.Reason)
	}

	var cur v1.AerolCluster
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &cur); err != nil {
		t.Fatal(err)
	}
	var nodes v1.AerolNodeList
	if err := g.cl.List(ctx, &nodes); err != nil {
		t.Fatal(err)
	}
	r := &ClusterReconciler{Client: g.cl, Scheme: g.cl.Scheme(), Now: time.Now}
	if err := r.seedJoinTarget(ctx, &cur, nodes.Items); err != nil {
		t.Fatal(err)
	}
	// No pod and no label yet: optional, the spec's required waiting for
	// the label.
	if tg := cur.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "optional" || strings.Join(tg.TrustedProxies, ",") != "10.40.102.0/28" {
		t.Fatalf("seeded target %+v", tg)
	}
	if err := g.cl.Status().Update(ctx, &cur); err != nil {
		t.Fatal(err)
	}
	g.reconcile(srv.Name)
	p := g.pod(testNS, srv.Name)
	if p == nil {
		t.Fatal("no server pod once the target is set")
	}
	if env := podEnv(p, []string{envJoinTrustedProxies, envJoinProxyHeader}); env[envJoinTrustedProxies] != "10.40.102.0/28" || env[envJoinProxyHeader] != "optional" {
		t.Fatalf("the server pod runs %v", env)
	}
}

// After a status wipe the seed reads what the servers run: it demotes no
// server that runs required, and narrows no trust, though the times the
// steps wait on are gone.
func TestSeedJoinTargetAfterAWipe(t *testing.T) {
	ctx := context.Background()
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, joinEnv("10.40.102.0/28", "required"), true)
	w.setLabel(t, "required")
	if err := w.r.seedJoinTarget(ctx, w.c, nodesOf(t, w.cellRig)); err != nil {
		t.Fatal(err)
	}
	if tg := w.c.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "required" {
		t.Fatalf("required servers, status wiped: seeded %+v", tg)
	}
	// Seeded once: a target already set is left alone.
	w.c.Status.JoinProxyTarget.ProxyHeader = "optional"
	if err := w.r.seedJoinTarget(ctx, w.c, nodesOf(t, w.cellRig)); err != nil || w.c.Status.JoinProxyTarget.ProxyHeader != "optional" {
		t.Fatalf("a set target was seeded again: %+v, %v", w.c.Status.JoinProxyTarget, err)
	}

	w = newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28,10.40.102.16/28", "optional"), true)
	if err := w.r.seedJoinTarget(ctx, w.c, nodesOf(t, w.cellRig)); err != nil {
		t.Fatal(err)
	}
	if tg := w.c.Status.JoinProxyTarget; tg == nil || strings.Join(tg.TrustedProxies, ",") != "10.40.102.0/28,10.40.102.16/28" {
		t.Fatalf("a narrowing, status wiped: seeded %+v, want the wider ranges", tg)
	}
	// Nothing pending: nothing seeded.
	if !joinTargetPending(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})) || joinTargetPending(joinCell(nil)) {
		t.Fatal("joinTargetPending")
	}
}

// The cluster pass seeds the target first, stores it and stops there: the
// nodes wait for the next pass, which reads the cache the node controller
// reads too.
func TestReconcileSeedsTheJoinTarget(t *testing.T) {
	c := pinControlOnly(startedControlOnly(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})))
	r, _, cl := clusterRig(t, c)
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}})
	if err != nil || res.RequeueAfter != time.Second {
		t.Fatalf("the seeding pass: %+v, %v", res, err)
	}
	var got v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	if tg := got.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "optional" || strings.Join(tg.TrustedProxies, ",") != "10.40.102.0/28" {
		t.Fatalf("stored target %+v", tg)
	}
	var nodes v1.AerolNodeList
	if err := cl.List(context.Background(), &nodes); err != nil || len(nodes.Items) != 0 {
		t.Fatalf("the seeding pass made %d nodes (%v)", len(nodes.Items), err)
	}
}

// A refused pass still seeds the target first (it reads only the pods and
// the label), so a server pod lost while the spec is refused is made
// again, with the target, not held back until someone fixes the spec.
func TestRefusedCellStillSeedsTheJoinTarget(t *testing.T) {
	ctx := context.Background()
	c := startedControlOnly(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}))
	c.Spec.Servers.Count = 4 // refused: servers.count must be 3 or 5
	r, _, cl := clusterRig(t, c)
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
	if res, err := r.Reconcile(ctx, req); err != nil || res.RequeueAfter != time.Second {
		t.Fatalf("the seeding pass: %+v, %v", res, err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	var got v1.AerolCluster
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondRefused) {
		t.Fatalf("the cell is not refused: %+v", got.Status.Conditions)
	}
	if tg := got.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "optional" {
		t.Fatalf("a refused cell's target: %+v", tg)
	}
	// Its lost server pod is made again, with the target.
	srv := node("prod-server-1", v1.RoleServer, "", "z-b")
	g := newNodeRig(t, &got, srv, machine("m1"))
	g.reconcile(srv.Name)
	p := g.pod(testNS, srv.Name)
	if p == nil {
		t.Fatal("no server pod for a refused cell with its target set")
	}
	if env := podEnv(p, []string{envJoinTrustedProxies, envJoinProxyHeader}); env[envJoinTrustedProxies] != "10.40.102.0/28" || env[envJoinProxyHeader] != "optional" {
		t.Fatalf("the server pod runs %v", env)
	}
}

// A label that cannot be set to required starts no clock toward required:
// a target no server runs yet waits at optional for the label, and servers
// that run required already stay required (no roll down and back up).
func TestJoinProxyFailedLabelKeepsRequired(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	failServices := interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if _, ok := obj.(*corev1.Service); ok {
			return errors.New("denied")
		}
		return cl.Update(ctx, obj, opts...)
	}}
	build := func(t *testing.T, header string) (*ClusterReconciler, *v1.AerolCluster, []v1.AerolNode, []aerolapi.Node) {
		t.Helper()
		c := bootstrapped(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}))
		// The label has been on for an hour, as optional: the spec asks
		// for required, so the label must say it, and the write fails.
		at := metav1.NewTime(now.Add(-time.Hour))
		c.Status.JoinProxyHeaderOnAt = &at
		objs := []client.Object{c, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: LinkService("prod"), Namespace: testNS,
			Labels: map[string]string{LabelCluster: "prod", LabelJoinProxyHeader: "optional"}}}}
		var nodes []v1.AerolNode
		for _, n := range joinServers {
			s := server(n, v1.StateServing)
			nodes = append(nodes, *s)
			objs = append(objs, s, limitsPod(n, n+"-a", joinEnv("10.40.102.0/28", header)...))
		}
		cl := newFakeClientWith(t, failServices, objs...)
		members := voters("prod-server-0", joinServers...)
		for i := range members {
			members[i].JoinProxy = joinproxy.EnvToken("10.40.102.0/28", header)
		}
		return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(10), Now: func() time.Time { return now }}, c, nodes, members
	}
	// The servers run required, the label says optional (set by hand, or
	// an older write), and putting it back fails: they stay required.
	r, c, nodes, members := build(t, "required")
	r.syncJoinProxy(ctx, c, nodes, members, true)
	if tg := c.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "required" {
		t.Fatalf("required servers, a failed label write: target %+v", tg)
	}
	// The servers run optional: the target waits at optional for the label.
	r, c, nodes, members = build(t, "optional")
	p := r.syncJoinProxy(ctx, c, nodes, members, true)
	if tg := c.Status.JoinProxyTarget; tg == nil || tg.ProxyHeader != "optional" || !strings.Contains(p.why, "the join proxy label says required, then for") {
		t.Fatalf("optional servers, a failed label write: target %+v, pass %+v", tg, p)
	}
}

// A status wiped in the middle of a narrowing seeds the wider ranges in
// the pods' own order, so no server restarts for the order alone.
func TestSeedKeepsThePodsOrder(t *testing.T) {
	ctx := context.Background()
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.16/28,10.40.102.0/28", "optional"), true)
	if err := w.r.seedJoinTarget(ctx, w.c, nodesOf(t, w.cellRig)); err != nil {
		t.Fatal(err)
	}
	if tg := w.c.Status.JoinProxyTarget; tg == nil || strings.Join(tg.TrustedProxies, ",") != "10.40.102.16/28,10.40.102.0/28" {
		t.Fatalf("seeded %+v, want the pods' own order", tg)
	}
	for range 3 {
		if ended := w.pass(t); ended != "" {
			t.Fatalf("%s restarted for the order of its ranges", ended)
		}
	}
	// Pods that differ: all their ranges, sorted.
	if list, ok := onePodList([]serverJoin{{pod: &corev1.Pod{}, raw: "10.40.102.0/28", trusted: []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28")}},
		{pod: &corev1.Pod{}, raw: "10.40.102.16/28", trusted: []netip.Prefix{netip.MustParsePrefix("10.40.102.16/28")}}}); ok {
		t.Fatalf("two lists read as one: %q", list)
	}
	if _, ok := onePodList(nil); ok {
		t.Fatal("no pod read as one list")
	}
}

// A CRD older than the operator drops status.joinProxyTarget on every
// write: the seed then says so (JoinProxyTargetStored False, FieldDropped,
// one Warning) and tries again each minute, not each second, instead of
// looping while every server pod waits with no word why. Once the field
// is kept, the condition goes.
func TestSeedTargetDroppedByAnOldCRD(t *testing.T) {
	ctx := context.Background()
	c := startedControlOnly(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}))
	r, _, cl := clusterRig(t, c)
	dropping := true
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if ac, ok := obj.(*v1.AerolCluster); ok && dropping {
				ac.Status.JoinProxyTarget = nil
			}
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	rec := record.NewFakeRecorder(10)
	r.Recorder = rec
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}
	for range 3 {
		res, err := r.Reconcile(ctx, req)
		if err != nil || res.RequeueAfter != time.Minute {
			t.Fatalf("a dropped target: %+v, %v, want a retry each minute", res, err)
		}
	}
	var got v1.AerolCluster
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondJoinProxyTargetStored)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "FieldDropped" || !strings.Contains(cond.Message, "CRD is older than this operator") {
		t.Fatalf("condition %+v", cond)
	}
	var warnings int
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "JoinProxyTargetDropped") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("%d warnings over three passes, want one", warnings)
	}

	// The CRD brought up: the target is kept, the condition goes.
	dropping = false
	if res, err := r.Reconcile(ctx, req); err != nil || res.RequeueAfter != time.Second {
		t.Fatalf("the field kept: %+v, %v", res, err)
	}
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.JoinProxyTarget == nil || meta.FindStatusCondition(got.Status.Conditions, CondJoinProxyTargetStored) != nil {
		t.Fatalf("target %+v, conditions %+v", got.Status.JoinProxyTarget, got.Status.Conditions)
	}
}

// A label kept while the members are unread (or a server unlisted) keeps
// its value: the spec turning required does not raise it with no proof,
// in that pass, that every server takes the header, and no clock starts.
// The next pass with the members read raises it, and the clock starts
// then (Fable, #2811).
func TestJoinProxyKeptLabelKeepsItsValue(t *testing.T) {
	w := newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}, joinEnv("10.40.102.0/28", "optional"), true)
	w.pass(t)
	if l, _ := w.label(t); l != "optional" {
		t.Fatalf("before: label %q", l)
	}
	w.setJoin(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}})
	w.api.membersErr = errors.New("down")
	w.pass(t)
	if l, _ := w.label(t); l != "optional" || w.c.Status.JoinProxyHeaderRequiredAt != nil || w.c.Status.JoinProxyTarget.ProxyHeader != "optional" {
		t.Fatalf("members unread: label %q, required since %v, target %+v", l, w.c.Status.JoinProxyHeaderRequiredAt, w.c.Status.JoinProxyTarget)
	}
	w.api.membersErr = nil
	w.now = w.now.Add(time.Minute)
	w.pass(t)
	if l, _ := w.label(t); l != "required" || w.c.Status.JoinProxyHeaderRequiredAt == nil || !w.c.Status.JoinProxyHeaderRequiredAt.Time.Equal(w.now) {
		t.Fatalf("members read: label %q, required since %v, want required from now", l, w.c.Status.JoinProxyHeaderRequiredAt)
	}
	// A server that runs required raises a kept label: it needs the header.
	w = newJoinWorld(t, &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}, joinEnv("10.40.102.0/28", "required"), true)
	w.pass(t)
	w.setLabel(t, "optional")
	w.api.members = w.api.members[:2]
	w.pass(t)
	if l, _ := w.label(t); l != "required" {
		t.Fatalf("a server runs required, a server unlisted: label %q", l)
	}
}

// A CRD from between #2801 and this field keeps joinProxyTarget but drops
// joinProxyHeaderRequiredAt: the pass's last write reads it back, says so
// (JoinProxyTargetStored False, FieldDropped, naming the field, one
// Warning) and retries each minute, where the clock would otherwise start
// again at every pass with no word why. A write with no time sent checks
// nothing, and the condition goes once the field is kept.
func TestRequiredAtDroppedByAnOldCRD(t *testing.T) {
	ctx := context.Background()
	c := startedControlOnly(joinCell(&v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}))
	c.Status.JoinProxyTarget = &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "optional"}
	base := newFakeClient(t, c)
	dropping := true
	cl := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if ac, ok := obj.(*v1.AerolCluster); ok && dropping {
				ac.Status.JoinProxyHeaderRequiredAt = nil
			}
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	rec := record.NewFakeRecorder(10)
	r := &ClusterReconciler{Client: cl, Scheme: base.Scheme(), Recorder: rec, Now: time.Now}
	var cur v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &cur); err != nil {
		t.Fatal(err)
	}
	pass := ctrl.Result{RequeueAfter: 30 * time.Second}
	for range 3 {
		at := metav1.Now()
		cur.Status.JoinProxyHeaderRequiredAt = &at
		if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res.RequeueAfter != time.Minute {
			t.Fatalf("a dropped time: %+v, %v, want a retry each minute", res, err)
		}
	}
	cond := meta.FindStatusCondition(cur.Status.Conditions, CondJoinProxyTargetStored)
	if cond == nil || cond.Reason != "FieldDropped" || !strings.Contains(cond.Message, "joinProxyHeaderRequiredAt") {
		t.Fatalf("condition %+v", cond)
	}
	var warnings int
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "JoinProxyTargetDropped") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("%d warnings over three passes, want one", warnings)
	}
	// The field kept: the condition goes, and the pass keeps its wait.
	dropping = false
	at := metav1.Now()
	cur.Status.JoinProxyHeaderRequiredAt = &at
	if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res != pass {
		t.Fatalf("the field kept: %+v, %v", res, err)
	}
	var got v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.JoinProxyHeaderRequiredAt == nil || meta.FindStatusCondition(got.Status.Conditions, CondJoinProxyTargetStored) != nil {
		t.Fatalf("stored time %v, conditions %+v", got.Status.JoinProxyHeaderRequiredAt, got.Status.Conditions)
	}
	// No time sent: nothing to read back.
	dropping = true
	cur.Status.JoinProxyHeaderRequiredAt = nil
	if res, err := r.writeStatusCheckingJoin(ctx, &cur, pass); err != nil || res != pass {
		t.Fatalf("no time: %+v, %v", res, err)
	}
}

// The reconcile itself ends with writeStatusCheckingJoin, not a plain
// status write: one full pass, on a cell whose label says required, with
// a CRD that drops joinProxyHeaderRequiredAt, reports the drop
// (JoinProxyTargetStored False, FieldDropped, one Warning) and retries in
// a minute. a28cba2's plant k2 (the pass's last write back to a plain
// update) passed every test before this one.
func TestReconcileReadsBackRequiredAt(t *testing.T) {
	ctx := context.Background()
	c := pinControlOnly(startedControlOnly(trialCluster()))
	c.Status.Version = c.Spec.Version
	c.Spec.Orchestrator.ControlOnly.Join = &v1.ControlOnlyJoinSpec{TrustedProxies: []string{"10.40.102.0/28"}}
	c.Status.JoinProxyTarget = &v1.JoinProxySettings{TrustedProxies: []string{"10.40.102.0/28"}, ProxyHeader: "required"}
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	link := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: LinkService("prod"), Namespace: testNS,
		Labels: map[string]string{LabelCluster: "prod", LabelJoinProxyHeader: "required"}}}
	r, api, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing), pod, link)
	api.members = voters("prod-server-0", "prod-server-0")
	api.members[0].JoinProxy = joinproxy.EnvToken("10.40.102.0/28", "required")
	r.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if ac, ok := obj.(*v1.AerolCluster); ok {
				ac.Status.JoinProxyHeaderRequiredAt = nil
			}
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	rec, ok := r.Recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder %T", r.Recorder)
	}
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}})
	if err != nil || res.RequeueAfter != time.Minute {
		t.Fatalf("a pass whose RequiredAt is dropped: %+v, %v, want a retry in a minute", res, err)
	}
	var got v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondJoinProxyTargetStored)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "FieldDropped" || !strings.Contains(cond.Message, "joinProxyHeaderRequiredAt") {
		t.Fatalf("condition %+v", cond)
	}
	var warnings int
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "Warning") && strings.Contains(e, "JoinProxyTargetDropped") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("%d JoinProxyTargetDropped warnings, want one", warnings)
	}
}
