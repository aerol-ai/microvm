package controller

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// settingsCluster is a three-server control-only cell with every edge
// setting, and fleet as given.
func settingsCluster(f *v1.FleetTicketSpec) *v1.AerolCluster {
	c := pinControlOnly(controlOnlyCluster())
	c.Status.Version = c.Spec.Version
	co := c.Spec.Orchestrator.ControlOnly
	co.EdgeDomain = "acme.aerol.cloud"
	co.EdgeDeny = []string{"44.200.0.0/16", "aerol.cloud", "aerol-edge-1.elb.us-east-1.amazonaws.com"}
	co.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com", "lb.bank.example.com"}
	co.AllowSharedCloudZone = true
	co.Fleet = f
	return c
}

// The digest is pinned: the names' order or the encoding changing would
// change every cell's want, and an operator upgrade would restart every
// server of every cell with settings. The values were worked out apart
// from this code (sha256 of NAME=len:value lines, in the names' order).
func TestSettingsDigest(t *testing.T) {
	// The link endpoints were added last (#2199), then the shared-zone
	// opt-in (#2207), then the backup recipients file (#2667), then the
	// join settings (#2785): a name is only ever added at the end, so the
	// digests below did not move.
	if want := []string{"SB_CLUSTER_EDGE_DOMAIN", "SB_CLUSTER_EDGE_DENY", "SB_CLUSTER_EDGE_HOST_ZONES", "SB_FLEET_CELL_ID", "SB_FLEET_TICKET_KEY", "SB_FLEET_TICKET_KEY_NEXT", "SB_CLUSTER_LINK_ENDPOINTS",
		"SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE", "SB_BACKUP_RECIPIENTS_FILE", "SB_CLUSTER_JOIN_TRUSTED_PROXIES", "SB_CLUSTER_JOIN_PROXY_HEADER"}; !slices.Equal(serverSettingEnvNames, want) {
		t.Fatalf("names = %q, want %q", serverSettingEnvNames, want)
	}
	all := map[string]string{
		envEdgeDomain: "acme.aerol.cloud", envEdgeDeny: "10.0.0.0/8,aerol.cloud", envEdgeHostZones: "elb.amazonaws.com",
		envFleetCellID: "use1-acme-7", envFleetTicketKey: "key-one", envFleetTicketKeyNext: "key-two",
	}
	if got := settingsDigest(all); got != "settings=sha256:87583bf5ffe77b15" {
		t.Fatalf("all six = %q", got)
	}
	if got := settingsDigest(map[string]string{envFleetTicketKeyNext: "key-two"}); got != "settings=sha256:d88813c428ceb655" {
		t.Fatalf("the next key alone = %q", got)
	}
	seven := map[string]string{envLinkEndpoints: "link-a.cell-1.example:443,link-b.cell-1.example:443"}
	for k, v := range all {
		seven[k] = v
	}
	if got := settingsDigest(seven); got != "settings=sha256:3635ba69ad3d6ecd" {
		t.Fatalf("all seven = %q", got)
	}
	seven[envEdgeAllowSharedCloudZone] = "true"
	if got := settingsDigest(seven); got != "settings=sha256:6084137b486f78ea" {
		t.Fatalf("all eight = %q", got)
	}
	if got := settingsDigest(map[string]string{envEdgeAllowSharedCloudZone: "true"}); got != "settings=sha256:607be774097fce93" {
		t.Fatalf("the shared-zone opt-in alone = %q", got)
	}
	// Most control-only cells have link endpoints and nothing else.
	if got := settingsDigest(map[string]string{envLinkEndpoints: "link.cell-1.example:443"}); got != "settings=sha256:1f1b662b2f32c6b2" {
		t.Fatalf("the link endpoints alone = %q", got)
	}
	if got := settingsDigest(map[string]string{envJoinTrustedProxies: "10.40.102.0/28", envJoinProxyHeader: "required"}); got != "settings=sha256:b068a35c9226bb49" {
		t.Fatalf("the join settings alone = %q", got)
	}
	if got := settingsDigest(map[string]string{envLinkEndpoints: "link.cell-1.example:443", envJoinTrustedProxies: "10.40.102.0/28", envJoinProxyHeader: "optional"}); got != "settings=sha256:f3d65953994cf287" {
		t.Fatalf("the link endpoints and the join settings = %q", got)
	}

	with := func(edit func(m map[string]string)) map[string]string {
		m := map[string]string{}
		for k, v := range all {
			m[k] = v
		}
		edit(m)
		return m
	}
	base := settingsDigest(all)
	for _, tc := range []struct {
		name string
		m    map[string]string
		same bool
	}{
		{"none", map[string]string{}, false},
		{"an empty value is unset", with(func(m map[string]string) { m[envFleetTicketKeyNext] = "" }), false},
		{"other names are not read", with(func(m map[string]string) { m["SB_CLUSTER_LINK_LISTEN"] = "0.0.0.0:7443" }), true},
		{"text moved between two settings", with(func(m map[string]string) {
			m[envEdgeDomain], m[envEdgeDeny] = "acme.aerol.cloud10.0.0.0/8", ",aerol.cloud"
		}), false},
		{"a value moved to the next name", with(func(m map[string]string) { m[envFleetTicketKey], m[envFleetTicketKeyNext] = "", "key-one" }), false},
	} {
		if got := settingsDigest(tc.m); (got == base) != tc.same {
			t.Errorf("%s: digest %q, base %q, want same %v", tc.name, got, base, tc.same)
		}
	}
	// Each setting alone moves the digest.
	for _, name := range serverSettingEnvNames {
		if settingsDigest(with(func(m map[string]string) { m[name] += "x" })) == base {
			t.Errorf("a change of %s left the digest as it was", name)
		}
	}
	// Empty and blank are unset: the same digest as no entry at all.
	for _, v := range []string{"", " ", "\t"} {
		unset := with(func(m map[string]string) { delete(m, envFleetTicketKeyNext) })
		blank := with(func(m map[string]string) { m[envFleetTicketKeyNext] = v })
		if settingsDigest(blank) != settingsDigest(unset) {
			t.Errorf("SB_FLEET_TICKET_KEY_NEXT=%q is not read as unset", v)
		}
	}
	if got := settingsDigest(map[string]string{envEdgeDomain: " "}); got != "" {
		t.Errorf("blank alone = %q, want none", got)
	}
}

// The env comes from one place; an empty list, an empty key or a fleet
// with nothing set gives no variable, as before; a cell that is not
// control-only has none.
func TestServerSettingsEnv(t *testing.T) {
	if env := serverSettingsEnv(testCluster()); env != nil {
		t.Fatalf("a cell of its own = %v", env)
	}
	if env := serverSettingsEnv(limitsCell()); env != nil {
		t.Fatalf("no settings = %v", env)
	}
	c := settingsCluster(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "key-one", TicketKeyNext: "key-two"})
	c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link-a.cell-1.example:443", "link-b.cell-1.example:443"}
	var got []string
	for _, e := range serverSettingsEnv(c) {
		got = append(got, e.Name+"="+e.Value)
	}
	// The link endpoints first, where the pod has always listed them.
	want := []string{
		"SB_CLUSTER_LINK_ENDPOINTS=link-a.cell-1.example:443,link-b.cell-1.example:443",
		"SB_CLUSTER_EDGE_DOMAIN=acme.aerol.cloud", "SB_CLUSTER_EDGE_DENY=44.200.0.0/16,aerol.cloud,aerol-edge-1.elb.us-east-1.amazonaws.com",
		"SB_CLUSTER_EDGE_HOST_ZONES=elb.us-east-1.amazonaws.com,lb.bank.example.com", "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true",
		"SB_FLEET_CELL_ID=use1-acme-7", "SB_FLEET_TICKET_KEY=key-one", "SB_FLEET_TICKET_KEY_NEXT=key-two",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("env = %q\nwant %q", got, want)
	}
}

// An edit that changes nothing a server reads gives the same want, so it
// restarts nothing.
func TestWantCellLimitsNoOpEdits(t *testing.T) {
	// A cell with neither limits nor settings keeps the want it had before
	// the settings: none. A trial keeps its exact text.
	if got := wantCellLimits(limitsCell()); got != "" {
		t.Fatalf("no limits, no settings = %q", got)
	}
	if got := wantCellLimits(trialCluster()); got != "SB_CLUSTER_TRIAL=true,SB_CLUSTER_MAX_SANDBOXES=50,SB_CLUSTER_MAX_WORKERS=2" {
		t.Fatalf("a trial = %q", got)
	}
	base := func() *v1.AerolCluster {
		c := controlOnlyCluster()
		c.Spec.Orchestrator.ControlOnly.EdgeDomain = "acme.aerol.cloud"
		c.Spec.Orchestrator.ControlOnly.Fleet = &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "key-one"}
		return c
	}
	want := wantCellLimits(base())
	if !strings.HasPrefix(want, "settings=sha256:") {
		t.Fatalf("want = %q", want)
	}
	for _, tc := range []struct {
		name string
		edit func(co *v1.ControlOnlySpec)
	}{
		{"edgeDeny nil to empty", func(co *v1.ControlOnlySpec) { co.EdgeDeny = []string{} }},
		{"edgeHostZones nil to empty", func(co *v1.ControlOnlySpec) { co.EdgeHostZones = []string{} }},
		{"edgeDeny one empty entry", func(co *v1.ControlOnlySpec) { co.EdgeDeny = []string{""} }},
		{"ticketKeyNext cleared", func(co *v1.ControlOnlySpec) { co.Fleet.TicketKeyNext = "" }},
		{"a setting the roll does not read", func(co *v1.ControlOnlySpec) {
			co.LinkService.Annotations = map[string]string{"service.beta.kubernetes.io/aws-load-balancer-type": "external"}
		}},
	} {
		c := base()
		tc.edit(c.Spec.Orchestrator.ControlOnly)
		if got := wantCellLimits(c); got != want {
			t.Errorf("%s: want %q, was %q", tc.name, got, want)
		}
	}
	// The link endpoints (#2199): a change moves the want; an empty list,
	// or one empty entry, is the same as none.
	noLinks := func() *v1.AerolCluster {
		c := base()
		c.Spec.Orchestrator.ControlOnly.LinkEndpoints = nil
		return c
	}
	if got := wantCellLimits(noLinks()); got == want {
		t.Fatalf("dropping the link endpoints left the want as it was: %q", got)
	}
	for _, tc := range []struct {
		name  string
		links []string
	}{
		{"linkEndpoints nil to empty", []string{}},
		{"linkEndpoints one empty entry", []string{""}},
	} {
		c := base()
		c.Spec.Orchestrator.ControlOnly.LinkEndpoints = tc.links
		if got := wantCellLimits(c); got != wantCellLimits(noLinks()) {
			t.Errorf("%s: want %q, was %q", tc.name, got, wantCellLimits(noLinks()))
		}
	}
	for _, tc := range []struct {
		name string
		edit func(co *v1.ControlOnlySpec)
	}{
		{"an endpoint added", func(co *v1.ControlOnlySpec) { co.LinkEndpoints = append(co.LinkEndpoints, "link-2.cell-1.example:443") }},
		{"an endpoint replaced", func(co *v1.ControlOnlySpec) { co.LinkEndpoints = []string{"link-new.cell-1.example:443"} }},
		// The shared-zone opt-in (#2207): turning it on restarts the
		// servers, as any edge setting does.
		{"allowSharedCloudZone turned on", func(co *v1.ControlOnlySpec) { co.AllowSharedCloudZone = true }},
	} {
		c := base()
		tc.edit(c.Spec.Orchestrator.ControlOnly)
		if got := wantCellLimits(c); got == want {
			t.Errorf("%s: the want stayed %q", tc.name, got)
		}
	}
	// A trial with settings: the limits as before, then the digest.
	c := trialCluster()
	c.Spec.Orchestrator.ControlOnly.Fleet = &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "key-one"}
	if got := wantCellLimits(c); !strings.HasPrefix(got, "SB_CLUSTER_TRIAL=true,SB_CLUSTER_MAX_SANDBOXES=50,SB_CLUSTER_MAX_WORKERS=2,settings=sha256:") {
		t.Fatalf("a trial with settings = %q", got)
	}
}

// A pod reads the same way: the order of its variables, an empty one and
// a blank one change nothing; a value from a reference differs.
func TestPodCellLimitsSettings(t *testing.T) {
	c := settingsCluster(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "key-one"})
	want := wantCellLimits(c)
	env := serverSettingsEnv(c)
	if got := podCellLimits(limitsPod("s", "u", env...)); got != want {
		t.Fatalf("a pod made from the spec = %q, want %q", got, want)
	}
	reversed := slices.Clone(env)
	slices.Reverse(reversed)
	if got := podCellLimits(limitsPod("s", "u", reversed...)); got != want {
		t.Fatalf("the same variables in another order = %q, want %q", got, want)
	}
	withEmpty := append(slices.Clone(env), corev1.EnvVar{Name: envFleetTicketKeyNext}, corev1.EnvVar{Name: "SB_OTHER", Value: "x"})
	if got := podCellLimits(limitsPod("s", "u", withEmpty...)); got != want {
		t.Fatalf("with an empty next key = %q, want %q", got, want)
	}
	blank := append(slices.Clone(env), corev1.EnvVar{Name: envFleetTicketKeyNext, Value: " "})
	if got := changedSettings(limitsPod("s", "u", blank...), c); len(got) != 0 {
		t.Fatalf("a blank next key named as changed: %q", got)
	}
	ref := slices.Clone(env)
	for i := range ref {
		if ref[i].Name == envFleetTicketKey {
			ref[i] = corev1.EnvVar{Name: envFleetTicketKey, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}}
		}
	}
	if got := podCellLimits(limitsPod("s", "u", ref...)); got == want {
		t.Fatalf("a key from a reference reads as the spec's: %q", got)
	}
	if got := changedSettings(limitsPod("s", "u", ref...), c); !slices.Equal(got, []string{envFleetTicketKey}) {
		t.Fatalf("changed = %q", got)
	}
	// A key from a reference on a cell whose spec sets none: the server
	// takes tickets the spec does not ask for, so it must not read as
	// unset.
	plain := controlOnlyCluster()
	secretKey := corev1.EnvVar{Name: envFleetTicketKey, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}}
	if got := podCellLimits(limitsPod("s", "u", secretKey)); got == wantCellLimits(plain) {
		t.Fatalf("a key from a reference, with none in the spec, reads as in sync: %q", got)
	}
	noAgent := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "other", Env: env}}}}
	if got := podCellLimits(noAgent); got != "" {
		t.Fatalf("a pod with no agent = %q", got)
	}
}

// A key rotation's first step adds ticketKeyNext and nothing else. It must
// reach every server before the fleet manager signs with the new key: one
// server at a time, the leader last, with no key in any message.
func TestSettingsRollKeyRotation(t *testing.T) {
	ctx := context.Background()
	key, next := fleetKey(t, 1), fleetKey(t, 2)
	c := settingsCluster(&v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: key})
	names := []string{"prod-server-0", "prod-server-1", "prod-server-2"}
	var objs []client.Object
	for _, n := range names {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a", serverSettingsEnv(c)...))
	}
	g := newCellRig(t, c, objs...)
	g.api.members = voters("prod-server-0", names...)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "True/InSync" || !strings.Contains(msg, "settings=sha256:") {
		t.Fatalf("before the rotation: condition %s %q", st, msg)
	}

	g.c.Spec.Orchestrator.ControlOnly.Fleet.TicketKeyNext = next
	if err := g.cl.Update(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	want := wantCellLimits(g.c)
	var order, said []string
	for round := range names {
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
			t.Fatalf("round %d ended %q, want one server", round, ended)
		}
		ev := g.events()
		if len(ev) != 1 || !strings.Contains(ev[0], "Warning CellLimitsRestart restarting "+ended[0]) || !strings.Contains(ev[0], "(settings that differ: SB_FLEET_TICKET_KEY_NEXT);") {
			t.Fatalf("round %d events = %q", round, ev)
		}
		ro := g.c.Status.CellLimitsRoll
		if ro == nil || ro.Node != ended[0] || ro.Want != want {
			t.Fatalf("round %d record = %+v, want %q", round, ro, want)
		}
		_, msg := g.cond(t)
		said = append(said, ev[0], msg, ro.Want)
		order = append(order, ended[0])
		if err := g.cl.Create(ctx, limitsPod(ended[0], ended[0]+"-b", serverSettingsEnv(g.c)...)); err != nil {
			t.Fatal(err)
		}
	}
	if order[2] != "prod-server-0" || g.api.transfers != 1 {
		t.Fatalf("order %q, transfers %d: the leader goes last, after one transfer", order, g.api.transfers)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, msg := g.cond(t); st != "True/InSync" || !strings.Contains(msg, want) || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("after the rotation: condition %s %q, record %+v", st, msg, g.c.Status.CellLimitsRoll)
	}
	for _, n := range names {
		if uid := g.podUID(t, n); uid != n+"-b" {
			t.Fatalf("%s runs %q, want its pod made with the new key", n, uid)
		}
	}
	for _, s := range said {
		for _, secretish := range []string{key, next, "44.200.0.0/16", "aerol-edge-1", "lb.bank.example.com"} {
			if strings.Contains(s, secretish) {
				t.Fatalf("%q carries the value %q", s, secretish)
			}
		}
	}
}

// A change of the link endpoints (#2199) reaches every server through the
// same restart: one at a time, a follower first, the leader last after
// one leadership transfer. A cell whose servers already run the
// endpoints is in sync before the change, so an operator upgrade that
// adds them to the want restarts nothing.
func TestSettingsRollLinkEndpoints(t *testing.T) {
	ctx := context.Background()
	c := controlOnlyCluster()
	c.Status.Version = c.Spec.Version
	names := []string{"prod-server-0", "prod-server-1", "prod-server-2"}
	var objs []client.Object
	for _, n := range names {
		objs = append(objs, server(n, v1.StateServing), limitsPod(n, n+"-a",
			corev1.EnvVar{Name: "SB_CLUSTER_LINK_LISTEN", Value: "0.0.0.0:7443"}, corev1.EnvVar{Name: envLinkEndpoints, Value: "link.cell-1.example:443"}))
	}
	g := newCellRig(t, c, objs...)
	g.api.members = voters("prod-server-0", names...)
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "True/InSync" || len(g.events()) != 0 {
		t.Fatalf("before the change: condition %s, events %q", st, g.events())
	}

	g.c.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link.cell-1.example:443", "link-2.cell-1.example:443"}
	if err := g.cl.Update(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	var order []string
	for round := range names {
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
			t.Fatalf("round %d ended %q, want one server", round, ended)
		}
		ev := g.events()
		if len(ev) != 1 || !strings.Contains(ev[0], "restarting "+ended[0]) || !strings.Contains(ev[0], "(settings that differ: SB_CLUSTER_LINK_ENDPOINTS);") {
			t.Fatalf("round %d events = %q", round, ev)
		}
		order = append(order, ended[0])
		if err := g.cl.Create(ctx, limitsPod(ended[0], ended[0]+"-b", serverSettingsEnv(g.c)...)); err != nil {
			t.Fatal(err)
		}
	}
	if order[2] != "prod-server-0" || g.api.transfers != 1 {
		t.Fatalf("order %q, transfers %d: the leader goes last, after one transfer", order, g.api.transfers)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "True/InSync" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("after the change: condition %s, record %+v", st, g.c.Status.CellLimitsRoll)
	}
}

// Settings removed (fleet dropped) also reach every server; once all run
// without them, the cell with no limits carries no condition.
func TestSettingsRollRemoved(t *testing.T) {
	ctx := context.Background()
	c := limitsCell()
	c.Status.Version = c.Spec.Version
	c.Spec.Orchestrator.ControlOnly.Fleet = &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: fleetKey(t, 1)}
	old := serverSettingsEnv(c)
	c.Spec.Orchestrator.ControlOnly.Fleet = nil
	g := newCellRig(t, c, server("prod-server-0", v1.StateServing), server("prod-server-1", v1.StateServing), server("prod-server-2", v1.StateServing),
		limitsPod("prod-server-0", "pod-0"), limitsPod("prod-server-1", "pod-1", old...), limitsPod("prod-server-2", "pod-2"))
	g.api.members = voters("prod-server-0", "prod-server-0", "prod-server-1", "prod-server-2")
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if g.podUID(t, "prod-server-1") != "" {
		t.Fatal("a server that still takes tickets was left running")
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "asks for no cell limits (settings that differ: SB_FLEET_CELL_ID, SB_FLEET_TICKET_KEY)") {
		t.Fatalf("events = %q", ev)
	}
	if err := g.cl.Create(ctx, limitsPod("prod-server-1", "pod-1b")); err != nil {
		t.Fatal(err)
	}
	if err := g.sync(t); err != nil {
		t.Fatal(err)
	}
	if st, _ := g.cond(t); st != "" || g.c.Status.CellLimitsRoll != nil {
		t.Fatalf("in sync with none: condition %q, record %+v", st, g.c.Status.CellLimitsRoll)
	}
}

// stampedServer is a server pod as the operator makes it (Stamp), so the
// roll is checked against the real env, not a copy of it.
func stampedServer(t *testing.T, c *v1.AerolCluster, name, uid string) *corev1.Pod {
	t.Helper()
	tm, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: node(name, v1.RoleServer, "", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-" + name})
	if err != nil {
		t.Fatal(err)
	}
	pod.Name, pod.Namespace, pod.UID = name, testNS, types.UID(uid)
	return pod
}

// An unchanged spec, reconciled again and again, never restarts a
// server: the pod the operator made reads as the spec asks, also with its
// variables in another order (as a webhook may write them back), and a
// no-op edit of the spec changes nothing either. Through the whole
// reconcile, on a trial (its one server) with every setting.
func TestSettingsUnchangedSpecNeverRolls(t *testing.T) {
	ctx := context.Background()
	c := pinControlOnly(startedControlOnly(trialCluster()))
	c.Status.Version = c.Spec.Version
	co := c.Spec.Orchestrator.ControlOnly
	co.LinkEndpoints = []string{"link-a.cell-1.example:443", "link-b.cell-1.example:443"}
	co.EdgeDomain = "acme.aerol.cloud"
	co.EdgeDeny = []string{"44.200.0.0/16", "aerol.cloud", "aerol-edge-1.elb.us-east-1.amazonaws.com"}
	co.EdgeHostZones = []string{"elb.us-east-1.amazonaws.com", "lb.bank.example.com"}
	co.AllowSharedCloudZone = true
	co.Fleet = &v1.FleetTicketSpec{CellID: "use1-acme-7", TicketKey: fleetKey(t, 1)}
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	agent := &pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	slices.SortFunc(agent.Env, func(a, b corev1.EnvVar) int { return strings.Compare(a.Name, b.Name) })
	r, api, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing), pod)
	api.members = voters("prod-server-0", "prod-server-0")
	rec, ok := r.Recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder %T", r.Recorder)
	}

	check := func(when string) {
		t.Helper()
		for range 3 {
			got := reconcileCluster(t, r)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondCellLimitsInSync)
			if cond == nil || cond.Reason != "InSync" || got.Status.CellLimitsRoll != nil {
				t.Fatalf("%s: condition %+v, record %+v", when, cond, got.Status.CellLimitsRoll)
			}
		}
		if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "pod-0" {
			t.Fatalf("%s: the server's pod is %q, want pod-0 left running", when, uid)
		}
		if api.transfers != 0 {
			t.Fatalf("%s: %d leadership transfers", when, api.transfers)
		}
	}
	check("unchanged")

	// No-op edits, stored as a person's apply would: the deny list set
	// again to the same entries, and the next key written as empty. (An
	// empty list where there was none: TestWantCellLimitsNoOpEdits.)
	var got v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
		t.Fatal(err)
	}
	got.Spec.Orchestrator.ControlOnly.LinkEndpoints = []string{"link-a.cell-1.example:443", "link-b.cell-1.example:443"}
	got.Spec.Orchestrator.ControlOnly.EdgeDeny = []string{"44.200.0.0/16", "aerol.cloud", "aerol-edge-1.elb.us-east-1.amazonaws.com"}
	got.Spec.Orchestrator.ControlOnly.Fleet.TicketKeyNext = ""
	if err := cl.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	check("after a no-op edit")
	for {
		select {
		case e := <-rec.Events:
			if strings.Contains(e, "CellLimits") {
				t.Fatalf("a roll event: %q", e)
			}
			continue
		default:
		}
		break
	}
}
