package controller

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The want is an HMAC with the cell's key (#2803, CodeQL #1774): the same
// fields give the same want under one key, another key gives another,
// and it carries no value.
func TestChartWantIsKeyed(t *testing.T) {
	m := map[string]string{"env:SB_TOKEN_MAX_TTL": "2h", "env:SB_AUDIT_EXPORT": "s3://audit", "env:SB_CLUSTER_X": "secret:x/y"}
	same := map[string]string{"env:SB_CLUSTER_X": "secret:x/y", "env:SB_AUDIT_EXPORT": "s3://audit", "env:SB_TOKEN_MAX_TTL": "2h"}
	a, b := []byte("key-a"), []byte("key-b")
	want := chartWant(a, m)
	if !regexp.MustCompile(`^chart=hmac:[0-9a-f]{16}$`).MatchString(want) {
		t.Fatalf("want %q", want)
	}
	if chartWant(a, same) != want {
		t.Fatal("the same fields in another order give another want")
	}
	if chartWant(b, m) == want {
		t.Fatal("another key gives the same want: the want is not keyed")
	}
	m["env:SB_TOKEN_MAX_TTL"] = "3h"
	if chartWant(a, m) == want {
		t.Fatal("another value gives the same want")
	}
	for _, v := range []string{"2h", "s3://audit", "secret:x/y"} {
		if strings.Contains(want, v) {
			t.Fatalf("the want %q holds %q", want, v)
		}
	}
}

// The key is the cell's own: made once in a Secret the cell owns, the
// same after an operator restart (a new reconciler), and read only in
// roll mode. A deleted Secret gives a new key.
func TestSettingsWantKeyIsTheCellsOwn(t *testing.T) {
	ctx := context.Background()
	c := testCluster()
	c.UID = "cell-uid"
	cl := newFakeClient(t, c, templates(t))
	reconciler := func() *ClusterReconciler {
		return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Templates: "aerolvm-pod-templates", Now: time.Now}
	}
	secret := func() (*corev1.Secret, error) {
		var s corev1.Secret
		err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: SettingsKeySecret(c.Name)}, &s)
		return &s, err
	}
	// Report mode reads no key, and makes no Secret.
	if sc := reconciler().readRoleChart(ctx, c, TemplateServer); !sc.ok || sc.key != nil {
		t.Fatalf("report mode: ok %v, key %v, why %q", sc.ok, sc.key, sc.why)
	}
	if _, err := secret(); !apierrors.IsNotFound(err) {
		t.Fatalf("report mode made the key's Secret: %v", err)
	}
	c.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	sc := reconciler().readRoleChart(ctx, c, TemplateGateway)
	if !sc.ok || len(sc.key) != 32 {
		t.Fatalf("roll mode: ok %v, key %d bytes, why %q", sc.ok, len(sc.key), sc.why)
	}
	s, err := secret()
	if err != nil || len(s.Data[settingsKeyKey]) == 0 || !metav1.IsControlledBy(s, c) {
		t.Fatalf("the key's Secret %+v %v", s, err)
	}
	if string(s.Data[settingsKeyKey]) == string(sc.key) {
		t.Fatal("the Secret's bytes are the key: no derivation")
	}
	// An operator restart: the same key.
	again, err := reconciler().settingsWantKey(ctx, c)
	if err != nil || string(again) != string(sc.key) {
		t.Fatalf("after a restart: %x %v, want %x", again, err, sc.key)
	}
	// The Secret deleted: a new key, for a new run.
	if err := cl.Delete(ctx, s); err != nil {
		t.Fatal(err)
	}
	fresh, err := reconciler().settingsWantKey(ctx, c)
	if err != nil || string(fresh) == string(sc.key) {
		t.Fatalf("a new Secret, the same key: %x %v", fresh, err)
	}
}

// A new key gives every want a new value, and that alone rolls nothing:
// servers, gateways and workers whose pods match the chart are not made
// again, replaced or retired, whatever the want their record holds.
func TestSettingsKeyChangeRollsNothing(t *testing.T) {
	ctx := context.Background()
	other := "chart=hmac:0000000000000000"

	c := localChartCell()
	c.Spec.ChartSettingsRoll.Servers = v1.ChartSettingsRoll
	g := chartRig(t, c, serverTemplates(t), serverTemplates(t), nil)
	g.c.Status.CellLimitsRoll = &v1.CellLimitsRollStatus{Node: "prod-server-1", PodUID: "pod-1", Want: other, At: metav1.NewTime(time.Now())}
	for range 2 {
		if err := g.sync(t); err != nil {
			t.Fatal(err)
		}
	}
	if st, msg := g.current(t); st != "True/Current" || len(g.ended(t)) != 0 {
		t.Fatalf("servers: %s %q, ended %v", st, msg, g.ended(t))
	}

	gc := testCluster()
	gc.Spec.ChartSettingsRoll.Gateways = v1.ChartSettingsRoll
	gw := settingsGatewayRig(t, gc, gatewayTemplates(t), gatewayTemplates(t))
	if err := gw.r.writeGatewayRollRecord(ctx, gw.c, gatewayRollRecord{node: "prod-gateway-x", at: gatewayBorn, marked: gatewayBorn, want: other}); err != nil {
		t.Fatal(err)
	}
	gw.syncGateways(t)
	if st, msg := gw.gatewayCond(t); st != "True/Current" || len(gw.marked(t, AnnotationReplace)) != 0 {
		t.Fatalf("gateways: %s %q, marked %v", st, msg, gw.marked(t, AnnotationReplace))
	}

	w := newWorkerWorld(t, v1.ChartSettingsRoll, time.Unix(1_900_000_000, 0), nil)
	if err := w.cr.writeWorkerRollRecord(ctx, w.cluster(t), workerRollRecord{want: other, at: time.Unix(1_800_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if got := workerCond(w.ensure(t)); !strings.HasPrefix(got, "True/Current") || w.node(w.name).Annotations[v1.AnnotationDecommission] == "true" {
		t.Fatalf("workers: %s", got)
	}
}
