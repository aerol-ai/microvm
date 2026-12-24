package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// gatewayRig is a remote cell's gateways, each with a running pod and a
// join Secret, that the leader lists alive. The leader's answer for them
// never changes by itself: with every gateway gone no report reaches the
// servers, so their last answer, alive, stands (#2029).
type gatewayRig struct {
	*nodeRig
	c     *v1.AerolCluster
	names []string
	cr    *ClusterReconciler
}

func newGatewayRig(t *testing.T) *gatewayRig {
	t.Helper()
	c := bootstrapped(testCluster())
	want := wantedGateways(c)
	if want < 2 {
		c.Spec.Gateways.MinReplicas, want = 2, 2
	}
	objs := []client.Object{machine("m1")}
	var names []string
	for i := range want {
		n := node("prod-gateway-g"+string(rune('a'+i)), v1.RoleGateway, "", "z-a")
		n.Labels = map[string]string{LabelCluster: "prod"}
		objs = append(objs, n)
		names = append(names, n.Name)
	}
	g := &gatewayRig{c: c, names: names}
	g.nodeRig = newNodeRig(t, c, objs...)
	g.cr = &ClusterReconciler{Client: g.cl, Scheme: g.cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: g.api.factory,
		Now: func() time.Time { return g.now }}
	for _, name := range names {
		g.reconcile(name)
		g.running(g.pod(testNS, name), "m1", true)
		g.api.nodes[name] = aerolapi.Node{Alive: true}
		g.reconcile(name)
		if g.joinSecret(name) == nil {
			s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: JoinSecret(name), Namespace: testNS}}
			if err := g.cl.Create(context.Background(), s); err != nil {
				t.Fatal(err)
			}
		}
	}
	return g
}

func (g *gatewayRig) joinSecret(name string) *corev1.Secret {
	g.t.Helper()
	var s corev1.Secret
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: JoinSecret(name)}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		g.t.Fatal(err)
	}
	return &s
}

// deletePod deletes a gateway's pod as kubectl does once its containers
// stopped: the object is gone.
func (g *gatewayRig) deletePod(name string) {
	g.t.Helper()
	if err := g.cl.Delete(context.Background(), g.pod(testNS, name)); err != nil {
		g.t.Fatal(err)
	}
}

// replacements runs the cluster controller's gateway step and returns the
// gateways it made.
func (g *gatewayRig) replacements() []string {
	g.t.Helper()
	ctx := context.Background()
	nodes, err := listNodes(ctx, g.cl, g.c)
	if err != nil {
		g.t.Fatal(err)
	}
	before := map[string]bool{}
	for _, n := range nodes {
		before[n.Name] = true
	}
	if err := g.cr.ensureGateways(ctx, g.c, nodes); err != nil {
		g.t.Fatal(err)
	}
	if nodes, err = listNodes(ctx, g.cl, g.c); err != nil {
		g.t.Fatal(err)
	}
	var made []string
	for _, n := range nodes {
		if !before[n.Name] && n.Spec.Role == v1.RoleGateway {
			made = append(made, n.Name)
		}
	}
	return made
}

func (g *gatewayRig) state(name string) string {
	g.t.Helper()
	n := g.node(name)
	if n == nil {
		return "<gone>"
	}
	return n.Status.State
}

// Every gateway of a remote cell goes at once while the leader lists each
// alive for good: each leaves the cluster, and new gateways are made, each
// a new node (#2029). Before the fix, lost() waited for "not alive"
// forever and the cell kept no gateway.
func TestLostGatewaysAllAtOnceAreReplaced(t *testing.T) {
	g := newGatewayRig(t)
	for _, name := range g.names {
		g.deletePod(name)
	}

	// The leader cannot be reached: nothing is removed, nothing is made.
	g.api.nodeErr = errors.New("dial tcp: connection refused")
	for _, name := range g.names {
		g.reconcile(name)
		if s := g.state(name); s != v1.StateSuspect {
			t.Fatalf("%s with the leader unreachable: state %s, want %s", name, s, v1.StateSuspect)
		}
	}
	if len(g.api.deleted) != 0 {
		t.Fatalf("left the cluster with the leader unreachable: %v", g.api.deleted)
	}
	if made := g.replacements(); len(made) != 0 {
		t.Fatalf("made %v with the old gateways still members", made)
	}

	// The leader answers, and still lists every gateway alive.
	g.api.nodeErr = nil
	for _, name := range g.names {
		g.reconcile(name)
	}
	if !slices.Equal(g.api.deleted, g.names) {
		t.Fatalf("deleted %v, want %v", g.api.deleted, g.names)
	}
	for i, forced := range g.api.deleteForced {
		if forced {
			t.Fatalf("delete %d forced: a gateway owns nothing, so the plain delete must do", i)
		}
	}
	for _, name := range g.names {
		if s := g.state(name); s != v1.StateRemoved {
			t.Fatalf("%s: state %s, want %s", name, s, v1.StateRemoved)
		}
		if g.joinSecret(name) != nil {
			t.Fatalf("%s kept its join Secret", name)
		}
	}
	made := g.replacements()
	if len(made) != len(g.names) {
		t.Fatalf("made %v, want %d new gateways", made, len(g.names))
	}
	for _, m := range made {
		if slices.Contains(g.names, m) {
			t.Fatalf("replacement %s reuses an old identity", m)
		}
	}
	for _, name := range g.names {
		g.reconcile(name)
		if s := g.state(name); s != "<gone>" {
			t.Fatalf("%s: removed AerolNode kept (%s)", name, s)
		}
	}
}

// The member delete, which writes the deny record that fences the old
// identity, comes before Removed. While it fails, the gateway stays a
// member, keeps its join Secret, and nothing replaces it.
func TestLostGatewayFenceBeforeReplacement(t *testing.T) {
	g := newGatewayRig(t)
	name := g.names[0]
	g.deletePod(name)
	g.api.deleteErr = errors.New("503: not the leader")
	for range 3 {
		g.reconcile(name)
		if s := g.state(name); s != v1.StateSuspect {
			t.Fatalf("delete failing: state %s, want %s", s, v1.StateSuspect)
		}
		if g.joinSecret(name) == nil {
			t.Fatal("delete failing: join Secret deleted")
		}
		if made := g.replacements(); len(made) != 0 {
			t.Fatalf("delete failing: made %v while the old identity is still allowed", made)
		}
	}
	if len(g.api.deleted) != 3 {
		t.Fatalf("delete tried %d times, want 3", len(g.api.deleted))
	}

	g.api.deleteErr = nil
	g.reconcile(name)
	if s := g.state(name); s != v1.StateRemoved {
		t.Fatalf("delete done: state %s, want %s", s, v1.StateRemoved)
	}
	if g.joinSecret(name) != nil {
		t.Fatal("delete done: join Secret kept")
	}
	if made := g.replacements(); len(made) != 1 {
		t.Fatalf("delete done: made %v, want one gateway", made)
	}
}

// Only a pod the API server says is gone counts. The cache can miss a pod
// that is there: then nothing leaves the cluster.
func TestLostGatewayWaitsForTheAPIServer(t *testing.T) {
	g := newGatewayRig(t)
	name := g.names[0]
	held := g.pod(testNS, name).DeepCopy()
	held.ResourceVersion = ""
	g.r.Reader = newFakeClient(t, held)
	g.deletePod(name) // gone from the cache only

	for range 2 {
		g.reconcile(name)
	}
	if len(g.api.deleted) != 0 || g.state(name) == v1.StateRemoved {
		t.Fatalf("left on a cache miss: deleted %v, state %s", g.api.deleted, g.state(name))
	}
	if made := g.replacements(); len(made) != 0 {
		t.Fatalf("made %v on a cache miss", made)
	}

	g.r.Reader = g.cl // the API server agrees now
	g.reconcile(name)
	if s := g.state(name); s != v1.StateRemoved || len(g.api.deleted) != 1 {
		t.Fatalf("gone at the API server: state %s, deleted %v", s, g.api.deleted)
	}
}

// A gateway whose pod is still there never leaves the cluster, whatever
// happens inside the pod: its agent container restarting, an upgrade
// swapping its image in place, or the pod terminating. lost() runs only
// once the pod object is gone. Every gateway at once, as in a rolling
// restart.
func TestGatewayRestartsKeepTheirIdentity(t *testing.T) {
	ctx := context.Background()
	for _, step := range []struct {
		name string
		do   func(g *gatewayRig, name string)
	}{
		{"agent container restarting", func(g *gatewayRig, name string) {
			p := g.pod(testNS, name)
			p.Status.ContainerStatuses[0].Ready = false
			p.Status.ContainerStatuses[0].RestartCount = 3
			p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			if err := g.cl.Status().Update(ctx, p); err != nil {
				g.t.Fatal(err)
			}
		}},
		{"image swapped in place", func(g *gatewayRig, name string) {
			if err := g.r.swapAgent(ctx, g.c, g.node(name), g.pod(testNS, name), "9.9.9"); err != nil {
				g.t.Fatal(err)
			}
		}},
		{"pod terminating", func(g *gatewayRig, name string) {
			p := g.pod(testNS, name)
			p.Finalizers = append(p.Finalizers, "test.aerol.ai/hold")
			if err := g.cl.Update(ctx, p); err != nil {
				g.t.Fatal(err)
			}
			g.deletePod(name)
			if p := g.pod(testNS, name); p == nil || p.DeletionTimestamp == nil {
				g.t.Fatal("pod not terminating")
			}
		}},
	} {
		t.Run(step.name, func(t *testing.T) {
			g := newGatewayRig(t)
			g.t = t
			for _, name := range g.names {
				step.do(g, name)
			}
			for range 2 {
				for _, name := range g.names {
					g.reconcile(name)
				}
			}
			if len(g.api.deleted) != 0 || len(g.api.gone) != 0 {
				t.Fatalf("deleted %v, called gone %v", g.api.deleted, g.api.gone)
			}
			for _, name := range g.names {
				if s := g.state(name); s == v1.StateRemoved || s == v1.StateSuspect {
					t.Fatalf("%s: state %s", name, s)
				}
			}
			if made := g.replacements(); len(made) != 0 {
				t.Fatalf("made %v", made)
			}
		})
	}
}
