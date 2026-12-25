package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/release"
)

func rel(v string) map[string]string {
	if v == "" {
		return nil
	}
	return map[string]string{v1.AnnotationRelease: v}
}

// An older release's CRD, or one that names none, never replaces a CRD
// that names a release; anything replaces a CRD that names none.
func TestCRDMayReplace(t *testing.T) {
	for _, tc := range []struct {
		have, want string
		ok         bool
	}{
		{"v0.8.0", "v0.8.0", true},
		{"v0.8.0", "v0.8.1", true},
		{"v0.8.0", "v1.0.0", true},
		{"v0.8.0", "v0.7.13", false},
		{"v0.8.0", "v0.8.0-rc.1", false},
		{"v0.8.0", "", false},
		{"v0.8.0", "dev", false},
		{"", "v0.1.0", true},
		{"", "", true},
		{"itest-abc", "", true},
		{"itest-abc", "v0.1.0", true},
	} {
		if got := CRDMayReplace(rel(tc.have), rel(tc.want)); got != tc.ok {
			t.Errorf("have %q, want %q: may replace = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
}

// crdBehindValue is aerolvm_operator_crd_behind for one CRD, and whether
// it exists.
func crdBehindValue(t *testing.T, name string) (float64, bool) {
	t.Helper()
	ch := make(chan prometheus.Metric, 8)
	crdsBehind.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		for _, l := range d.GetLabel() {
			if l.GetName() == "crd" && l.GetValue() == name {
				return d.GetGauge().GetValue(), true
			}
		}
	}
	return 0, false
}

func crdWith(name, release string) *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: rel(release)}}
}

// The operator marks each CRD older than itself, or one that names no
// release; a newer or equal one is 0; one it cannot read has no value.
func TestCRDReleaseCheck(t *testing.T) {
	s := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	clusters, nodes := AerolCRDs[0], AerolCRDs[1]
	t.Cleanup(func() { crdsBehind.Reset() })
	own := release.Version{Major: 0, Minor: 8, Patch: 0}
	ctx := context.Background()

	steps := []struct {
		name          string
		objs          []client.Object
		getErr        error
		clusters, nds float64 // -1: no value
	}{
		{"both at the operator's release", []client.Object{crdWith(clusters, "v0.8.0"), crdWith(nodes, "v0.8.0")}, nil, 0, 0},
		{"one older, one newer (another install runs ahead)", []client.Object{crdWith(clusters, "v0.7.9"), crdWith(nodes, "v0.9.0")}, nil, 1, 0},
		{"one names no release, one a build", []client.Object{crdWith(clusters, ""), crdWith(nodes, "dev")}, nil, 1, 1},
		{"a release candidate of the operator's release", []client.Object{crdWith(clusters, "v0.8.0-rc.2"), crdWith(nodes, "v0.8.0")}, nil, 1, 0},
		{"one not installed", []client.Object{crdWith(nodes, "v0.8.0")}, nil, -1, 0},
		{"cannot read them", []client.Object{crdWith(clusters, "v0.7.0"), crdWith(nodes, "v0.7.0")}, errors.New("forbidden"), -1, -1},
		{"readable again", []client.Object{crdWith(clusters, "v0.7.0"), crdWith(nodes, "v0.8.0")}, nil, 1, 0},
	}
	k := &CRDReleaseCheck{Release: "v0.8.0"}
	for _, st := range steps {
		b := fake.NewClientBuilder().WithScheme(s).WithObjects(st.objs...)
		if st.getErr != nil {
			err := st.getErr
			b = b.WithInterceptorFuncs(interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return err
			}})
		}
		k.Reader = b.Build()
		k.check(ctx, own)
		for _, c := range []struct {
			name string
			want float64
		}{{clusters, st.clusters}, {nodes, st.nds}} {
			got, ok := crdBehindValue(t, c.name)
			switch {
			case c.want < 0 && ok:
				t.Errorf("%s: %s has value %v, want none", st.name, c.name, got)
			case c.want >= 0 && (!ok || got != c.want):
				t.Errorf("%s: %s = %v (set %v), want %v", st.name, c.name, got, ok, c.want)
			}
		}
	}
	if k.last[clusters] != "behind" || k.last[nodes] != "ok" {
		t.Fatalf("last states = %v", k.last)
	}
}

// Start checks once at once, then on its ticker, until ctx ends. A build
// that is not a release checks nothing and returns.
func TestCRDReleaseCheckStart(t *testing.T) {
	s := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { crdsBehind.Reset() })
	crdsBehind.Reset()
	reads := make(chan string, 16)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(crdWith(AerolCRDs[0], "v0.7.0"), crdWith(AerolCRDs[1], "v0.8.0")).
		WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			reads <- key.Name
			return cl.Get(ctx, key, obj, opts...)
		}}).Build()

	// A dev build returns at once, having read nothing.
	devCtx, devCancel := context.WithCancel(context.Background())
	defer devCancel()
	devDone := make(chan error, 1)
	go func() { devDone <- (&CRDReleaseCheck{Reader: c, Release: "dev"}).Start(devCtx) }()
	select {
	case err := <-devDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a dev build is still checking")
	}
	if len(reads) != 0 {
		t.Fatalf("a dev build read %d CRDs", len(reads))
	}

	was := crdReleaseEvery
	crdReleaseEvery = 5 * time.Millisecond
	t.Cleanup(func() { crdReleaseEvery = was })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (&CRDReleaseCheck{Reader: c, Release: "v0.8.0"}).Start(ctx) }()
	for i := 0; i < 4; i++ { // two passes: at start and after one tick
		select {
		case <-reads:
		case <-time.After(10 * time.Second):
			t.Fatalf("read %d CRDs, want 4", i)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, ok := crdBehindValue(t, AerolCRDs[0]); !ok || got != 1 {
		t.Fatalf("%s = %v %v, want 1", AerolCRDs[0], got, ok)
	}
}
