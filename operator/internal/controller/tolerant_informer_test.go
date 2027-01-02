package controller

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The real informer, against an API server that holds one AerolCluster
// the Go types cannot read among good ones (#2833): controller-runtime's
// cache, client-go's reflector and the scheme's JSON decoder, as the
// operator runs them. It syncs, with a stub for the bad one; and a watch
// event that breaks a good one later leaves the watch running, so the
// next change to another cell still arrives. Before, the list failed as a
// whole, the cache never synced, and the operator could not start.
func TestInformerSyncsWithAnUnreadableCell(t *testing.T) {
	cell := func(name, rv, spec string) string {
		return `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"` + name + `","namespace":"` + testNS +
			`","resourceVersion":"` + rv + `","uid":"uid-` + name + `"},"spec":` + spec + `}`
	}
	good := `{"version":"v0.8.3"}`
	bad := `{"workerPools":[{"name":"general","maxMachineAge":"3d"}]}`
	items := []string{cell("a", "8", good), cell("bad", "9", bad), cell("c", "10", good)}
	events := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/aerolclusters") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		if q.Get("watch") != "true" && q.Get("watch") != "1" {
			fmt.Fprintf(w, `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolClusterList","metadata":{"resourceVersion":"10"},"items":[%s]}`, strings.Join(items, ","))
			return
		}
		flusher := w.(http.Flusher)
		if q.Get("sendInitialEvents") == "true" {
			// The watch-list stream (client-go 1.35+): the items, then the
			// bookmark that ends them.
			for _, it := range items {
				fmt.Fprintf(w, `{"type":"ADDED","object":%s}`+"\n", it)
			}
			fmt.Fprint(w, `{"type":"BOOKMARK","object":{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"resourceVersion":"10","annotations":{"k8s.io/initial-events-end":"true"}}}}`+"\n")
		}
		flusher.Flush()
		for {
			select {
			case e := <-events:
				fmt.Fprintln(w, e)
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	}))
	defer srv.Close()

	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(v1.GroupVersion.WithKind("AerolCluster"), meta.RESTScopeNamespace)
	mapper.Add(v1.GroupVersion.WithKind("AerolClusterList"), meta.RESTScopeNamespace)
	c, err := cache.New(&rest.Config{Host: srv.URL}, cache.Options{Scheme: testScheme(t), Mapper: mapper,
		DefaultNamespaces: map[string]cache.Config{testNS: {}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Start(ctx) }()
	syncCtx, syncCancel := context.WithTimeout(ctx, 15*time.Second)
	defer syncCancel()
	if _, err := c.GetInformer(syncCtx, &v1.AerolCluster{}); err != nil {
		t.Fatalf("the informer never synced: %v", err)
	}
	if !c.WaitForCacheSync(syncCtx) {
		t.Fatal("the cache never synced")
	}
	var list v1.AerolClusterList
	if err := c.List(ctx, &list); err != nil || len(list.Items) != 3 {
		t.Fatalf("list: %d %v", len(list.Items), err)
	}
	get := func(name string) *v1.AerolCluster {
		var got v1.AerolCluster
		if err := c.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &got); err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		return &got
	}
	if get("bad").Undecodable() == nil || get("a").Undecodable() != nil || get("a").Spec.Version != "v0.8.3" {
		t.Fatal("the cache does not hold a stub for the bad cell and the good ones whole")
	}
	// Cell a is broken by a change, then cell c changes: the watch is
	// still up for c's.
	events <- `{"type":"MODIFIED","object":` + cell("a", "11", bad) + `}`
	events <- `{"type":"MODIFIED","object":` + cell("c", "12", `{"version":"v0.8.4"}`) + `}`
	deadline := time.Now().Add(10 * time.Second)
	for {
		if get("a").Undecodable() != nil && get("c").Spec.Version == "v0.8.4" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the watch stopped: a %v, c %q", get("a").Undecodable(), get("c").Spec.Version)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
