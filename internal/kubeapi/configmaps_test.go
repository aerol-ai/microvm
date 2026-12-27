package kubeapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ConfigMapValue: one GET of the named ConfigMap, with the pod's token, and
// the text under the key; a ConfigMap without the key is "not found", a
// missing one or a refusal is the API's error, and no read is made without
// a namespace, a name and a key.
func TestConfigMapValue(t *testing.T) {
	var paths, auth []string
	code := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths, auth = append(paths, r.Method+" "+r.URL.EscapedPath()), append(auth, r.Header.Get("Authorization"))
		if code != 0 {
			http.Error(w, `{"kind":"Status","reason":"Forbidden"}`, code)
			return
		}
		if r.URL.EscapedPath() != "/api/v1/namespaces/aerolvm/configmaps/corp-identity" {
			http.Error(w, `{"kind":"Status","reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"kind":"ConfigMap","data":{"identity.yaml":"version: 1\n","other":"x"}}`))
	}))
	defer srv.Close()
	k := &KubeClient{Host: srv.URL, Client: srv.Client(), Token: func() (string, error) { return "pod-token", nil }}
	ctx := context.Background()

	v, found, err := k.ConfigMapValue(ctx, "aerolvm", "corp-identity", "identity.yaml")
	if err != nil || !found || v != "version: 1\n" {
		t.Fatalf("value = %q, %v, %v", v, found, err)
	}
	if paths[0] != "GET /api/v1/namespaces/aerolvm/configmaps/corp-identity" || auth[0] != "Bearer pod-token" {
		t.Fatalf("request %q with %q", paths[0], auth[0])
	}
	if v, found, err := k.ConfigMapValue(ctx, "aerolvm", "corp-identity", "sso.yaml"); err != nil || found || v != "" {
		t.Fatalf("a missing key = %q, %v, %v; want not found", v, found, err)
	}
	if _, _, err := k.ConfigMapValue(ctx, "aerolvm", "gone", "identity.yaml"); APIErrorCode(err) != http.StatusNotFound {
		t.Fatalf("a missing ConfigMap: %v", err)
	}
	code = http.StatusForbidden
	if _, _, err := k.ConfigMapValue(ctx, "aerolvm", "corp-identity", "identity.yaml"); APIErrorCode(err) != http.StatusForbidden {
		t.Fatalf("a refused read: %v", err)
	}
	n := len(paths)
	for _, args := range [][3]string{{"", "corp-identity", "identity.yaml"}, {"aerolvm", "", "identity.yaml"}, {"aerolvm", "corp-identity", ""}} {
		if _, _, err := k.ConfigMapValue(ctx, args[0], args[1], args[2]); err == nil {
			t.Fatalf("%q read with a part missing", args)
		}
	}
	if len(paths) != n {
		t.Fatal("a read with a part missing reached the API")
	}
	k.Token = func() (string, error) { return "", errors.New("no token") }
	if _, _, err := k.ConfigMapValue(ctx, "aerolvm", "corp-identity", "identity.yaml"); err == nil {
		t.Fatal("a read with no token")
	}
}

// emptyRootMap is the gateway root ConfigMap as the chart makes it.
func emptyRootMap() map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{
			"name": "c-gateway-root", "namespace": "aerolvm", "resourceVersion": "3",
			"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
			"annotations": map[string]any{"helm.sh/resource-policy": "keep"},
		},
	}
}

// #2004: the gateways write the root ConfigMap as they write their Secret:
// a read, an update that keeps the chart's metadata, and a second update
// from the same read refused with 409, so of two gateways one writes.
func TestConfigMapReadAndUpdate(t *testing.T) {
	f := &fakeSecretAPI{obj: emptyRootMap(), version: 3, path: "/api/v1/namespaces/aerolvm/configmaps/c-gateway-root"}
	k := secretClient(t, f)
	ctx := context.Background()

	c, err := k.GetConfigMap(ctx, "aerolvm", "c-gateway-root")
	if err != nil {
		t.Fatal(err)
	}
	if c.ResourceVersion() != "3" {
		t.Fatalf("version %q", c.ResourceVersion())
	}
	if v, ok, err := c.Value("roots"); ok || v != "" || err != nil {
		t.Fatalf("an empty ConfigMap has roots: %q %v %v", v, ok, err)
	}
	c.SetOnly("roots", "ed25519:AAAA\n")
	written, err := k.UpdateConfigMap(ctx, "aerolvm", "c-gateway-root", c)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := written.Value("roots"); !ok || v != "ed25519:AAAA\n" || err != nil || written.ResourceVersion() != "4" {
		t.Fatalf("written %q %v %v at %s", v, ok, err, written.ResourceVersion())
	}
	md := f.puts[0]["metadata"].(map[string]any)
	if md["annotations"].(map[string]any)["helm.sh/resource-policy"] != "keep" || md["labels"] == nil {
		t.Fatalf("the update dropped the chart's metadata: %v", md)
	}
	c.SetOnly("roots", "ed25519:BBBB\n")
	if _, err := k.UpdateConfigMap(ctx, "aerolvm", "c-gateway-root", c); APIErrorCode(err) != http.StatusConflict {
		t.Fatalf("a stale update = %v, want 409", err)
	}
}

func TestConfigMapErrors(t *testing.T) {
	ctx := context.Background()
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusInternalServerError} {
		k := secretClient(t, &fakeSecretAPI{obj: emptyRootMap(), code: code})
		if _, err := k.GetConfigMap(ctx, "aerolvm", "c-gateway-root"); APIErrorCode(err) != code {
			t.Errorf("GET answered %d: error %v", code, err)
		}
		if _, err := k.UpdateConfigMap(ctx, "aerolvm", "c-gateway-root", &ConfigMap{obj: emptyRootMap()}); APIErrorCode(err) != code {
			t.Errorf("PUT answered %d: error %v", code, err)
		}
	}
	k := secretClient(t, &fakeSecretAPI{})
	for name, call := range map[string]func() error{
		"no namespace": func() error { _, err := k.GetConfigMap(ctx, "", "x"); return err },
		"no name": func() error {
			_, err := k.UpdateConfigMap(ctx, "aerolvm", "", &ConfigMap{obj: emptyRootMap()})
			return err
		},
		"no configmap": func() error { _, err := k.UpdateConfigMap(ctx, "aerolvm", "x", nil); return err },
		"no version": func() error {
			_, err := k.UpdateConfigMap(ctx, "aerolvm", "x", &ConfigMap{obj: map[string]any{"metadata": map[string]any{}}})
			return err
		},
	} {
		if err := call(); err == nil || APIErrorCode(err) != 0 {
			t.Errorf("%s: %v, want a refusal before any call", name, err)
		}
	}
	// A body of null is no object.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("null")) }))
	t.Cleanup(srv.Close)
	null := &KubeClient{Host: srv.URL, Client: srv.Client()}
	if _, err := null.GetConfigMap(ctx, "aerolvm", "x"); err == nil {
		t.Fatal("a null object read as a ConfigMap")
	}
	if _, err := null.UpdateConfigMap(ctx, "aerolvm", "x", &ConfigMap{obj: emptyRootMap()}); err == nil {
		t.Fatal("a null object read as a written ConfigMap")
	}
	// A value that is not text.
	c := &ConfigMap{obj: map[string]any{"data": map[string]any{"num": 5.0, "null": nil}}}
	if _, ok, err := c.Value("num"); !ok || err == nil {
		t.Fatal("a number read as a value")
	}
	if _, ok, err := c.Value("null"); ok || err != nil {
		t.Fatal("a null read as a value")
	}
}

// #2004 review: a root ConfigMap that holds anything beside its one key, or
// is immutable, is not what the gateways wrote. SetOnly makes the one key
// the whole content and keeps the rest of the object.
func TestConfigMapOnlyKey(t *testing.T) {
	for name, tc := range map[string]struct {
		obj       map[string]any
		only, imm bool
	}{
		"no data":                  {obj: map[string]any{}, only: true},
		"the key alone":            {obj: map[string]any{"data": map[string]any{"roots": "x"}}, only: true},
		"another key":              {obj: map[string]any{"data": map[string]any{"roots": "x", "more": "y"}}},
		"another key alone":        {obj: map[string]any{"data": map[string]any{"more": "y"}}},
		"binaryData of the key":    {obj: map[string]any{"binaryData": map[string]any{"roots": "eA=="}}},
		"binaryData beside it":     {obj: map[string]any{"data": map[string]any{"roots": "x"}, "binaryData": map[string]any{"b": "eA=="}}},
		"an empty binaryData":      {obj: map[string]any{"data": map[string]any{"roots": "x"}, "binaryData": map[string]any{}}, only: true},
		"immutable":                {obj: map[string]any{"data": map[string]any{"roots": "x"}, "immutable": true}, only: true, imm: true},
		"immutable false":          {obj: map[string]any{"immutable": false}, only: true},
		"immutable, not a boolean": {obj: map[string]any{"immutable": "true"}, only: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := &ConfigMap{obj: tc.obj}
			if c.OnlyKey("roots") != tc.only || c.Immutable() != tc.imm {
				t.Fatalf("OnlyKey = %v, Immutable = %v", c.OnlyKey("roots"), c.Immutable())
			}
			c.SetOnly("roots", "z")
			if v, ok, err := c.Value("roots"); !ok || v != "z" || err != nil || !c.OnlyKey("roots") || c.Immutable() != tc.imm {
				t.Fatalf("after SetOnly: %q %v %v, only %v", v, ok, err, c.OnlyKey("roots"))
			}
		})
	}
}
