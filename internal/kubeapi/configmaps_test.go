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
