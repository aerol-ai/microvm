package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	indexType = "application/vnd.oci.image.index.v1+json"
	digestA   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// fakeRegistry serves one tag, behind no login, a token login (the
// ghcr.io and ECR shape) or a basic login (a plain Harbor or registry:2).
type fakeRegistry struct {
	login string // "", "bearer" or "basic"
	user  string
	pass  string
	tags  map[string]string // "repo:tag" -> digest
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		u, p, ok := r.BasicAuth()
		if f.user != "" && (!ok || u != f.user || p != f.pass) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.Contains(r.URL.Query().Get("scope"), ":pull") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"token":"t0ken"}`)
		return
	}
	switch f.login {
	case "bearer":
		if r.Header.Get("Authorization") != "Bearer t0ken" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="http://%s/token",service="fake"`, r.Host))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case "basic":
		if u, p, ok := r.BasicAuth(); !ok || u != f.user || p != f.pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	repo, tag, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/"), "/manifests/")
	if !ok || r.Method != http.MethodHead {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !strings.Contains(r.Header.Get("Accept"), indexType) {
		// A multi-arch tag must be resolved to its index, not one CPU
		// type's manifest.
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	d, ok := f.tags[repo+":"+tag]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", indexType)
	w.Header().Set("Content-Length", "123")
	w.Header().Set("Docker-Content-Digest", d)
	w.WriteHeader(http.StatusOK)
}

func TestDigest(t *testing.T) {
	tests := []struct {
		name   string
		reg    fakeRegistry
		logins func(host string) Logins
		ref    string
		want   string // a digest, or a part of the error
	}{
		{name: "no login", reg: fakeRegistry{}, ref: "aerol/aerolvm:v0.7.3", want: digestA},
		{name: "token login, anonymous", reg: fakeRegistry{login: "bearer"}, ref: "aerol/aerolvm:v0.7.3", want: digestA},
		{name: "token login with the pull secret", reg: fakeRegistry{login: "bearer", user: "bank", pass: "s3cret"},
			logins: func(h string) Logins { return Logins{h: {Username: "bank", Password: "s3cret"}} }, ref: "aerol/aerolvm:v0.7.3", want: digestA},
		{name: "token login, wrong password", reg: fakeRegistry{login: "bearer", user: "bank", pass: "s3cret"},
			logins: func(h string) Logins { return Logins{h: {Username: "bank", Password: "nope"}} }, ref: "aerol/aerolvm:v0.7.3", want: "401"},
		{name: "basic login", reg: fakeRegistry{login: "basic", user: "bank", pass: "s3cret"},
			logins: func(h string) Logins { return Logins{h: {Username: "bank", Password: "s3cret"}} }, ref: "aerol/aerolvm:v0.7.3", want: digestA},
		{name: "basic login, none given", reg: fakeRegistry{login: "basic", user: "bank", pass: "s3cret"}, ref: "aerol/aerolvm:v0.7.3", want: "credential not found"},
		{name: "a tag that is not there", reg: fakeRegistry{}, ref: "aerol/aerolvm:v9.9.9", want: "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.reg.tags = map[string]string{"aerol/aerolvm:v0.7.3": digestA}
			srv := httptest.NewServer(&tt.reg)
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "http://")
			var logins Logins
			if tt.logins != nil {
				logins = tt.logins(host)
			}
			got, err := Resolver{Client: srv.Client()}.Digest(context.Background(), host+"/"+tt.ref, logins)
			if strings.HasPrefix(tt.want, "sha256:") {
				if err != nil || got != tt.want {
					t.Fatalf("Digest = %q, %v; want %s", got, err, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tt.want) {
				t.Fatalf("Digest = %q, %v; want an error with %q", got, err, tt.want)
			}
		})
	}
}

// TLS everywhere but loopback, unless the caller says otherwise.
func TestDigestTransport(t *testing.T) {
	reg := &fakeRegistry{tags: map[string]string{"aerol/aerolvm:v1": digestA}}
	srv := httptest.NewServer(reg)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if _, err := (Resolver{Client: srv.Client(), PlainHTTP: func(string) bool { return false }}).Digest(context.Background(), host+"/aerol/aerolvm:v1", nil); err == nil {
		t.Fatal("spoke TLS-less to a registry the caller said needs TLS")
	}
	if got, err := (Resolver{}).Digest(context.Background(), host+"/aerol/aerolvm:v1", nil); err != nil || got != digestA {
		t.Fatalf("the default client on loopback: %q, %v", got, err)
	}
	for host, want := range map[string]bool{
		"localhost": true, "localhost:5000": true, "127.0.0.1:5000": true, "[::1]:5000": true, "[::1]": true,
		"ghcr.io": false, "registry.bank.example:443": false, "10.0.0.5:5000": false, "localhost.evil.example": false,
	} {
		if got := loopback(host); got != want {
			t.Errorf("loopback(%s) = %v", host, got)
		}
	}
}

func TestDigestRefusesRefsWithNoTag(t *testing.T) {
	for _, ref := range []string{
		"ghcr.io/aerol-ai/aerolvm",
		"ghcr.io/aerol-ai/aerolvm:",
		"localhost:5000/aerolvm",
		"ghcr.io/aerol-ai/aerolvm:v1@" + digestA,
	} {
		if _, err := (Resolver{}).Digest(context.Background(), ref, nil); !errors.Is(err, ErrNotTagged) {
			t.Errorf("Digest(%s) = %v, want ErrNotTagged", ref, err)
		}
	}
	if _, err := (Resolver{}).Digest(context.Background(), "Not A Repo:v1", nil); err == nil || errors.Is(err, ErrNotTagged) {
		t.Errorf("a repository oras refuses: %v", err)
	}
}

func TestAddDockerConfig(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tests := []struct {
		name   string
		raw    string
		legacy bool
		want   Logins
		err    string
	}{
		{name: "auth field", raw: `{"auths":{"registry.bank.example":{"auth":"` + b64("bank:pw:with:colons") + `"}}}`,
			want: Logins{"registry.bank.example": {Username: "bank", Password: "pw:with:colons"}}},
		{name: "username and password win over auth", raw: `{"auths":{"https://GHCR.io/v1/":{"username":"u","password":"p","auth":"` + b64("x:y") + `"}}}`,
			want: Logins{"ghcr.io": {Username: "u", Password: "p"}}},
		{name: "identity token", raw: `{"auths":{"acr.example":{"username":"00000000-0000-0000-0000-000000000000","identitytoken":"rt"}}}`,
			want: Logins{"acr.example": {Username: "00000000-0000-0000-0000-000000000000", IdentityToken: "rt"}}},
		{name: "legacy dockercfg", raw: `{"registry.bank.example:5000":{"auth":"` + b64("a:b") + `"}}`, legacy: true,
			want: Logins{"registry.bank.example:5000": {Username: "a", Password: "b"}}},
		{name: "an empty key is skipped", raw: `{"auths":{"":{"auth":"` + b64("a:b") + `"}}}`, want: Logins{}},
		{name: "not JSON", raw: `{`, err: "docker config"},
		{name: "not JSON, legacy", raw: `[`, legacy: true, err: "docker config"},
		{name: "auth not base64", raw: `{"auths":{"r.example":{"auth":"%%%"}}}`, err: "not base64"},
		{name: "auth with no colon", raw: `{"auths":{"r.example":{"auth":"` + b64("nocolon") + `"}}}`, err: "not user:password"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Logins{}
			err := got.AddDockerConfig([]byte(tt.raw), tt.legacy)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("logins = %v, want %v", got, tt.want)
			}
		})
	}
	// The first pull secret that names a registry keeps it, as the
	// kubelet tries pull secrets in their order.
	l := Logins{}
	_ = l.AddDockerConfig([]byte(`{"auths":{"r.example":{"username":"first","password":"1"}}}`), false)
	_ = l.AddDockerConfig([]byte(`{"auths":{"r.example":{"username":"second","password":"2"}}}`), false)
	if l["r.example"].Username != "first" {
		t.Fatalf("logins = %v", l)
	}
}
