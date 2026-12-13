package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func validImportCfg(baseURL string) AutoImportConfig {
	return AutoImportConfig{
		Enabled:         true,
		HooksBaseURL:    baseURL,
		ClusterID:       "cl-prod-us-east",
		RegistryHost:    "aocr.aerol.ai",
		ClusterPAT:      "pat_xxxxxxxxxxxxxxxx",
		RetentionSuffix: "--idle-90d",
		RequestTimeout:  500 * time.Millisecond,
	}
}

// importedReply is a success reply for validImportCfg's cluster, as the
// fake AOCR servers in this package send it.
func importedReply(path string) importResponse {
	return importResponse{Imported: true, TargetRef: "cluster/cl-prod-us-east/_imported/" + path}
}

func TestAutoImportConfig_ValidateDisabledAlwaysOK(t *testing.T) {
	if err := (AutoImportConfig{}).Validate(); err != nil {
		t.Fatalf("disabled config must validate clean: %v", err)
	}
}

func TestAutoImportConfig_ValidateRequiresFields(t *testing.T) {
	cases := map[string]AutoImportConfig{
		"no host":                  {Enabled: true, ClusterID: "x", RegistryHost: "r", ClusterPAT: "y"},
		"no id":                    {Enabled: true, HooksBaseURL: "https://x", RegistryHost: "r", ClusterPAT: "y"},
		"no registry host":         {Enabled: true, HooksBaseURL: "https://x", ClusterID: "x", ClusterPAT: "y"},
		"registry host is a URL":   {Enabled: true, HooksBaseURL: "https://x", ClusterID: "x", RegistryHost: "https://aocr.aerol.ai", ClusterPAT: "y"},
		"registry host with space": {Enabled: true, HooksBaseURL: "https://x", ClusterID: "x", RegistryHost: "aocr aerol", ClusterPAT: "y"},
		"no pat":                   {Enabled: true, HooksBaseURL: "https://x", ClusterID: "y", RegistryHost: "r"},
		"bad suffix":               {Enabled: true, HooksBaseURL: "https://x", ClusterID: "y", RegistryHost: "r", ClusterPAT: "z", RetentionSuffix: "idle-90d"},
		"suffix with a capital":    {Enabled: true, HooksBaseURL: "https://x", ClusterID: "y", RegistryHost: "r", ClusterPAT: "z", RetentionSuffix: "--Idle-90d"},
		"suffix with underscore":   {Enabled: true, HooksBaseURL: "https://x", ClusterID: "y", RegistryHost: "r", ClusterPAT: "z", RetentionSuffix: "--idle_90d"},
		"suffix only dashes":       {Enabled: true, HooksBaseURL: "https://x", ClusterID: "y", RegistryHost: "r", ClusterPAT: "z", RetentionSuffix: "--"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestNewAutoImporter_DisabledReturnsNilNil(t *testing.T) {
	imp, err := NewAutoImporter(AutoImportConfig{})
	if err != nil || imp != nil {
		t.Fatalf("disabled config must yield (nil, nil), got (%v, %v)", imp, err)
	}
}

func TestAutoImporter_ImportSuccess(t *testing.T) {
	var calls atomic.Int64
	var capturedBody importBody
	var capturedAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		capturedAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/internal/imports" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &capturedBody); err != nil {
			t.Errorf("invalid JSON body: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importedReply("ghcr.io/aerol-ai/sandbox:v1--idle-90d"))
	}))
	defer srv.Close()

	imp, err := NewAutoImporter(validImportCfg(srv.URL))
	if err != nil {
		t.Fatalf("NewAutoImporter: %v", err)
	}
	res, err := imp.Import(context.Background(), AutoImportRequest{
		UpstreamHost:   "ghcr.io",
		UpstreamRepo:   "aerol-ai/sandbox",
		UpstreamTag:    "v1",
		UpstreamDigest: "sha256:aabbccdd",
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.AlreadyPresent {
		t.Fatalf("expected fresh import, got AlreadyPresent=true")
	}
	if want := "aocr.aerol.ai/cluster/cl-prod-us-east/_imported/ghcr.io/aerol-ai/sandbox:v1--idle-90d"; res.RegistryRef != want {
		t.Fatalf("RegistryRef = %q, want %q", res.RegistryRef, want)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
	if capturedAuth != "Bearer pat_xxxxxxxxxxxxxxxx" {
		t.Fatalf("Authorization header: %q", capturedAuth)
	}
	if capturedBody.UpstreamHost != "ghcr.io" || capturedBody.UpstreamRepo != "aerol-ai/sandbox" ||
		capturedBody.UpstreamDigest != "sha256:aabbccdd" || capturedBody.ClusterID != "cl-prod-us-east" ||
		capturedBody.TargetTagSuffix != "--idle-90d" {
		t.Fatalf("request body mismatch: %+v", capturedBody)
	}
}

// The fake AOCR answers with the bodies ImportAPI.ts sends, written out as
// raw JSON so the test pins the wire keys, not this package's struct. Every
// row asks for ghcr.io/org/app:latest at dgst with the suffix "--idle-90d"
// unless it says otherwise.
func TestAutoImporter_DecodesAOCRReply(t *testing.T) {
	const dgst = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const otherDgst = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	const target = "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--idle-90d"
	const ref = "aocr.aerol.ai/" + target
	replyWith := func(imported, already bool, targetRef, digest string) string {
		return fmt.Sprintf(`{"imported":%t,"already_present":%t,"target_repository":"cluster/cl-prod-us-east/_imported/ghcr.io/org/app","target_tag":"latest--idle-90d","target_ref":%q,"digest":%q}`,
			imported, already, targetRef, digest)
	}
	reply := func(imported, already bool, targetRef string) string {
		return replyWith(imported, already, targetRef, dgst)
	}
	sameName := AutoImportRequest{UpstreamHost: "ghcr.io", UpstreamRepo: "org/app", UpstreamTag: "latest", UpstreamDigest: dgst}
	// A digest alone is sent with the tag "sha256-<hex>".
	digestName := AutoImportRequest{UpstreamHost: "ghcr.io", UpstreamRepo: "org/app", UpstreamTag: "sha256-" + strings.TrimPrefix(dgst, "sha256:"), UpstreamDigest: dgst}
	const digestTarget = "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef--idle-90d"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		// req is the request when set; sameName otherwise.
		req AutoImportRequest
		// suffix is the configured suffix when set; "none" sends none.
		suffix      string
		wantRef     string
		wantPresent bool
		wantErr     string
	}{
		{name: "imported", status: http.StatusCreated, body: reply(true, false, target), wantRef: ref},
		{name: "already present", status: http.StatusOK, body: reply(false, true, target), wantRef: ref, wantPresent: true},
		{name: "spaces around target_ref", status: http.StatusOK, body: reply(false, true, " "+target+" "), wantRef: ref, wantPresent: true},
		{name: "no digest in the reply", status: http.StatusCreated, body: `{"imported":true,"already_present":false,"target_ref":"` + target + `"}`, wantRef: ref},
		{name: "digest in another case", status: http.StatusCreated, body: replyWith(true, false, target, strings.ToUpper(dgst)), wantRef: ref},
		// AOCR files the host lower-cased.
		{name: "upper-case host asked for", status: http.StatusCreated, body: reply(true, false, target), req: AutoImportRequest{UpstreamHost: "GHCR.IO", UpstreamRepo: "org/app", UpstreamTag: "latest", UpstreamDigest: dgst}, wantRef: ref},
		{name: "no suffix sent, AOCR's default", status: http.StatusCreated, body: reply(true, false, target), suffix: "none", wantRef: ref},
		{name: "own suffix", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--keep-7d"), suffix: "--keep-7d", wantRef: "aocr.aerol.ai/cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--keep-7d"},
		{name: "digest tag", status: http.StatusCreated, body: reply(true, false, digestTarget), req: digestName, wantRef: "aocr.aerol.ai/" + digestTarget},
		{name: "digest tag, already present", status: http.StatusOK, body: reply(false, true, digestTarget), req: digestName, wantRef: "aocr.aerol.ai/" + digestTarget, wantPresent: true},
		// The copy must carry the tag that was sent, the digest one.
		{name: "digest tag, reply names latest", status: http.StatusCreated, body: reply(true, false, target), req: digestName, wantErr: "target_ref"},
		{name: "digest tag, reply names the digest with a colon", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:"+dgst+"--idle-90d"), req: digestName, wantErr: "target_ref"},
		// The reply sandboxd used to expect. AOCR never sent it.
		{name: "old status and registry_ref keys", status: http.StatusCreated, body: `{"status":"imported","registry_ref":"` + ref + `"}`, wantErr: "neither imported nor already_present"},
		{name: "neither imported nor already present", status: http.StatusCreated, body: reply(false, false, target), wantErr: "neither imported nor already_present"},
		{name: "no target_ref", status: http.StatusCreated, body: `{"imported":true,"already_present":false}`, wantErr: "target_ref"},
		{name: "another cluster", status: http.StatusCreated, body: reply(true, false, "cluster/cl-other/_imported/ghcr.io/org/app:latest--idle-90d"), wantErr: "target_ref"},
		{name: "cluster id that only starts the same", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east-2/_imported/ghcr.io/org/app:latest--idle-90d"), wantErr: "target_ref"},
		{name: "this cluster's snapshots", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/snapshots/tenant-ab/app:latest"), wantErr: "target_ref"},
		// "_imported" is shared by every tenant of the cluster.
		{name: "another tenant's image", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/other-tenant/private:v1--idle-90d"), wantErr: "target_ref"},
		{name: "another host", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/quay.io/org/app:latest--idle-90d"), wantErr: "target_ref"},
		{name: "a repo that only starts the same", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app-private:latest--idle-90d"), wantErr: "target_ref"},
		{name: "a repo below the one asked for", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app/private:latest--idle-90d"), wantErr: "target_ref"},
		{name: "another tag", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:v2--idle-90d"), wantErr: "target_ref"},
		{name: "no suffix", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest"), wantErr: "target_ref"},
		{name: "another suffix than sent", status: http.StatusCreated, body: reply(true, false, target), suffix: "--keep-7d", wantErr: "target_ref"},
		{name: "another suffix than AOCR's default", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--keep-7d"), suffix: "none", wantErr: "target_ref"},
		{name: "another digest", status: http.StatusCreated, body: replyWith(true, false, target, otherDgst), wantErr: "digest"},
		{name: "already present at another digest", status: http.StatusOK, body: replyWith(false, true, target, otherDgst), wantErr: "digest"},
		// AOCR refuses such a repo, but a buggy one that echoed it back must
		// not get it onto the spec either.
		{name: "walks out with .. as asked", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/../../snapshots/app:latest--idle-90d"), req: AutoImportRequest{UpstreamHost: "ghcr.io", UpstreamRepo: "org/../../snapshots/app", UpstreamTag: "latest", UpstreamDigest: dgst}, wantErr: "target_ref"},
		{name: "walks out with ..", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/../../cl-other/snapshots/app:latest"), wantErr: "target_ref"},
		{name: "empty segment", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported//app:latest"), wantErr: "target_ref"},
		{name: "prefix only", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/"), wantErr: "target_ref"},
		{name: "space inside", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest other"), wantErr: "target_ref"},
		{name: "host in front", status: http.StatusCreated, body: reply(true, false, "evil.example/"+target), wantErr: "target_ref"},
		{name: "not JSON", status: http.StatusCreated, body: `imported`, wantErr: "decode"},
		{name: "refused request", status: http.StatusBadRequest, body: `{"error":"invalid upstream_tag"}`, wantErr: "HTTP 400"},
		{name: "mount failed", status: http.StatusBadGateway, body: `{"error":"mount_failed"}`, wantErr: "HTTP 502"},
		{name: "multi-arch index", status: http.StatusNotImplemented, body: `{"error":"multi_arch_not_implemented"}`, wantErr: "HTTP 501"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			cfg := validImportCfg(srv.URL)
			switch tc.suffix {
			case "":
			case "none":
				cfg.RetentionSuffix = ""
			default:
				cfg.RetentionSuffix = tc.suffix
			}
			imp, err := NewAutoImporter(cfg)
			if err != nil {
				t.Fatalf("NewAutoImporter: %v", err)
			}
			req := tc.req
			if req == (AutoImportRequest{}) {
				req = sameName
			}
			res, err := imp.Import(context.Background(), req)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q (result %+v)", err, tc.wantErr, res)
				}
				return
			}
			if err != nil {
				t.Fatalf("Import: %v", err)
			}
			if res.RegistryRef != tc.wantRef || res.AlreadyPresent != tc.wantPresent {
				t.Fatalf("got (%q, already_present=%v), want (%q, %v)", res.RegistryRef, res.AlreadyPresent, tc.wantRef, tc.wantPresent)
			}
		})
	}
}

func TestAutoImporter_RejectsMissingFields(t *testing.T) {
	imp, _ := NewAutoImporter(validImportCfg("http://unused"))
	cases := map[string]AutoImportRequest{
		"no host":   {UpstreamRepo: "foo/bar", UpstreamDigest: "sha256:x"},
		"no repo":   {UpstreamHost: "ghcr.io", UpstreamDigest: "sha256:x"},
		"no digest": {UpstreamHost: "ghcr.io", UpstreamRepo: "foo/bar"},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := imp.Import(context.Background(), req); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}

func TestAutoImporter_PropagatesHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	imp, _ := NewAutoImporter(validImportCfg(srv.URL))
	_, err := imp.Import(context.Background(), AutoImportRequest{
		UpstreamHost: "ghcr.io", UpstreamRepo: "foo/bar", UpstreamDigest: "sha256:x",
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 wrapped error, got %v", err)
	}
}

func TestAutoImporter_NilImporterReturnsError(t *testing.T) {
	var imp *AutoImporter
	if _, err := imp.Import(context.Background(), AutoImportRequest{
		UpstreamHost: "ghcr.io", UpstreamRepo: "foo/bar", UpstreamDigest: "sha256:x",
	}); err == nil {
		t.Fatalf("expected error from nil importer")
	}
}

// AOCR does not check the length of the copy's tag (upstream tag plus
// suffix); the registry would refuse one over 128 characters, every sweep.
// The importer refuses it first and never calls AOCR.
func TestAutoImporter_RefusesTooLongTargetTag(t *testing.T) {
	const dgst = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body importBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(importResponse{Imported: true, Digest: dgst,
			TargetRef: "cluster/" + body.ClusterID + "/_imported/" + body.UpstreamHost + "/" + body.UpstreamRepo + ":" + body.targetTag()})
	}))
	defer srv.Close()
	// digestTag is the tag a digest alone is sent with: 71 characters.
	const digestTag = "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name string
		// tag is the upstream tag when set; tagLen "t"s otherwise.
		tag     string
		tagLen  int
		suffix  string // "" keeps validImportCfg's --idle-90d; "none" sends none
		refused bool
	}{
		{name: "128 with the suffix", tagLen: 128 - len("--idle-90d")},
		{name: "129 with the suffix", tagLen: 129 - len("--idle-90d"), refused: true},
		{name: "129 with AOCR's default suffix", tagLen: 129 - len(aocrDefaultTargetTagSuffix), suffix: "none", refused: true},
		{name: "128 with a longer suffix", tagLen: 128 - len("--keep-for-a-year"), suffix: "--keep-for-a-year"},
		{name: "129 with a longer suffix", tagLen: 129 - len("--keep-for-a-year"), suffix: "--keep-for-a-year", refused: true},
		// 71 + 10 = 81, 71 + 57 = 128 and 71 + 58 = 129.
		{name: "digest tag with the suffix", tag: digestTag},
		{name: "digest tag with a 57-character suffix", tag: digestTag, suffix: "--" + strings.Repeat("a", 55)},
		{name: "digest tag with a 58-character suffix", tag: digestTag, suffix: "--" + strings.Repeat("a", 56), refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validImportCfg(srv.URL)
			switch tc.suffix {
			case "":
			case "none":
				cfg.RetentionSuffix = ""
			default:
				cfg.RetentionSuffix = tc.suffix
			}
			imp, err := NewAutoImporter(cfg)
			if err != nil {
				t.Fatalf("NewAutoImporter: %v", err)
			}
			tag := tc.tag
			if tag == "" {
				tag = strings.Repeat("t", tc.tagLen)
			}
			before := calls.Load()
			_, err = imp.Import(context.Background(), AutoImportRequest{UpstreamHost: "ghcr.io", UpstreamRepo: "org/app",
				UpstreamTag: tag, UpstreamDigest: dgst})
			if refused := errors.Is(err, errAutoImportTagTooLong); refused != tc.refused || (!tc.refused && err != nil) {
				t.Fatalf("err = %v, want refused %v", err, tc.refused)
			}
			if called := calls.Load() != before; called == tc.refused {
				t.Fatalf("AOCR called %v, want %v", called, !tc.refused)
			}
		})
	}
}
