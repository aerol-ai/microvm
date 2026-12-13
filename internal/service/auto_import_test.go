package service

import (
	"context"
	"encoding/json"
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
// raw JSON so the test pins the wire keys, not this package's struct.
func TestAutoImporter_DecodesAOCRReply(t *testing.T) {
	const dgst = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const ref = "aocr.aerol.ai/cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--idle-90d"
	reply := func(imported, already bool, targetRef string) string {
		return fmt.Sprintf(`{"imported":%t,"already_present":%t,"target_repository":"cluster/cl-prod-us-east/_imported/ghcr.io/org/app","target_tag":"latest--idle-90d","target_ref":%q,"digest":%q}`,
			imported, already, targetRef, dgst)
	}
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		wantRef     string
		wantPresent bool
		wantErr     string
	}{
		{name: "imported", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--idle-90d"), wantRef: ref},
		{name: "already present", status: http.StatusOK, body: reply(false, true, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--idle-90d"), wantRef: ref, wantPresent: true},
		{name: "spaces around target_ref", status: http.StatusOK, body: reply(false, true, " cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest--idle-90d "), wantRef: ref, wantPresent: true},
		// The reply sandboxd used to expect. AOCR never sent it, and it
		// has no target_ref.
		{name: "old status and registry_ref keys", status: http.StatusCreated, body: `{"status":"imported","registry_ref":"` + ref + `"}`, wantErr: "target_ref"},
		{name: "no target_ref", status: http.StatusCreated, body: `{"imported":true,"already_present":false}`, wantErr: "target_ref"},
		{name: "another cluster", status: http.StatusCreated, body: reply(true, false, "cluster/cl-other/_imported/ghcr.io/org/app:latest--idle-90d"), wantErr: "target_ref"},
		{name: "cluster id that only starts the same", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east-2/_imported/ghcr.io/org/app:latest--idle-90d"), wantErr: "target_ref"},
		{name: "this cluster's snapshots", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/snapshots/tenant-ab/app:latest"), wantErr: "target_ref"},
		{name: "walks out with ..", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/../../cl-other/snapshots/app:latest"), wantErr: "target_ref"},
		{name: "empty segment", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported//app:latest"), wantErr: "target_ref"},
		{name: "prefix only", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/"), wantErr: "target_ref"},
		{name: "space inside", status: http.StatusCreated, body: reply(true, false, "cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest other"), wantErr: "target_ref"},
		{name: "host in front", status: http.StatusCreated, body: reply(true, false, "evil.example/cluster/cl-prod-us-east/_imported/ghcr.io/org/app:latest"), wantErr: "target_ref"},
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
			imp, err := NewAutoImporter(validImportCfg(srv.URL))
			if err != nil {
				t.Fatalf("NewAutoImporter: %v", err)
			}
			res, err := imp.Import(context.Background(), AutoImportRequest{
				UpstreamHost: "ghcr.io", UpstreamRepo: "org/app", UpstreamTag: "latest", UpstreamDigest: dgst,
			})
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
