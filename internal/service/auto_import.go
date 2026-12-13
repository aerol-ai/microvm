package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// AutoImportConfig wires the post-pull auto-import path to a specific AOCR
// hooks deployment. A zero value disables auto-import; the rest of the
// service runs exactly as before. main() is expected to validate that the
// PAT + cluster ID are set when Enabled=true.
//
// See `plans/cluster-mirror-and-snapshot-distribution.md` F21 for the full
// motivation. Short version: the first time a private upstream image is
// pulled on a sandbox with `failover.policy: recreate`, sandboxd asks AOCR
// to re-mount the just-cached bytes under
// `cluster/<id>/_imported/<host>/<repo>`. The plan is for future recreates
// to pull from the cluster namespace with a cluster PAT, surviving an
// upstream credential rotation that would otherwise break the F17
// wrap-creds path. That pull is not wired yet: see AutoImportResult.
type AutoImportConfig struct {
	// Enabled gates the whole feature. When false the post-pull path
	// short-circuits and the auto-importer is never built.
	Enabled bool
	// HooksBaseURL is the root URL of the AOCR hooks service (no trailing
	// slash, e.g. `https://aocr.aerol.ai`). The importer appends
	// `/v1/internal/imports`.
	HooksBaseURL string
	// ClusterID identifies this sandboxd cluster to AOCR. Goes into the
	// import request body and constrains the cluster PAT's scope.
	ClusterID string
	// RegistryHost is the AOCR registry host the imported copy lives on
	// (e.g. `aocr.aerol.ai`): the push host snapshots go to, and one the
	// cluster pull credential is presented for. AOCR answers with a
	// repository path and no host, so the importer puts this in front.
	// It is not the hooks URL's host: the two are set apart.
	RegistryHost string
	// ClusterPAT is the bearer token presented to the ImportAPI. Treat as
	// secret; do not log. Sourced from a file path at startup, not env.
	ClusterPAT string
	// RetentionSuffix is appended to the target tag in the cluster
	// namespace (e.g. `--idle-90d`). Empty means use the ImportAPI's
	// server-side default (`--idle-90d`).
	RetentionSuffix string
	// RequestTimeout caps a single ImportAPI call. The mount-from-repo
	// flow is normally sub-second (no byte transfer) but the timeout
	// guards against an upstream that hangs on layer enumeration.
	RequestTimeout time.Duration
}

// Validate enforces the consistency rules the rest of the service relies on.
// Returns nil for a disabled config so callers can validate unconditionally.
func (c AutoImportConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.HooksBaseURL) == "" {
		return errors.New("AutoImportConfig: HooksBaseURL required when Enabled")
	}
	if _, err := url.Parse(c.HooksBaseURL); err != nil {
		return fmt.Errorf("AutoImportConfig: HooksBaseURL invalid: %w", err)
	}
	if strings.TrimSpace(c.ClusterID) == "" {
		return errors.New("AutoImportConfig: ClusterID required when Enabled")
	}
	// The host is the front of a pull ref, so a scheme or a path in it
	// would make every imported ref wrong.
	if host := strings.TrimSpace(c.RegistryHost); host == "" || strings.ContainsAny(host, "/ ") {
		return fmt.Errorf("AutoImportConfig: RegistryHost must be a registry host (like aocr.aerol.ai), got %q", c.RegistryHost)
	}
	if strings.TrimSpace(c.ClusterPAT) == "" {
		return errors.New("AutoImportConfig: ClusterPAT required when Enabled")
	}
	if c.RetentionSuffix != "" && !config.ValidAutoImportRetentionSuffix(c.RetentionSuffix) {
		return fmt.Errorf("AutoImportConfig: RetentionSuffix must match AOCR's suffix pattern (like --idle-90d), got %q", c.RetentionSuffix)
	}
	return nil
}

// AutoImportRequest is the per-sandbox import payload. Fields mirror what
// AOCR `ImportAPI` (hooks/src/controllers/ImportAPI.ts) expects on the
// wire; the JSON marshaller below pins the contract.
type AutoImportRequest struct {
	UpstreamHost   string
	UpstreamRepo   string
	UpstreamTag    string
	UpstreamDigest string
}

// AutoImportResult is what comes back. RegistryRef is the *cluster-side*
// reference the caller should write onto the sandbox spec (replacing
// the user's upstream ref for future recreates): RegistryHost plus AOCR's
// target_ref. It names a tag, and AOCR moves that tag when another import
// of the same name brings another digest, so a reader that ever pulls it
// must pin it to the spec's ImageDigest. None does today: a recreate pulls
// the spec's Image (pinned to that digest at create, since #83).
//
// AlreadyPresent=true means the destination tag already existed at the
// right digest — the importer treats that as success but the caller may
// want to suppress the spec mutation to avoid an unnecessary Raft write.
type AutoImportResult struct {
	RegistryRef    string
	AlreadyPresent bool
}

// AutoImporter is the leaf dependency that actually talks to AOCR. It
// holds no per-sandbox state; instantiate once at boot and reuse. Safe
// for concurrent use (it's just an http.Client wrapper).
type AutoImporter struct {
	cfg    AutoImportConfig
	client *http.Client
	// endpoint is the cached full URL so we don't re-parse on every call.
	endpoint string
}

// NewAutoImporter builds an importer. Returns nil if cfg.Enabled is false
// so callers can do `if importer == nil { return }` on the post-pull path
// without an extra config check.
func NewAutoImporter(cfg AutoImportConfig) (*AutoImporter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &AutoImporter{
		cfg:      cfg,
		client:   &http.Client{Timeout: timeout},
		endpoint: strings.TrimRight(cfg.HooksBaseURL, "/") + "/v1/internal/imports",
	}, nil
}

// importBody is the on-the-wire payload. Field tags must exactly match
// the keys ImportAPI.ts validates against, otherwise the AOCR side returns
// 400 `invalid_request` — there is a regression test on both sides that
// pins these names.
type importBody struct {
	UpstreamHost    string `json:"upstream_host"`
	UpstreamRepo    string `json:"upstream_repo"`
	UpstreamTag     string `json:"upstream_tag,omitempty"`
	UpstreamDigest  string `json:"upstream_digest"`
	ClusterID       string `json:"cluster_id"`
	TargetTagSuffix string `json:"target_tag_suffix,omitempty"`
}

// importResponse is the success shape ImportAPI.ts sends (201 for a new
// copy, 200 when the tag already names the digest). It has always been
// these keys; an older reading here expected "status" and "registry_ref",
// which AOCR never sent, so every import was read as a failure.
// target_ref is "cluster/<cluster_id>/_imported/<host>/<repo>:<tag><suffix>",
// a repository path with no registry host. digest is the copy's manifest
// digest.
type importResponse struct {
	Imported       bool   `json:"imported"`
	AlreadyPresent bool   `json:"already_present"`
	TargetRef      string `json:"target_ref"`
	Digest         string `json:"digest"`
}

// aocrDefaultTargetTagSuffix is the suffix ImportAPI.ts adds to the tag
// when the request sends none (its DEFAULT_TAG_SUFFIX).
const aocrDefaultTargetTagSuffix = "--idle-90d"

// targetTag is the tag AOCR gives the imported copy: the upstream tag plus
// the suffix sent, or AOCR's default suffix when none was sent.
func (b importBody) targetTag() string {
	if b.TargetTagSuffix == "" {
		return b.UpstreamTag + aocrDefaultTargetTagSuffix
	}
	return b.UpstreamTag + b.TargetTagSuffix
}

// errAutoImportTagTooLong is an import whose copy's tag would pass the
// registry's tag limit. AOCR does not check the length, so the registry
// would refuse the copy on every sweep; the tag is the spec's and the
// suffix is this node's config, so no sweep can do better until the node
// restarts with a shorter suffix. A row already dropped for it is not
// flagged again then: that sandbox stays unimported.
var errAutoImportTagTooLong = errors.New("auto-import: imported tag too long")

// Import calls the AOCR ImportAPI once. Idempotent on (upstream_digest,
// cluster_id, target_tag): re-posting an already-imported sandbox returns
// AlreadyPresent=true without an error. Network/HTTP failures return a
// wrapped error so the caller can decide whether to log+flag or surface.
func (a *AutoImporter) Import(ctx context.Context, req AutoImportRequest) (AutoImportResult, error) {
	if a == nil {
		return AutoImportResult{}, errors.New("auto-import disabled (importer is nil)")
	}
	if strings.TrimSpace(req.UpstreamHost) == "" || strings.TrimSpace(req.UpstreamRepo) == "" {
		return AutoImportResult{}, errors.New("auto-import: upstream host and repo required")
	}
	if strings.TrimSpace(req.UpstreamDigest) == "" {
		return AutoImportResult{}, errors.New("auto-import: upstream digest required (mount-from-repo is digest-keyed)")
	}

	body := importBody{
		UpstreamHost:    strings.TrimSpace(req.UpstreamHost),
		UpstreamRepo:    strings.TrimSpace(req.UpstreamRepo),
		UpstreamTag:     strings.TrimSpace(req.UpstreamTag),
		UpstreamDigest:  strings.TrimSpace(req.UpstreamDigest),
		ClusterID:       strings.TrimSpace(a.cfg.ClusterID),
		TargetTagSuffix: strings.TrimSpace(a.cfg.RetentionSuffix),
	}
	if tag := body.targetTag(); len(tag) > config.ImageTagMaxLen {
		return AutoImportResult{}, fmt.Errorf("%w: %q is %d characters, the limit is %d", errAutoImportTagTooLong, tag, len(tag), config.ImageTagMaxLen)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return AutoImportResult{}, fmt.Errorf("auto-import: marshal body: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(encoded))
	if err != nil {
		return AutoImportResult{}, fmt.Errorf("auto-import: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+a.cfg.ClusterPAT)

	resp, err := a.client.Do(httpReq)
	if err != nil {
		return AutoImportResult{}, fmt.Errorf("auto-import: POST %s: %w", a.endpoint, err)
	}
	defer resp.Body.Close()

	// 401/403 means the cluster PAT is wrong or revoked — caller can use
	// this to surface a clear operator-visible alert rather than silently
	// retrying forever. We don't special-case it here; the wrapped error
	// message includes the status code.
	if resp.StatusCode >= 400 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return AutoImportResult{}, fmt.Errorf("auto-import: AOCR returned HTTP %d: %s",
			resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	var parsed importResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return AutoImportResult{}, fmt.Errorf("auto-import: decode response: %w", err)
	}
	// AOCR's two success replies set one of these. A body that sets neither
	// did not import anything, whatever ref it names.
	if !parsed.Imported && !parsed.AlreadyPresent {
		return AutoImportResult{}, fmt.Errorf("auto-import: AOCR returned HTTP %d with neither imported nor already_present set", resp.StatusCode)
	}
	ref, err := a.importedRegistryRef(body, parsed)
	if err != nil {
		return AutoImportResult{}, err
	}
	return AutoImportResult{
		RegistryRef:    ref,
		AlreadyPresent: parsed.AlreadyPresent,
	}, nil
}

// importedRegistryRef checks AOCR's reply against the request it answers and
// turns target_ref into the full ref the sandbox spec keeps.
//
// AOCR builds target_ref from the request alone, so it must be exactly
// "cluster/<cluster id>/_imported/<host>/<repo>:<tag><suffix>" for what was
// sent: the host lower-cased, as AOCR files it, and the suffix the one sent
// or AOCR's default. The ref goes onto the replicated spec, and "_imported"
// is shared by every tenant of the cluster, so a reply that names any other
// image (another tenant's, another cluster's, a snapshot) is an AOCR bug and
// is refused. So is a digest other than the one asked for. No segment may be
// empty, "." or "..", even one the request carried: a proxy that cleans the
// path could otherwise walk out of the imported space.
func (a *AutoImporter) importedRegistryRef(sent importBody, got importResponse) (string, error) {
	want := "cluster/" + sent.ClusterID + "/_imported/" + strings.ToLower(sent.UpstreamHost) +
		"/" + sent.UpstreamRepo + ":" + sent.targetTag()
	targetRef := strings.TrimSpace(got.TargetRef)
	if targetRef != want || slices.ContainsFunc(strings.Split(targetRef, "/"), func(seg string) bool {
		return seg == "" || seg == "." || seg == ".."
	}) {
		return "", fmt.Errorf("auto-import: AOCR returned target_ref %q, want %q", got.TargetRef, want)
	}
	if d := strings.TrimSpace(got.Digest); d != "" && !strings.EqualFold(d, sent.UpstreamDigest) {
		return "", fmt.Errorf("auto-import: AOCR returned digest %q for target_ref %q, want %q", got.Digest, targetRef, sent.UpstreamDigest)
	}
	return strings.TrimSpace(a.cfg.RegistryHost) + "/" + targetRef, nil
}

// Endpoint is exposed for log/debug use. Returns "" for a nil importer so
// callers can log it unconditionally.
func (a *AutoImporter) Endpoint() string {
	if a == nil {
		return ""
	}
	return a.endpoint
}

// RegistryHost is the host imported refs start with, exposed for log/debug
// use like Endpoint. Returns "" for a nil importer.
func (a *AutoImporter) RegistryHost() string {
	if a == nil {
		return ""
	}
	return strings.TrimSpace(a.cfg.RegistryHost)
}
