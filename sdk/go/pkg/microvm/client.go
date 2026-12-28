package microvm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	apiclient "github.com/aerol-ai/microvm/sdk/go/internal/apiclient"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// APIError is an HTTP error response from sandboxd: status, the server's
// optional stable error code, and its message (Error() returns the message
// unchanged). Use errors.As to read it.
type APIError = apiclient.APIError

// StreamError is a failure the toolbox reported on an exec or session
// stream, such as a command that could not start, as opposed to the stream
// dropping. Use errors.As to tell the two apart.
type StreamError = apiclient.StreamError

// UnsupportedFeatureError is returned when the sandbox's agent (toolboxd) is
// older than an option the call needs; the SDK refuses rather than send an
// option the agent would silently ignore. Restart the sandbox, or re-create
// its Firecracker template, to get the current agent.
type UnsupportedFeatureError = apiclient.UnsupportedFeatureError

// Sentinels for errors.Is. ErrNotFound matches a 404 (and a GetByName miss),
// ErrConflict a 409, ErrCapacity a 503, ErrTimeout a 408 or 504, ErrAuth a
// 401 or 403, ErrNameLookupUnsupported a server that ignored `?name=`, and
// ErrUnsupportedFeature an *UnsupportedFeatureError. The status sentinels
// match an *APIError, which errors.As still reads for the details.
var (
	ErrNotFound              = apiclient.ErrNotFound
	ErrConflict              = apiclient.ErrConflict
	ErrCapacity              = apiclient.ErrCapacity
	ErrTimeout               = apiclient.ErrTimeout
	ErrAuth                  = apiclient.ErrAuth
	ErrNameLookupUnsupported = apiclient.ErrNameLookupUnsupported
	ErrUnsupportedFeature    = apiclient.ErrUnsupportedFeature
	// ErrFileTooLarge means a download was larger than its MaxBytes.
	ErrFileTooLarge = apiclient.ErrFileTooLarge
)

// HeaderCellEndpoint is the response header a 421 carries when a sandbox
// lives in another cell of a federation: that cell's base URL. The client
// sends the request there once, with the same token, and sends later calls
// for that sandbox straight there.
const HeaderCellEndpoint = apiclient.HeaderCellEndpoint

const defaultAPIURL = "http://127.0.0.1:21212"
const authRequiredErrorMessage = "PAT token is required. Set PATToken, SB_PAT_TOKEN or SB_API_TOKEN."

// Environment variables NewClientWithConfig falls back to. SB_API_TOKEN is
// an alias of SB_PAT_TOKEN for any bearer (an avm_ API token, an OIDC ID
// token or the PAT); SB_PAT_TOKEN wins when both are set, so existing
// setups keep the token they had.
const (
	envPATToken = "SB_PAT_TOKEN"
	envAPIToken = "SB_API_TOKEN"
	envAPIURL   = "SB_API_URL"
	envTeam     = "SB_TEAM"
)

type Client struct {
	apiURL   string
	patToken string
	inner    *apiclient.Client
}

type Sandbox struct {
	sdktypes.Sandbox
	// SSHPrivateKey is populated only on the response from Client.Create. It
	// is the per-sandbox ed25519 private key the gateway authorizes; persist
	// it locally before discarding the create response, the server cannot
	// regenerate it.
	SSHPrivateKey string
	// DestroyOnClose makes Close delete the sandbox. It is off by default,
	// so `defer sb.Close(ctx)` alone leaves the sandbox running; set it to
	// opt in to delete-on-exit (plan S2).
	DestroyOnClose bool
	client         *Client
	closed         bool
}

type ExecStreamHandle struct {
	inner *apiclient.ExecStreamHandle
}

func NewClient() (*Client, error) {
	return NewClientWithConfig(nil)
}

func NewClientWithConfig(config *sdktypes.MicroVMConfig) (*Client, error) {
	apiURL := ""
	patToken := ""
	apiVersion := ""
	team := ""
	var httpClient *http.Client

	if config != nil {
		apiURL = strings.TrimSpace(config.APIUrl)
		patToken = strings.TrimSpace(config.PATToken)
		httpClient = config.HTTPClient
		apiVersion = strings.TrimSpace(config.APIVersion)
		team = strings.TrimSpace(config.Team)
	}

	if patToken == "" {
		patToken = firstEnv(envPATToken, envAPIToken)
	}
	if apiURL == "" {
		apiURL = firstEnv(envAPIURL)
		if apiURL == "" {
			apiURL = defaultAPIURL
		}
	}
	if team == "" {
		team = firstEnv(envTeam)
	}
	if patToken == "" {
		return nil, errors.New(authRequiredErrorMessage)
	}

	opts := apiclient.ClientOptions{
		PATToken:   patToken,
		Team:       team,
		HTTPClient: httpClient,
		APIVersion: apiclient.APIVersion(apiVersion),
	}
	if config != nil && config.Retry != nil {
		opts.Retry = &apiclient.RetryConfig{}
		if config.Retry.MaxRetries != nil {
			opts.Retry.MaxRetries = config.Retry.MaxRetries
		}
		if config.Retry.BaseDelayMs != nil {
			opts.Retry.BaseDelayMs = config.Retry.BaseDelayMs
		}
		if config.Retry.MaxDelayMs != nil {
			opts.Retry.MaxDelayMs = config.Retry.MaxDelayMs
		}
		if config.Retry.MaxRetryAfterMs != nil {
			opts.Retry.MaxRetryAfterMs = config.Retry.MaxRetryAfterMs
		}
	}

	inner := apiclient.NewClient(apiURL, opts)

	return &Client{
		apiURL:   strings.TrimRight(apiURL, "/"),
		patToken: patToken,
		inner:    inner,
	}, nil
}

// Create creates a sandbox. It sends a random Idempotency-Key, made once
// for this call and sent unchanged on each of its automatic retries, so a
// create retried after a timeout gets back the sandbox the first attempt
// made instead of making a second one. Use CreateWithIdempotencyKey to
// choose the key.
func (c *Client) Create(ctx context.Context, opts sdktypes.CreateSandboxOptions) (*Sandbox, error) {
	return c.CreateWithIdempotencyKey(ctx, opts, "")
}

// CreateWithIdempotencyKey is Create with key as the Idempotency-Key. A
// create sent again with the same key and the same options returns the
// sandbox the first one made instead of making a second, so your own
// retries of the whole call are safe too, such as after your process
// restarts. The same key with different options fails with an *APIError
// whose Code is "idempotency_key_reused" (HTTP 422). Keys are scoped to the
// caller's account. A blank key gets a random one, as Create does.
func (c *Client) CreateWithIdempotencyKey(ctx context.Context, opts sdktypes.CreateSandboxOptions, key string) (*Sandbox, error) {
	item, sshPrivateKey, err := c.inner.CreateWithIdempotencyKey(ctx, opts, key)
	if err != nil {
		return nil, err
	}
	wrapped := wrapSandbox(c, item)
	wrapped.SSHPrivateKey = sshPrivateKey
	return wrapped, nil
}

// BuildImage compiles an Image builder into a content-addressed image tag via
// POST /v1/images/build. Older daemons that do not register the route return a
// tailored error telling the caller to fall back to a plain string image.
func (c *Client) BuildImage(ctx context.Context, image *Image) (string, error) {
	if image == nil {
		return "", errors.New("image is nil")
	}
	if err := image.Err(); err != nil {
		return "", err
	}
	return c.inner.BuildImage(ctx, image.Dockerfile())
}

// BuildImageWithOptions builds an Image and optionally pushes the result to a
// remote registry. Push credentials are forwarded to the daemon as a one-shot
// X-Registry-Auth header and never persisted server-side. Returns the local
// content-addressed tag and (when push was requested) the pushed reference.
func (c *Client) BuildImageWithOptions(ctx context.Context, image *Image, opts sdktypes.BuildImageOptions) (sdktypes.BuildImageResult, error) {
	if image == nil {
		return sdktypes.BuildImageResult{}, errors.New("image is nil")
	}
	if err := image.Err(); err != nil {
		return sdktypes.BuildImageResult{}, err
	}
	var push *apiclient.BuildImagePushSpec
	if opts.Push != nil {
		push = &apiclient.BuildImagePushSpec{
			Registry: opts.Push.Registry,
			Tag:      opts.Push.Tag,
			Server:   opts.Push.Server,
			Username: opts.Push.Username,
			Password: opts.Push.Password,
		}
	}
	res, err := c.inner.BuildImageWithPush(ctx, image.Dockerfile(), push)
	if err != nil {
		return sdktypes.BuildImageResult{}, err
	}
	return sdktypes.BuildImageResult{Image: res.Image, Pushed: res.Pushed}, nil
}

// CreateWithImage builds an Image to a content-addressed tag, then creates the
// sandbox using the resolved string image. This keeps CreateSandboxOptions
// source-compatible with the server's request model.
func (c *Client) CreateWithImage(ctx context.Context, image *Image, opts sdktypes.CreateSandboxOptions) (*Sandbox, error) {
	tag, err := c.BuildImage(ctx, image)
	if err != nil {
		return nil, err
	}
	opts.Image = tag
	return c.Create(ctx, opts)
}

// ListOption customizes a List call. Build values with WithTags; the variadic
// shape leaves room for future filters (e.g. status, lifecycle) without
// breaking call sites.
type ListOption func(*listOptions)

type listOptions struct {
	tags       map[string]string
	includeEnv bool
	name       string
	limit      int
}

func (o listOptions) query() apiclient.ListQuery {
	return apiclient.ListQuery{Tags: o.tags, IncludeEnv: o.includeEnv, Name: o.name, Limit: o.limit}
}

// WithLimit asks for at most n sandboxes per page (`?limit=<n>`); with
// ListPage that bounds one call, and List still drains every page. The
// server clamps n to its maximum (500). Servers that predate single-node
// paging ignore it there and return every row, so a caller that needs a hard
// bound must also cap the slice it gets back.
func WithLimit(n int) ListOption {
	return func(o *listOptions) {
		if n > 0 {
			o.limit = n
		}
	}
}

// WithName filters to the caller's sandbox with exactly this name
// (`?name=<name>`); the result has zero or one entries. Names are unique per
// owner. Servers that predate name lookup ignore the filter and return a
// normal list, so prefer GetByName, which checks the reply.
func WithName(name string) ListOption {
	return func(o *listOptions) { o.name = strings.TrimSpace(name) }
}

// WithTags filters the result to sandboxes whose Tags map contains every
// supplied key/value pair (AND semantics on the server). Wire format is
// `?tag.<key>=<value>`; the SDK percent-encodes keys and values for you. An
// empty or nil map is a no-op — the call is identical to List(ctx).
func WithTags(tags map[string]string) ListOption {
	return func(o *listOptions) { o.tags = tags }
}

// WithIncludeEnv requests sandbox env vars on List/Get (`?include_env=true`).
// Env is omitted by default; opt-in reads are audited server-side.
func WithIncludeEnv() ListOption {
	return func(o *listOptions) { o.includeEnv = true }
}

func (c *Client) List(ctx context.Context, opts ...ListOption) ([]*Sandbox, error) {
	var cfg listOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	items, err := c.inner.ListWithQuery(ctx, cfg.query())
	if err != nil {
		return nil, err
	}
	wrapped := make([]*Sandbox, 0, len(items))
	for _, item := range items {
		wrapped = append(wrapped, wrapSandbox(c, item))
	}
	return wrapped, nil
}

// ListPage fetches one bounded page and returns the server's opaque token for
// the next page. Callers inventorying large fleets should loop until the token
// is empty instead of materializing every sandbox in one slice.
func (c *Client) ListPage(ctx context.Context, pageToken string, opts ...ListOption) ([]*Sandbox, string, error) {
	var cfg listOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	items, next, err := c.inner.ListPageWithQuery(ctx, cfg.query(), pageToken)
	if err != nil {
		return nil, "", err
	}
	wrapped := make([]*Sandbox, 0, len(items))
	for _, item := range items {
		wrapped = append(wrapped, wrapSandbox(c, item))
	}
	return wrapped, next, nil
}

// GetOption customizes a Get call.
type GetOption func(*getOptions)

type getOptions struct {
	includeEnv bool
}

// WithGetIncludeEnv requests env on Get (`?include_env=true`).
func WithGetIncludeEnv() GetOption {
	return func(o *getOptions) { o.includeEnv = true }
}

func (c *Client) Get(ctx context.Context, id string, opts ...GetOption) (*Sandbox, error) {
	var cfg getOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	item, err := c.inner.GetWithOptions(ctx, id, cfg.includeEnv)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

// GetByName returns the caller's sandbox called name, with one request.
// Names are unique per owner. A missing name returns an error matching
// ErrNotFound. A server that predates name lookup ignores `?name=` and
// returns an unfiltered list; GetByName detects that and returns an error
// matching ErrNameLookupUnsupported instead of picking a row.
func (c *Client) GetByName(ctx context.Context, name string, opts ...GetOption) (*Sandbox, error) {
	var cfg getOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	item, err := c.inner.GetByName(ctx, name, cfg.includeEnv)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

// GetOrCreate returns the caller's sandbox called name, creating it from opts
// when there is none; created is true only when this call made it. It is
// safe to retry and to run concurrently:
//
//	GET ?name=name ── hit ──► (existing, false)
//	      │ miss
//	POST {opts, name}
//	      ├─ 201 ──────────────► (new, true)
//	      ├─ 409 ─► GET ?name= ─► (the winner, false)
//	      └─ lost reply ─► the client retries the same POST (same
//	         Idempotency-Key) ─► 201, or 409 as above
//
// Names are unique per owner, so of two callers racing to create a name one
// gets a 409 and reads the other's sandbox. A 409 whose name still cannot be
// found is a conflict on something else and is returned as is. An existing
// sandbox is returned unchanged: its image and settings are not compared with
// opts. opts.Name may be empty or repeat name.
func (c *Client) GetOrCreate(ctx context.Context, name string, opts sdktypes.CreateSandboxOptions) (*Sandbox, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, false, errors.New("sandbox name is required")
	}
	if given := strings.TrimSpace(opts.Name); given != "" && given != name {
		return nil, false, fmt.Errorf("options name %q differs from %q", given, name)
	}
	if existing, err := c.GetByName(ctx, name); err == nil {
		return existing, false, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}
	opts.Name = name
	created, err := c.Create(ctx, opts)
	if err == nil {
		return created, true, nil
	}
	if !errors.Is(err, ErrConflict) {
		return nil, false, err
	}
	winner, lookupErr := c.GetByName(ctx, name)
	if lookupErr != nil {
		return nil, false, err
	}
	return winner, false, nil
}

// RevokeSandboxTokens makes every token issued for the sandbox id so far
// stop working (see Sandbox.RevokeTokens).
func (c *Client) RevokeSandboxTokens(ctx context.Context, id string) (sdktypes.RevokeSandboxTokensResult, error) {
	return c.inner.RevokeSandboxTokens(ctx, id)
}

// Mounts returns the redacted mount config for a sandbox. Credentials are
// never included; this endpoint is for showing the user what their sandbox
// has configured, not for retrieving secrets.
func (c *Client) Mounts(ctx context.Context, id string) ([]sdktypes.MountSpecRedacted, error) {
	return c.inner.Mounts(ctx, id)
}

// GetNetworkUsage returns current cumulative ingress/egress byte counters and
// the configured per-direction caps for a sandbox. A `*Limit` of zero means
// unlimited.
func (c *Client) GetNetworkUsage(ctx context.Context, id string) (sdktypes.NetworkUsage, error) {
	return c.inner.GetNetworkUsage(ctx, id)
}

// CloneGeneration reads a sandbox's clone-generation token. The token changes
// whenever the sandbox is resumed from a snapshot, so a change signals "this
// is a clone." Read-only — the SDK cannot reseed a process inside the guest;
// see the "Randomness in cloned sandboxes" docs for the in-guest pattern.
func (c *Client) CloneGeneration(ctx context.Context, id string) (sdktypes.CloneGeneration, error) {
	res, err := c.inner.CloneGeneration(ctx, id)
	if err != nil {
		return sdktypes.CloneGeneration{}, err
	}
	return sdktypes.CloneGeneration{Generation: res.Generation, ResumedAt: res.ResumedAt}, nil
}

// CheckNetworkPolicy asks whether a sandbox created with these egress fields
// would reach a destination, with the same matcher the filter enforces. No
// sandbox is needed.
func (c *Client) CheckNetworkPolicy(ctx context.Context, opts sdktypes.NetworkPolicyCheckOptions) (sdktypes.NetworkPolicyCheckResult, error) {
	return c.inner.CheckNetworkPolicy(ctx, opts)
}

// GetAudit reads one page of a sandbox's audit log: outbound connections
// and egress denials (Kind "egress") and secret reads.
func (c *Client) GetAudit(ctx context.Context, id string, opts sdktypes.AuditOptions) (sdktypes.AuditPage, error) {
	return c.inner.GetAudit(ctx, id, opts)
}

// SetNetworkLimits raises or lifts the per-direction byte caps. Leave a field
// nil to keep the current value; pass a pointer to zero to set "unlimited".
// Raising a cap above current usage clears the per-IP iptables block on the
// next reconcile pass (or immediately if it's already over the new cap).
func (c *Client) SetNetworkLimits(ctx context.Context, id string, opts sdktypes.SetNetworkLimitsOptions) (sdktypes.NetworkUsage, error) {
	return c.inner.SetNetworkLimits(ctx, id, opts)
}

// SetNetworkPolicy replaces a sandbox's egress policy while it runs and
// returns once the new policy is enforced. Sending the same policy again is
// a no-op, so it is safe to retry.
func (c *Client) SetNetworkPolicy(ctx context.Context, id string, opts sdktypes.NetworkPolicyOptions) (sdktypes.NetworkPolicy, error) {
	return c.inner.SetNetworkPolicy(ctx, id, opts)
}

// GetNetworkLearned reads what a sandbox reached in learn mode and the
// allow list that would have allowed it.
func (c *Client) GetNetworkLearned(ctx context.Context, id string) (sdktypes.NetworkLearned, error) {
	return c.inner.GetNetworkLearned(ctx, id)
}

// PutEgressProfile creates or replaces a named egress profile (a full
// replace: the same body twice is a no-op). Sandboxes reference it through
// EgressProfiles, and a change reaches every one of them.
func (c *Client) PutEgressProfile(ctx context.Context, name string, opts sdktypes.EgressProfileOptions) (sdktypes.EgressProfile, error) {
	return c.inner.PutEgressProfile(ctx, name, opts)
}

// GetEgressProfile reads one named egress profile.
func (c *Client) GetEgressProfile(ctx context.Context, name string) (sdktypes.EgressProfile, error) {
	return c.inner.GetEgressProfile(ctx, name)
}

// ListEgressProfiles reads one page of your egress profiles by name.
func (c *Client) ListEgressProfiles(ctx context.Context, opts sdktypes.ListEgressProfilesOptions) (sdktypes.EgressProfileList, error) {
	return c.inner.ListEgressProfiles(ctx, opts)
}

// DeleteEgressProfile deletes a profile; one that sandboxes still reference
// is refused (409).
func (c *Client) DeleteEgressProfile(ctx context.Context, name string) error {
	return c.inner.DeleteEgressProfile(ctx, name)
}

// PutWarmPool sets how many ready sandboxes every server with a warm pool
// keeps for an image (a full replace: the same call twice is a no-op). A
// create that names the image then starts from a warm sandbox. Admin only.
func (c *Client) PutWarmPool(ctx context.Context, image string, opts sdktypes.WarmPoolOptions) (sdktypes.WarmPool, error) {
	return c.inner.PutWarmPool(ctx, image, opts)
}

// GetWarmPool reads an image's warm-pool entry with its status (ready and
// target, in total and per server).
func (c *Client) GetWarmPool(ctx context.Context, image string) (sdktypes.WarmPool, error) {
	return c.inner.GetWarmPool(ctx, image)
}

// ListWarmPools reads every warm-pool entry, by image, with its status.
func (c *Client) ListWarmPools(ctx context.Context) ([]sdktypes.WarmPool, error) {
	return c.inner.ListWarmPools(ctx)
}

// DeleteWarmPool deletes an image's warm-pool entry; its warm sandboxes are
// removed. Deleting a missing entry succeeds.
func (c *Client) DeleteWarmPool(ctx context.Context, image string) error {
	return c.inner.DeleteWarmPool(ctx, image)
}

// PutTeamQuota sets a team's quota: the most sandboxes, CPU and memory its
// sandboxes may hold. Admin only. The same limits twice change nothing. A
// create, resize or start past the quota fails with an *APIError whose
// StatusCode is 429 and Code is "team_quota_exceeded".
func (c *Client) PutTeamQuota(ctx context.Context, team string, opts sdktypes.TeamQuotaOptions) (sdktypes.TeamQuota, error) {
	return c.inner.PutTeamQuota(ctx, team, opts)
}

// GetTeamQuota reads a team's quota and what the team holds now (Usage). A
// team with no quota is a 404 *APIError.
func (c *Client) GetTeamQuota(ctx context.Context, team string) (sdktypes.TeamQuota, error) {
	return c.inner.GetTeamQuota(ctx, team)
}

// DeleteTeamQuota removes a team's quota. Removing one that is already gone
// succeeds.
func (c *Client) DeleteTeamQuota(ctx context.Context, team string) error {
	return c.inner.DeleteTeamQuota(ctx, team)
}

func (c *Client) Start(ctx context.Context, id string) (*Sandbox, error) {
	item, err := c.inner.Start(ctx, id)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

func (c *Client) Stop(ctx context.Context, id string) (*Sandbox, error) {
	item, err := c.inner.Stop(ctx, id)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

// SnapshotOption configures CreateSnapshot.
type SnapshotOption func(*snapshotOptions)

type snapshotOptions struct {
	allowPause *bool
}

// WithAllowPause says whether the snapshot may pause a running sandbox.
// Without it the answer is yes: a running sandbox is paused while it is
// copied (its disk writes wait; Docker pauses the container) and keeps
// running afterwards. WithAllowPause(false) has a sandbox that is not
// stopped refused with HTTP 409 instead, for a workload that must never
// stall. A stopped sandbox needs no pause.
func WithAllowPause(allow bool) SnapshotOption {
	return func(o *snapshotOptions) { o.allowPause = &allow }
}

// CreateSnapshot saves the sandbox id's files as a snapshot named name.
func (c *Client) CreateSnapshot(ctx context.Context, id, name string, opts ...SnapshotOption) (sdktypes.SandboxSnapshot, error) {
	var cfg snapshotOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	return c.inner.CreateSnapshot(ctx, id, name, cfg.allowPause)
}

// RegisterSnapshot persists a named snapshot pointing at either a pre-built
// image (opts.Image) or a Dockerfile the daemon will build (opts.Dockerfile
// — typically obtained from Image.Dockerfile()). The returned snapshot's
// Image field reflects the resolved registry reference (for the build path
// this is the daemon's content-addressed tag).
//
// Once registered, callers can reference the snapshot by name in
// CreateSandboxOptions.Snapshot — the server resolves it to the image at
// create time.
func (c *Client) RegisterSnapshot(ctx context.Context, opts sdktypes.RegisterSnapshotOptions) (sdktypes.SandboxSnapshot, error) {
	return c.inner.RegisterSnapshot(ctx, apiclient.RegisterSnapshotOptions{
		Name:              opts.Name,
		Image:             opts.Image,
		DockerfileContent: opts.DockerfileContent,
		ContextHashes:     opts.ContextHashes,
		Entrypoint:        opts.Entrypoint,
		RegionID:          opts.RegionID,
		CPU:               opts.CPU,
		GPU:               opts.GPU,
		MemoryMB:          opts.MemoryMB,
		DiskGB:            opts.DiskGB,
	})
}

// RegisterSnapshotFromImage compiles an Image-builder graph and registers
// the resulting Dockerfile as a named snapshot. Convenience wrapper around
// RegisterSnapshot that mirrors CreateWithImage's ergonomics — pass an
// *Image instead of remembering to call Image.Dockerfile() yourself.
func (c *Client) RegisterSnapshotFromImage(ctx context.Context, name string, image *Image, opts sdktypes.RegisterSnapshotOptions) (sdktypes.SandboxSnapshot, error) {
	if image == nil {
		return sdktypes.SandboxSnapshot{}, errors.New("image is nil")
	}
	if err := image.Err(); err != nil {
		return sdktypes.SandboxSnapshot{}, err
	}
	opts.Name = name
	opts.Image = ""
	opts.DockerfileContent = image.Dockerfile()
	return c.RegisterSnapshot(ctx, opts)
}

// GetSnapshot reads one named snapshot's metadata. Returns ErrNotFound (404)
// when no snapshot by that name exists.
func (c *Client) GetSnapshot(ctx context.Context, name string) (sdktypes.SandboxSnapshot, error) {
	return c.inner.GetSnapshot(ctx, name)
}

// ListSnapshots reads one page of your snapshots ordered by name. Pass
// opts.Limit to cap the page and opts.StartingAfter (the last name of the
// previous page) to keep paging while the returned SnapshotList.HasMore is
// true.
func (c *Client) ListSnapshots(ctx context.Context, opts sdktypes.ListSnapshotsOptions) (sdktypes.SnapshotList, error) {
	return c.inner.ListSnapshots(ctx, opts)
}

// DeleteSnapshot removes a named snapshot. Returns ErrNotFound (404) when no
// snapshot by that name exists.
func (c *Client) DeleteSnapshot(ctx context.Context, name string) error {
	return c.inner.DeleteSnapshot(ctx, name)
}

func (c *Client) Destroy(ctx context.Context, id string) error {
	return c.inner.Destroy(ctx, id)
}

// DestroyAll deletes every sandbox of the caller's that carries all of tags
// and returns the IDs of the ones now gone. It lists every page first, then
// deletes them one at a time. A sandbox that is already gone (404) counts as
// deleted, so a second call, or two calls at once, is safe. Any other failed
// delete stops it: the error is returned with the IDs deleted so far, and
// calling it again finishes the job. tags must not be empty, since with no
// filter it would delete every sandbox the caller owns.
func (c *Client) DestroyAll(ctx context.Context, tags map[string]string) ([]string, error) {
	if len(tags) == 0 {
		return nil, errors.New("DestroyAll needs at least one tag; with none it would delete every sandbox you own")
	}
	matches, err := c.List(ctx, WithTags(tags))
	if err != nil {
		return nil, err
	}
	gone := make([]string, 0, len(matches))
	for _, sb := range matches {
		if err := c.Destroy(ctx, sb.ID); err != nil && !errors.Is(err, ErrNotFound) {
			return gone, fmt.Errorf("destroy %s: %w", sb.ID, err)
		}
		gone = append(gone, sb.ID)
	}
	return gone, nil
}

// CreateTemplate registers a Firecracker rootfs template. Returns immediately
// with a status="pending" row; poll Client.GetTemplate until the row reaches
// "ready" (fast-boot available) or "ready_no_snapshot" (cold boot only).
//
// Idempotent when opts.ID is set: a duplicate ID returns 409 so a retried
// CI step does not register two rows for the same logical template.
func (c *Client) CreateTemplate(ctx context.Context, opts sdktypes.CreateTemplateOptions) (sdktypes.Template, error) {
	return c.inner.CreateTemplate(ctx, opts)
}

func (c *Client) ListTemplates(ctx context.Context) ([]sdktypes.Template, error) {
	return c.inner.ListTemplates(ctx)
}

func (c *Client) GetTemplate(ctx context.Context, id string) (sdktypes.Template, error) {
	return c.inner.GetTemplate(ctx, id)
}

func (c *Client) DeleteTemplate(ctx context.Context, id string) error {
	return c.inner.DeleteTemplate(ctx, id)
}

// CreateWasmModule registers a WASM module in the host catalogue. Resolution
// is synchronous — the returned row is typically already ready.
func (c *Client) CreateWasmModule(ctx context.Context, opts sdktypes.CreateWasmModuleOptions) (sdktypes.WasmModule, error) {
	return c.inner.CreateWasmModule(ctx, opts)
}

func (c *Client) ListWasmModules(ctx context.Context) ([]sdktypes.WasmModule, error) {
	return c.inner.ListWasmModules(ctx)
}

func (c *Client) GetWasmModule(ctx context.Context, id string) (sdktypes.WasmModule, error) {
	return c.inner.GetWasmModule(ctx, id)
}

// PushWasmModule uploads a compiled core-wasip1 module to the registry under
// your own credentials and returns the oci:// ref to use as ModuleRef on a
// later Create. The daemon validates and forwards the bytes; it never stores them.
func (c *Client) PushWasmModule(ctx context.Context, opts sdktypes.PushWasmModuleOptions) (sdktypes.PushWasmModuleResponse, error) {
	return c.inner.PushWasmModule(ctx, opts)
}

func (c *Client) DeleteWasmModule(ctx context.Context, id string) error {
	return c.inner.DeleteWasmModule(ctx, id)
}

// RebuildTemplate re-runs the snapshot phase against an existing template.
// Idempotent under concurrent retry: the daemon's CAS collapses N parallel
// calls for the same ready template into one rebuild kick. Returns the row
// in its post-transition state (typically "unhealthy"); poll GetTemplate
// to observe the transition back to "ready".
//
// Returns an HTTP error (status 412) when the template is in a state where
// rebuild is not safe (build in flight) or not supported (failed, which
// needs delete+recreate; ready_no_snapshot on a server that takes no
// snapshots). A ready_no_snapshot template is otherwise rebuilt from its disk.
func (c *Client) RebuildTemplate(ctx context.Context, id string) (sdktypes.Template, error) {
	return c.inner.RebuildTemplate(ctx, id)
}

func (c *Client) Resize(ctx context.Context, id string, opts sdktypes.ResizeSandboxOptions) (*Sandbox, error) {
	item, err := c.inner.Resize(ctx, id, opts)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

// UpdateLifecycle replaces the per-sandbox lifecycle timers. Pass zero in
// any field to clear that timer; pass non-zero to set or extend it. The
// server validates and rejects negative durations, durations over the
// configured cap, or stop/destroy pairs where destroy fires before stop.
func (c *Client) UpdateLifecycle(ctx context.Context, id string, lifecycle sdktypes.Lifecycle) (*Sandbox, error) {
	item, err := c.inner.UpdateLifecycle(ctx, id, lifecycle)
	if err != nil {
		return nil, err
	}
	return wrapSandbox(c, item), nil
}

func (c *Client) Reconcile(ctx context.Context) error {
	return c.inner.Reconcile(ctx)
}

func (c *Client) Health(ctx context.Context) (sdktypes.HealthStatus, error) {
	return c.inner.Health(ctx)
}

// DNSTarget returns the cluster-published ingress target — the hostname
// and/or IP set that custom-domain DNS records must point at. Source
// disambiguates the shape ("hostname" / "ips" / "mixed" / "unknown"), so
// callers don't have to inspect which fields are populated to know whether
// to render a CNAME or A/AAAA setup hint.
func (c *Client) DNSTarget(ctx context.Context) (sdktypes.IngressTarget, error) {
	return c.inner.DNSTarget(ctx)
}

func (c *Client) ExecStream(ctx context.Context, id string, options sdktypes.ExecStreamOptions) (*ExecStreamHandle, error) {
	handle, err := c.inner.ExecStream(ctx, id, options)
	if err != nil {
		return nil, err
	}
	return &ExecStreamHandle{inner: handle}, nil
}

func (s *Sandbox) Refresh(ctx context.Context) error {
	item, err := s.client.Get(ctx, s.ID)
	if err != nil {
		return err
	}
	s.Sandbox = item.Sandbox
	return nil
}

func (s *Sandbox) Exec(ctx context.Context, request sdktypes.ExecRequest) (sdktypes.ExecResult, error) {
	return s.client.inner.Exec(ctx, s.ID, request)
}

func (s *Sandbox) ExecCommand(ctx context.Context, command string) (sdktypes.ExecResult, error) {
	return s.client.inner.Exec(ctx, s.ID, sdktypes.ExecRequest{Command: command})
}

// CloneGeneration reads this sandbox's clone-generation token (changes on
// resume-from-snapshot). Read-only; does not reseed in-guest PRNGs.
func (s *Sandbox) CloneGeneration(ctx context.Context) (sdktypes.CloneGeneration, error) {
	return s.client.CloneGeneration(ctx, s.ID)
}

func (s *Sandbox) ExecStream(ctx context.Context, options sdktypes.ExecStreamOptions) (*ExecStreamHandle, error) {
	return s.client.ExecStream(ctx, s.ID, options)
}

func (s *Sandbox) UploadFile(ctx context.Context, targetPath string, data []byte) error {
	return s.client.inner.UploadFile(ctx, s.ID, targetPath, data)
}

func (s *Sandbox) DownloadFile(ctx context.Context, targetPath string) ([]byte, error) {
	return s.client.inner.DownloadFile(ctx, s.ID, targetPath)
}

// UploadFileStream uploads r to targetPath without holding the file in
// memory; use it instead of UploadFile for large or unbounded inputs. The
// request is not retried (the reader is consumed as it is sent).
func (s *Sandbox) UploadFileStream(ctx context.Context, targetPath string, r io.Reader) error {
	return s.client.inner.UploadFileStream(ctx, s.ID, targetPath, r)
}

// UploadFileWithOptions is UploadFile with write options: append,
// create-only, atomic replace and a file mode (see UploadFileOptions). A
// sandbox whose agent predates them fails with ErrUnsupportedFeature rather
// than ignoring them. Plain and atomic uploads retry like UploadFile; append
// and create-only retry only on 429 and 503.
func (s *Sandbox) UploadFileWithOptions(ctx context.Context, targetPath string, data []byte, opts sdktypes.UploadFileOptions) error {
	return s.client.inner.UploadFileWithOptions(ctx, s.ID, targetPath, data, opts)
}

// UploadFileStreamWithOptions is UploadFileStream with write options. It is
// sent once and never retried.
func (s *Sandbox) UploadFileStreamWithOptions(ctx context.Context, targetPath string, r io.Reader, opts sdktypes.UploadFileOptions) error {
	return s.client.inner.UploadFileStreamWithOptions(ctx, s.ID, targetPath, r, opts)
}

// DownloadFileStream opens targetPath for reading without buffering it. The
// caller must Close the returned body; closing early ends the transfer, so
// reading only the head of a large file costs only the head.
func (s *Sandbox) DownloadFileStream(ctx context.Context, targetPath string) (io.ReadCloser, error) {
	return s.client.inner.DownloadFileStream(ctx, s.ID, targetPath)
}

// ToolboxRequest sends one raw request to this sandbox's toolbox (path such
// as "/files" or "/process/execute") and returns the response for the caller
// to read and close. Use it for toolbox endpoints without a typed method, or
// to bound how much of a response you read. A 4xx/5xx returns an *APIError.
// Reads (GET/HEAD) retry on transient statuses; requests with a body are
// sent once.
func (s *Sandbox) ToolboxRequest(ctx context.Context, method, path string, query url.Values, body []byte, contentType string) (*http.Response, error) {
	return s.client.inner.ToolboxRequest(ctx, s.ID, method, path, query, body, contentType)
}

// ExposeOption customizes an ExposePort call. Build values with WithProtocol;
// the variadic shape leaves room for future expansion (e.g. tags, idle TTL)
// without breaking call sites.
type ExposeOption func(*exposeOptions)

type exposeOptions struct {
	protocol   sdktypes.ExposeProtocol
	visibility sdktypes.ExposeVisibility
}

// WithVisibility sets who can open the port's URL. ExposeVisibilityToken
// makes it need a sandbox token for this port (Sandbox.CreateToken with
// Port). Without it a new port is public and an exposed port keeps what it
// has; pass it to change it.
func WithVisibility(v sdktypes.ExposeVisibility) ExposeOption {
	return func(o *exposeOptions) { o.visibility = v }
}

// WithProtocol selects the wire surface the exposure publishes through.
// Defaults to ExposeProtocolHTTP when omitted.
func WithProtocol(p sdktypes.ExposeProtocol) ExposeOption {
	return func(o *exposeOptions) { o.protocol = p }
}

// ExposePort publishes a sandbox container port. Use WithProtocol to choose a
// non-HTTP surface:
//
//   - WithProtocol(ExposeProtocolTCP): raw caddy-l4 listener on a parent-host
//     port. Pair with native protocol clients (psql, redis-cli, mysql,
//     mongosh). Result.Host and Result.HostPort are populated on this path.
//   - WithProtocol(ExposeProtocolTLS): caddy-l4 TLS-SNI route on the shared
//     listener. Requires --domain and SB_L4_TLS_LISTEN.
//
// With no option (or WithProtocol(ExposeProtocolHTTP)) the result is the
// default Caddy HTTP reverse-proxy URL.
//
// A sandbox created with AllowPublicTraffic omitted or false starts private,
// with no public URL; the first ExposePort makes it public, whichever of the
// two it was. Set AllowPublicTraffic to true to make it public from boot.
func (s *Sandbox) ExposePort(ctx context.Context, port int, opts ...ExposeOption) (sdktypes.ExposeResult, error) {
	cfg := exposeOptions{protocol: sdktypes.ExposeProtocolHTTP}
	for _, opt := range opts {
		opt(&cfg)
	}
	return s.client.inner.ExposePortWithVisibility(ctx, s.ID, port, string(cfg.protocol), string(cfg.visibility))
}

func (s *Sandbox) UnexposePort(ctx context.Context, port int) error {
	return s.client.inner.UnexposePort(ctx, s.ID, port)
}

// CreateToken issues a signed token for this sandbox only, to hand to a
// browser or an end user. With opts.Port the token opens that port's public
// URL (a port exposed with token visibility); without it the token is for
// the toolbox: commands, files and sessions. Each call makes a new token,
// and the server keeps no copy, so Token is shown only in the result. A
// token stops working when it expires, when the sandbox is deleted, or when
// RevokeTokens is called.
func (s *Sandbox) CreateToken(ctx context.Context, opts sdktypes.CreateSandboxTokenOptions) (sdktypes.SandboxToken, error) {
	return s.client.inner.CreateSandboxToken(ctx, s.ID, opts)
}

// RevokeTokens makes every token issued for this sandbox so far stop
// working, toolbox and port tokens alike. A token made after the call
// works. Safe to call again.
func (s *Sandbox) RevokeTokens(ctx context.Context) (sdktypes.RevokeSandboxTokensResult, error) {
	return s.client.RevokeSandboxTokens(ctx, s.ID)
}

// CustomDomainOption customizes an AddCustomDomain call. Build values with
// WithTargetPort; the variadic shape leaves room for future expansion.
type CustomDomainOption func(*customDomainOptions)

type customDomainOptions struct {
	targetPort int
}

// WithTargetPort routes the custom hostname to the given in-container TCP
// port instead of the default toolbox agent. Set once at attach time;
// changing the port for an already-attached hostname requires
// RemoveCustomDomain + AddCustomDomain so in-flight traffic can't silently
// redirect. Re-adding the same hostname with a different port returns 409.
func WithTargetPort(port int) CustomDomainOption {
	return func(o *customDomainOptions) { o.targetPort = port }
}

// AddCustomDomain attaches a public hostname (e.g. "api.acme.com") to this
// sandbox. The server lowercases / trims and validates the hostname; the
// returned slice is the full per-hostname row list, so callers can read the
// canonical form and initial status without a follow-up GET.
//
// 412 Precondition Failed surfaces when the deployment is in IP mode or the
// custom-domain feature is disabled. 409 Conflict surfaces when the hostname
// is already attached to a different sandbox, the sandbox has any
// tcp/tls-protocol exposed port (the IRON RULE: SNI cannot route per host on
// a shared L4 listener), or the re-add target_port differs from the stored
// value. 400 Bad Request surfaces when target_port is outside [0, 65535].
func (s *Sandbox) AddCustomDomain(ctx context.Context, hostname string, opts ...CustomDomainOption) ([]sdktypes.CustomDomain, error) {
	cfg := customDomainOptions{}
	for _, opt := range opts {
		opt(&cfg)
	}
	return s.client.inner.AddCustomDomain(ctx, s.ID, hostname, cfg.targetPort)
}

// RemoveCustomDomain detaches a hostname previously attached via
// AddCustomDomain or CreateSandboxOptions.CustomDomains. Case-insensitive;
// the server normalizes before comparing.
func (s *Sandbox) RemoveCustomDomain(ctx context.Context, hostname string) error {
	return s.client.inner.RemoveCustomDomain(ctx, s.ID, hostname)
}

// ListCustomDomains returns the per-hostname rows currently attached to the
// sandbox. Use this to poll Status (pending_dns → issuing → ready/failed)
// after AddCustomDomain.
func (s *Sandbox) ListCustomDomains(ctx context.Context) ([]sdktypes.CustomDomain, error) {
	return s.client.inner.ListCustomDomains(ctx, s.ID)
}

// CustomDomainDNS returns the ready-to-paste DNS records the user must add at
// their provider for every custom domain on this sandbox to reach the
// cluster, plus the raw ingress target the records were derived from. One
// row per (hostname × ingress address); branch on Target.Source to render a
// "CNAME vs A/AAAA" hint.
func (s *Sandbox) CustomDomainDNS(ctx context.Context) (sdktypes.CustomDomainDNSRecords, error) {
	return s.client.inner.CustomDomainDNS(ctx, s.ID)
}

// CreateSnapshot saves this sandbox's files as a snapshot named name.
func (s *Sandbox) CreateSnapshot(ctx context.Context, name string, opts ...SnapshotOption) (sdktypes.SandboxSnapshot, error) {
	return s.client.CreateSnapshot(ctx, s.ID, name, opts...)
}

func (s *Sandbox) Start(ctx context.Context) error {
	item, err := s.client.Start(ctx, s.ID)
	if err != nil {
		return err
	}
	s.Sandbox = item.Sandbox
	return nil
}

func (s *Sandbox) Stop(ctx context.Context) error {
	item, err := s.client.Stop(ctx, s.ID)
	if err != nil {
		return err
	}
	s.Sandbox = item.Sandbox
	return nil
}

func (s *Sandbox) Destroy(ctx context.Context) error {
	return s.client.Destroy(ctx, s.ID)
}

// closeTimeout bounds the delete Close sends. It is not tied to the caller's
// ctx: a deferred Close often runs after that ctx was cancelled or timed out,
// which is exactly when the cleanup still has to happen.
const closeTimeout = 2 * time.Minute

// Close deletes the sandbox when DestroyOnClose is true and does nothing
// otherwise, so `defer sb.Close(ctx)` is the Go form of a block that cleans
// up after itself. The delete ignores ctx's cancellation and deadline (it
// keeps ctx's values) and has its own two-minute bound. A sandbox that is
// already gone counts as deleted, and a second Close does nothing.
func (s *Sandbox) Close(ctx context.Context) error {
	if !s.DestroyOnClose || s.closed {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	if err := s.Destroy(ctx); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	s.closed = true
	return nil
}

func (s *Sandbox) Resize(ctx context.Context, opts sdktypes.ResizeSandboxOptions) error {
	item, err := s.client.Resize(ctx, s.ID, opts)
	if err != nil {
		return err
	}
	s.Sandbox = item.Sandbox
	return nil
}

func (s *Sandbox) GetNetworkUsage(ctx context.Context) (sdktypes.NetworkUsage, error) {
	return s.client.GetNetworkUsage(ctx, s.ID)
}

// Audit reads one page of this sandbox's audit log (see Client.GetAudit).
func (s *Sandbox) Audit(ctx context.Context, opts sdktypes.AuditOptions) (sdktypes.AuditPage, error) {
	return s.client.GetAudit(ctx, s.ID, opts)
}

func (s *Sandbox) SetNetworkLimits(ctx context.Context, opts sdktypes.SetNetworkLimitsOptions) (sdktypes.NetworkUsage, error) {
	return s.client.SetNetworkLimits(ctx, s.ID, opts)
}

// SetNetworkPolicy replaces this sandbox's egress policy (see
// Client.SetNetworkPolicy) and updates its policy fields.
func (s *Sandbox) SetNetworkPolicy(ctx context.Context, opts sdktypes.NetworkPolicyOptions) (sdktypes.NetworkPolicy, error) {
	policy, err := s.client.SetNetworkPolicy(ctx, s.ID, opts)
	if err != nil {
		return policy, err
	}
	s.NetworkBlockAll, s.NetworkAllowOut, s.NetworkDenyOut = policy.NetworkBlockAll, policy.NetworkAllowOut, policy.NetworkDenyOut
	s.EgressProfiles, s.EgressStatus = policy.EgressProfiles, policy.EgressStatus
	s.NetworkEgressRules = policy.NetworkEgressRules
	s.NetworkEgressMode = ""
	if policy.NetworkEgressMode == sdktypes.NetworkEgressModeLearn {
		s.NetworkEgressMode = sdktypes.NetworkEgressModeLearn
	}
	return policy, nil
}

// Learned reads what this sandbox reached in learn mode (see
// Client.GetNetworkLearned). A recording stays readable after a switch to
// enforce, until the sandbox is destroyed.
func (s *Sandbox) Learned(ctx context.Context) (sdktypes.NetworkLearned, error) {
	return s.client.GetNetworkLearned(ctx, s.ID)
}

func (s *Sandbox) UpdateLifecycle(ctx context.Context, lifecycle sdktypes.Lifecycle) error {
	item, err := s.client.UpdateLifecycle(ctx, s.ID, lifecycle)
	if err != nil {
		return err
	}
	s.Sandbox = item.Sandbox
	return nil
}

func (h *ExecStreamHandle) Write(data []byte) error {
	return h.inner.Write(data)
}

func (h *ExecStreamHandle) WriteString(data string) error {
	return h.inner.WriteString(data)
}

func (h *ExecStreamHandle) Resize(cols, rows int) error {
	return h.inner.Resize(cols, rows)
}

func (h *ExecStreamHandle) Signal(name string) error {
	return h.inner.Signal(name)
}

func (h *ExecStreamHandle) Close() error {
	return h.inner.Close()
}

func (h *ExecStreamHandle) Wait() (sdktypes.ExecExitInfo, error) {
	return h.inner.Wait()
}

func wrapSandbox(client *Client, item *apiclient.Sandbox) *Sandbox {
	if item == nil {
		return nil
	}
	return &Sandbox{
		Sandbox: item.Sandbox,
		client:  client,
	}
}
