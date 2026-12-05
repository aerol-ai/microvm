package apiclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

var (
	// ErrConfidentialUnavailable matches the 409 a confidential create gets
	// when no node can run it now: none runs confidential sandboxes, or
	// none runs the profile asked for. The *APIError's Message says which.
	ErrConfidentialUnavailable = errors.New(models.ErrorCodeConfidentialUnavailable)
	// ErrConfidentialUnsupported means the server is too old to know the
	// create's confidential field (GET /v1/confidential is a 404 there). Such
	// a server would drop the field and make an ordinary sandbox, so the
	// client does not send the create. It also matches a confidential create
	// that came back as an ordinary sandbox (checkConfidentialSandbox).
	ErrConfidentialUnsupported = errors.New("this server does not support confidential sandboxes; upgrade sandboxd before you ask for one")
)

// ConfidentialInfo reads whether a confidential create can be placed now,
// and the profiles it can ask for (GET /v1/confidential). It is a read, so
// it keeps the default retry tier. It names no node.
func (c *Client) ConfidentialInfo(ctx context.Context) (models.ConfidentialInfo, error) {
	var info models.ConfidentialInfo
	if err := c.doJSON(ctx, http.MethodGet, c.versioned("/confidential"), nil, &info); err != nil {
		return models.ConfidentialInfo{}, err
	}
	if info.Profiles == nil {
		info.Profiles = []string{}
	}
	return info, nil
}

// prepareConfidentialCreate runs before a create that sets Confidential.
// The first time, it asks the server whether it knows the field: an older
// server ignores unknown fields, so it would make an ordinary sandbox. A
// 404 stops the create with ErrConfidentialUnsupported. A yes is kept for
// the life of the client; a no is not, so an upgraded server is seen. It
// also names the runtime when the caller did not, so a node that drops the
// field still gets a create it can only run on firecracker-nitro.
func (c *Client) prepareConfidentialCreate(ctx context.Context, opts *CreateOptions) error {
	if opts.Confidential == nil {
		return nil
	}
	if !c.confidentialSupported.Load() {
		if _, err := c.ConfidentialInfo(ctx); err != nil {
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w (GET %s/confidential: %v)", ErrConfidentialUnsupported, c.versionPrefix, err)
			}
			return err
		}
		c.confidentialSupported.Store(true)
	}
	if strings.TrimSpace(opts.Runtime) == "" {
		opts.Runtime = models.RuntimeFirecrackerNitro
	}
	return nil
}

// checkConfidentialSandbox runs after a confidential create returns. Behind
// a load balancer, the check above can reach an upgraded server while the
// create reaches an older one that drops the field and makes an ordinary
// sandbox. Only the client can see that: the sandbox comes back without
// Confidential, with another profile than the one asked for, or without
// the sealed env the create sent (or with another one). Then the create
// fails with ErrConfidentialUnsupported, and the error names the sandbox.
//
// The sandbox is deleted (best effort) only when this call made it, which
// the client knows only when it minted the Idempotency-Key itself
// (minted): a random key no other call holds, so the sandbox under it is
// this call's. The answer does not say whether the server created or
// replayed it. Under the caller's own key the sandbox may be one an
// earlier call made, so it is left alone and the error says to check it.
func (c *Client) checkConfidentialSandbox(ctx context.Context, asked *models.ConfidentialRequest, sb models.Sandbox, minted bool) error {
	if asked == nil {
		return nil
	}
	want := strings.ToLower(strings.TrimSpace(asked.Profile))
	var reason string
	switch {
	case sb.Confidential == nil:
		reason = "came back without confidential"
	case want != "" && strings.ToLower(strings.TrimSpace(sb.Confidential.Profile)) != want:
		reason = fmt.Sprintf("came back with profile %q, not %q", sb.Confidential.Profile, want)
	default:
		if reason = checkSealedEnvSandbox(asked, sb.Confidential); reason == "" {
			return nil
		}
	}
	err := fmt.Errorf("%w: sandbox %s %s: a server or node on the way does not know the option", ErrConfidentialUnsupported, sb.ID, reason)
	if !minted {
		return fmt.Errorf("%w. It was not deleted: this create used your own idempotency key, so an earlier call may have made it; check it, and delete it if it should not run", err)
	}
	// A 404 means it is gone already, which is what the delete is for.
	if derr := c.Destroy(ctx, sb.ID); derr != nil && !errors.Is(derr, ErrNotFound) {
		return fmt.Errorf("%w. Deleting it failed (%w); delete it yourself", err, derr)
	}
	return fmt.Errorf("%w. It was deleted", err)
}
