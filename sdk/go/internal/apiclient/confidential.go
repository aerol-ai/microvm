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
	// client does not send the create.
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
