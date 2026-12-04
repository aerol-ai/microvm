package microvm

import (
	"context"

	"github.com/aerol-ai/microvm/sdk/go/internal/apiclient"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

var (
	// ErrConfidentialUnavailable matches the *APIError (409, Code
	// "confidential_unavailable") a confidential create gets when no node
	// can run it now. Its Message says what is missing: any confidential
	// node, or one with the profile asked for.
	ErrConfidentialUnavailable = apiclient.ErrConfidentialUnavailable
	// ErrConfidentialUnsupported means the server is too old to know
	// CreateSandboxOptions.Confidential. It would make an ordinary sandbox,
	// so the client does not send the create.
	ErrConfidentialUnsupported = apiclient.ErrConfidentialUnsupported
)

// ConfidentialInfo says whether a confidential create can be placed now
// (Available) and which profiles it can ask for. Any credential that may
// read sandboxes may call it. It is a read, so it is safe to retry, and it
// never names a node.
//
// Create calls it once by itself before the first create that sets
// Confidential, and stops with ErrConfidentialUnsupported on a server that
// does not know the field.
func (c *Client) ConfidentialInfo(ctx context.Context) (sdktypes.ConfidentialInfo, error) {
	return c.inner.ConfidentialInfo(ctx)
}
