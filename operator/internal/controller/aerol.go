package controller

import (
	"context"

	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// AerolAPI is the part of the admin API the controllers use; tests fake
// it. *aerolapi.Client implements it.
type AerolAPI interface {
	Ready(ctx context.Context) bool
	Adopt(ctx context.Context) error
	MintJoinToken(ctx context.Context, role, ttl, createdBy string) (aerolapi.JoinToken, error)
	GetNode(ctx context.Context, id string) (aerolapi.Node, error)
	Members(ctx context.Context) ([]aerolapi.Node, error)
	Cordon(ctx context.Context, id string) error
	Uncordon(ctx context.Context, id string) error
	Evacuate(ctx context.Context, id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error)
	Gone(ctx context.Context, id string) error
	DeleteNode(ctx context.Context, id string, force bool) error
	AuditExport(ctx context.Context, id string) (aerolapi.AuditExport, error)
	UpgradePrepare(ctx context.Context, id string, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error)
	UpgradePrepareStatus(ctx context.Context, id string) (upgradewire.UpgradePrepareStatus, error)
	Rollout(ctx context.Context) (*upgradewire.Rollout, error)
	ActiveFSMOpsVersion(ctx context.Context) (int, error)
	ReportOperatorVersion(ctx context.Context, version string) (upgradewire.OperatorVersionReport, error)
	// The orchestrator sub-CA's renewal (subca_renewal.go).
	SubCARenewal(ctx context.Context) (*subcawire.Renewal, error)
	RequestSubCARenewal(ctx context.Context, req subcawire.RequestBody) (subcawire.Renewal, error)
	SignSubCARenewal(ctx context.Context, req subcawire.CertificateBody) (subcawire.Renewal, error)
	SubCARenewalInstalled(ctx context.Context, id string) (subcawire.Renewal, error)
	ApplyImages(ctx context.Context, version string, req upgradewire.ApplyRequest) (*upgradewire.Rollout, error)
	Rollback(ctx context.Context) error
	// TransferLeadership moves Raft leadership off the leader before its
	// pod is ended for its cell limits (cell_limits.go).
	TransferLeadership(ctx context.Context) (upgradewire.LeaderTransferResponse, error)
	// The operator's own admin API token (operator_token.go).
	CreateToken(ctx context.Context, name, role, team, expiresIn string) (aerolapi.CreatedAPIToken, error)
	ListTokens(ctx context.Context) ([]aerolapi.APIToken, error)
	RevokeToken(ctx context.Context, id string) error
	WhoAmI(ctx context.Context) error
	// Self and RenewToken are the enrollment credential's own
	// (credential_renewal.go): its times, and its successor.
	Self(ctx context.Context) (models.WhoAmI, error)
	RenewToken(ctx context.Context) (aerolapi.CreatedAPIToken, error)
	// The new acme-dns login for an Aerol name (edge_acme_dns_next.go).
	NextACMEDNSLogin(ctx context.Context) (edgedns.NextLogin, error)
	AckNextACMEDNSLogin(ctx context.Context, ack edgedns.NextLoginAck) (edgedns.NextLoginStatus, error)
}

var _ AerolAPI = (*aerolapi.Client)(nil)

// Credentials is what the operator calls one cluster's servers with: Token,
// and Fallback once if a server answers Token with 401 (apiCredentials).
type Credentials struct {
	Token    string
	Fallback string
	// CABundle (PEM) is what a remote cell's API is trusted by
	// (orchestrator.remote.caBundleSecret); empty: the system roots. A
	// string, so Credentials stay comparable.
	CABundle string
}

// APIFactory makes the admin API client for one cluster, from its API
// Service URL and credentials.
type APIFactory func(baseURL string, cred Credentials) AerolAPI

// DefaultAPIFactory is the real client.
func DefaultAPIFactory(baseURL string, cred Credentials) AerolAPI {
	c := aerolapi.New(baseURL, cred.Token)
	c.Fallback = cred.Fallback
	if cred.CABundle != "" {
		c.TrustOnly([]byte(cred.CABundle))
	}
	return c
}
