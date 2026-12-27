package controlplane

// The enrollment credential (plans/managed-sandbox-plane.md Phase 5 item 3,
// "What the enrollment credential may call"; task E40).
//
// In BYOC, Aerol runs a cell's orchestrator (its servers) and the customer
// runs the gateways and workers. The customer's operator calls the cell
// with a credential that lives in the customer's own cluster, as a
// Kubernetes Secret. Until now that was an admin token, so anyone who could
// read the Secret held fleet.admin on Aerol's orchestrator: they could mint
// a server join token, and a server join hands out the control ring, the
// CA key and a Raft seat.
//
// The enrollment credential is an API token (avm_…) with role enrollment.
// The role holds no permission at all, not even "authenticated": Can is
// false for every verb. A route the operator needs grants it by name in the
// route table (apihttp.Router.Enrollment, pkg/api/v1 routes.go), the same
// way a node certificate's few public routes are granted. A route with no
// such grant refuses it. So a new route is closed to it until a reviewer
// adds a grant, and nothing in a handler has to remember to refuse it.

// RoleEnrollment is the role of the enrollment credential. It is a token
// role only: an identity file or an OIDC binding cannot name it (Valid), and
// a managed provider cannot grant it (ControlPlaneAccess).
const RoleEnrollment Role = "enrollment"

// ValidTokenRole reports whether an API token may carry r: one of the four
// built-in roles, or enrollment.
func (r Role) ValidTokenRole() bool { return r.Valid() || r == RoleEnrollment }

// Enrollment reports whether a is the enrollment credential.
func (a Access) Enrollment() bool { return a.Role == RoleEnrollment }

// enrollmentHint is the 403 text an enrollment caller gets on a route that
// does not grant it. It says what the credential is for and what to use
// instead. It keeps the D9 phrase "ask an admin" so the hint reads like
// every other token's.
func enrollmentHint(p Permission) string {
	return "role enrollment cannot " + string(p) + ": an enrollment credential calls only the join-token, rollout-read and own-node routes a remote cell's operator needs; ask an admin to make this call"
}

// The fleet ticket actions that make and revoke the enrollment credential
// (plans/managed-sandbox-plane.md Phase 5, N8). On a remote cell Aerol makes
// the customer's operator its enrollment credential, and Aerol's fleet
// manager holds no standing token for the cell to make it with. So it sends
// a ticket to the token routes (internal/routetable), and the token
// handlers let such a ticket make or revoke an enrollment token and no
// other (pkg/api/v1 tokens.go). TicketReadEnrollmentCredential reads one
// enrollment token (GET /v1/tokens/{id}, #2309): its times, its first use
// above all, so the fleet manager revokes an old credential only once its
// replacement has worked.
const (
	TicketMakeEnrollmentCredential   = "cluster.enrollment-credential"
	TicketRevokeEnrollmentCredential = "cluster.enrollment-credential-revoke"
	TicketReadEnrollmentCredential   = "cluster.enrollment-credential-status"
)

// permission is the one verb a ticket for this call holds: token.write for
// the enrollment credential's make and revoke, token.read for its read,
// whose routes ask for them, and fleet.admin for every other action. A
// ticket holds one, so a ticket for the credential reaches no fleet.admin
// check, no other ticket reaches a token write or read, and the read's
// ticket writes nothing.
func (t FleetTicketCall) permission() Permission {
	switch t.Action {
	case TicketMakeEnrollmentCredential, TicketRevokeEnrollmentCredential:
		return PermTokenWrite
	case TicketReadEnrollmentCredential:
		return PermTokenRead
	}
	return PermFleetAdmin
}
