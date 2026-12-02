package service

import (
	"errors"
	"fmt"
	"slices"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A confidential sandbox (plans/security-gaps-m1-m4.md §5.1) is one the
// machine it runs on must not read: its memory, and its secrets. On a Nitro
// node in confidential mode the hardware hides the VM's memory, but four
// paths would still hand a secret to the guest through this machine in the
// clear, where its root can read it:
//
//   - env: the driver's set_env sends the values over the VM's vsock
//     socket, and the row keeps them sealed with the server key this
//     machine holds;
//   - a cloud identity token: identity_push.go writes it into the sandbox
//     through the toolbox;
//   - TLS inspection: the egress gateway ends the sandbox's TLS on this
//     machine (§5.2 point 6);
//   - credential injection: the gateway holds the secret and writes it into
//     the sandbox's requests, which needs inspection.
//
// Until secrets reach the guest only encrypted to its attested key (KMS
// release, §5.4), a confidential create refuses all four, before any work,
// with 409 and the reason. Registry credentials stay on the host in v1:
// the host pulls the image (§5.2 point 4). Mounts are refused on every
// Firecracker sandbox already.

// ErrConfidentialRefused is a create or a policy change that would hand a
// confidential sandbox a secret through the host in the clear (409,
// models.ErrorCodeConfidentialRefused). The wrapped message says which.
var ErrConfidentialRefused = errors.New("refused for a confidential sandbox")

// firecrackerConfidential reports whether this node's Firecracker sandboxes
// are confidential: one interface check on the registered driver.
func (s *Service) firecrackerConfidential() bool {
	return s.firecracker != nil && runtime.IsConfidential(s.firecracker)
}

// refuseConfidentialCreate is the create-time check for a confidential
// node: it names the first path that would carry a secret in the clear. It
// reads the request only. Identity and inject go before env: each adds or
// needs env keys of its own (prepareCreateIdentity, requireInjectKeys), and
// its reason is the useful one then.
func refuseConfidentialCreate(req *models.CreateSandboxRequest) error {
	if req.Identity != nil {
		return fmt.Errorf("%w: cloud identity is not supported yet: its token would reach the guest through the host in the clear", ErrConfidentialRefused)
	}
	if err := refuseConfidentialEgress(req.NetworkEgressRules); err != nil {
		return err
	}
	if len(req.Env) > 0 {
		return fmt.Errorf("%w: env is not supported yet: it would reach the guest through the host in the clear; create the sandbox without env", ErrConfidentialRefused)
	}
	return nil
}

// refuseConfidentialEgress refuses egress rules that decrypt the sandbox's
// traffic on the host: inspect, and inject (which inspects). Shared by the
// create and by a live policy change (checkFirecrackerEgress).
func refuseConfidentialEgress(rules []models.EgressRule) error {
	if slices.ContainsFunc(rules, func(r models.EgressRule) bool { return r.Inject != nil }) {
		return fmt.Errorf("%w: credential injection puts a secret into the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	if hasInspectRule(rules) {
		return fmt.Errorf("%w: TLS inspection decrypts the sandbox's traffic on the host", ErrConfidentialRefused)
	}
	return nil
}
