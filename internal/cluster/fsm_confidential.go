package cluster

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The confidential record (plans/security-gaps-m1-m4.md §5.2 point 4; eng
// review D12). Once servers sign, a server releases a confidential guest's
// token only when the guest's attestation shows the image the control
// plane recorded at create (PCR16), and the plain sign route must never
// hand that sandbox's token to its node in the clear. Neither can rest on
// the placement's spec: the owner node writes the spec (opPlace,
// opUpsertSpec, an ownership replay, an orphan claim), and the owner
// node's root is exactly what the check must not trust.
//
// So a server stamps the record on the placement when it reserves a
// Firecracker sandbox on a node whose capacity lease says it runs
// confidential guests (capacity.Snapshot.ConfidentialGuests):
// Confidential; ConfidentialImage, the create's image;
// ConfidentialCommand, PCR16's cmd= text for the create's
// container_command ("image" with none: the image's own Entrypoint and
// Cmd, which the image's digest binds); and ConfidentialEnv, the digest of
// the create's sealed env (pkg/envbox Digest; PCR16's env=), empty with
// none. Then:
//
//   - only a server's opReserve sets them (peerMayPropose refuses any other
//     node's command that carries them, whatever the op);
//   - every later write keeps them: opPlace copies them from the
//     reservation, and every other op edits the stored row in place;
//   - a reservation that expires and is reserved again, or a delete and a
//     new create of the ID, is a new lifetime with the new server's record.
//
// The service reads them: ReleaseGuestTokenFor checks PCR16 against
// ConfidentialImage, ConfidentialCommand and ConfidentialEnv, and
// SignIdentityTokenFor refuses a confidential sandbox (its token goes only
// sealed to its attested guest). The env's digest is what binds a sealed
// env to its sandbox: KMS cannot (an asymmetric key takes no encryption
// context), so a guest booted with another box, or none, measures another
// PCR16 and gets no release.
//
// A node that leaves ConfidentialGuests out of its lease (an older build,
// or a lying worker) gets no record on its sandboxes: their guests then get
// no release, and a confidential KMS sandbox there cannot boot. It never
// gains a plain token for a sandbox a server recorded.
//
// From confidentialRecordFSMOpsVersion: a replica on an older build would
// drop the fields when it applies an entry and when it writes a snapshot,
// and a replica that restored such a snapshot would sign plain tokens for
// a confidential sandbox. So a server stamps the record only once the
// active cluster version says every server keeps it, and apply takes it
// only from then (the version is replicated state, so every replica
// applies an entry alike, and a replay of an older log adds nothing).
const confidentialRecordFSMOpsVersion = 23

// confidentialCommandFSMOpsVersion is the same rule for
// ConfidentialCommand (M3 PR 1): a server stamps it, and apply takes it,
// only from this version. A record made before has none, and its guest
// gets no release: guests measure their program from the same release,
// so an older record cannot say what the guest may run.
const confidentialCommandFSMOpsVersion = 24

// confidentialEnvFSMOpsVersion is the same rule for ConfidentialEnv (M3
// PR 4): a server stamps it, and apply takes it, only from this version,
// and refuses a create with a sealed env below it (Cluster
// confidentialRecord). A record made before has none, which a release
// reads as env=none: such a create could carry no sealed env, so its
// guest measures none.
const confidentialEnvFSMOpsVersion = 25

// ConfidentialEnvFSMOpsVersion is confidentialEnvFSMOpsVersion for other
// packages.
const ConfidentialEnvFSMOpsVersion = confidentialEnvFSMOpsVersion

// ConfidentialRecordFSMOpsVersion is confidentialRecordFSMOpsVersion for
// other packages.
const ConfidentialRecordFSMOpsVersion = confidentialRecordFSMOpsVersion

// ConfidentialCommandFSMOpsVersion is confidentialCommandFSMOpsVersion for
// other packages.
const ConfidentialCommandFSMOpsVersion = confidentialCommandFSMOpsVersion

// ErrInvalidConfidentialRecord is a reservation whose confidential record
// does not match its own spec.
var ErrInvalidConfidentialRecord = errors.New("cluster: invalid confidential record")

// confidentialRecordFields is a reservation's confidential record.
type confidentialRecordFields struct {
	ok      bool
	image   string
	command string
	env     string
}

// confidentialRecordFor is the record a server stamps on a reservation of
// spec on a node that runs confidential guests (or not): a Firecracker
// create, as placement reads the runtime (CapacityRequestFromCreate: a
// template means Firecracker, no runtime means docker). command is
// PCR16's cmd= text (confidential.CommandText); env is the sealed env's
// digest (sealedEnvDigest).
func confidentialRecordFor(confidentialNode bool, spec *models.CreateSandboxRequest) confidentialRecordFields {
	if !confidentialNode || spec == nil {
		return confidentialRecordFields{}
	}
	rt := strings.TrimSpace(spec.Runtime)
	if rt == "" && strings.TrimSpace(spec.TemplateID) != "" {
		rt = models.RuntimeFirecracker
	}
	if !models.IsFirecracker(rt) {
		return confidentialRecordFields{}
	}
	return confidentialRecordFields{ok: true, image: strings.TrimSpace(spec.Image),
		command: confidential.CommandText(spec.ContainerCommand), env: sealedEnvDigest(spec)}
}

// hasSealedEnv reports whether spec carries a sealed env.
func hasSealedEnv(spec *models.CreateSandboxRequest) bool {
	return spec != nil && spec.Confidential != nil && len(spec.Confidential.SealedEnv) > 0
}

// sealedEnvDigest is the digest of spec's sealed env (pkg/envbox Digest),
// or "" with none.
func sealedEnvDigest(spec *models.CreateSandboxRequest) string {
	if !hasSealedEnv(spec) {
		return ""
	}
	return envbox.Digest(spec.Confidential.SealedEnv)
}

// hasConfidentialRecord reports whether cmd, or any reservation it
// carries, sets a confidential record.
func hasConfidentialRecord(cmd command) bool {
	if cmd.Confidential || cmd.ConfidentialImage != "" || cmd.ConfidentialCommand != "" || cmd.ConfidentialEnv != "" {
		return true
	}
	for _, r := range cmd.Reservations {
		if r.Confidential || r.ConfidentialImage != "" || r.ConfidentialCommand != "" || r.ConfidentialEnv != "" {
			return true
		}
	}
	return false
}

// checkConfidentialRecord refuses a record that is not the reservation's
// own: an image, a command or an env with no flag, or one that is not the
// spec's. A record may lack the command (a server stamps it from
// confidentialCommandFSMOpsVersion only). From
// confidentialEnvFSMOpsVersion its env must be the spec's sealed env's
// digest exactly: none with none, so no record names an env the spec does
// not carry, and none leaves out the env the spec does.
//
// Each field is checked only from the version that brought it (active is
// the active cluster version), as apply takes it only from then. A replica
// on an older build drops a field it does not know, whatever the field
// holds, and a leader on that build passes a worker's proposal on as it
// came (peer_proposals.go). So a newer replica that refused the entry for
// that field would part from the others during an upgrade. Below its
// version a field is ignored by every replica alike.
func checkConfidentialRecord(cmd command, active int) error {
	if active < confidentialRecordFSMOpsVersion {
		return nil
	}
	text := cmd.ConfidentialCommand
	if active < confidentialCommandFSMOpsVersion {
		text = ""
	}
	env := cmd.ConfidentialEnv
	if active < confidentialEnvFSMOpsVersion {
		env = ""
	}
	if !cmd.Confidential && cmd.ConfidentialImage == "" && text == "" && env == "" {
		return nil
	}
	if !cmd.Confidential || cmd.Spec == nil || strings.TrimSpace(cmd.ConfidentialImage) != strings.TrimSpace(cmd.Spec.Image) ||
		(text != "" && text != confidential.CommandText(cmd.Spec.ContainerCommand)) ||
		(active >= confidentialEnvFSMOpsVersion && env != sealedEnvDigest(cmd.Spec)) {
		return fmt.Errorf("%w: sandbox %s", ErrInvalidConfidentialRecord, cmd.SandboxID)
	}
	return nil
}

// applyConfidentialRecordLocked puts a reservation's record on p, from the
// version that brought it (see above).
func (f *placementFSM) applyConfidentialRecordLocked(p *Placement, cmd command) {
	if !cmd.Confidential || f.activeFVValue() < confidentialRecordFSMOpsVersion {
		return
	}
	p.Confidential = true
	p.ConfidentialImage = strings.TrimSpace(cmd.ConfidentialImage)
	if f.activeFVValue() >= confidentialCommandFSMOpsVersion {
		p.ConfidentialCommand = cmd.ConfidentialCommand
	}
	if f.activeFVValue() >= confidentialEnvFSMOpsVersion {
		p.ConfidentialEnv = cmd.ConfidentialEnv
	}
}

// keptConfidentialImage is the record's image a place keeps.
func keptConfidentialImage(existing Placement, exists bool) string {
	if !exists {
		return ""
	}
	return existing.ConfidentialImage
}

// keptConfidentialCommand is the record's command a place keeps.
func keptConfidentialCommand(existing Placement, exists bool) string {
	if !exists {
		return ""
	}
	return existing.ConfidentialCommand
}

// keptConfidentialEnv is the record's sealed env digest a place keeps.
func keptConfidentialEnv(existing Placement, exists bool) string {
	if !exists {
		return ""
	}
	return existing.ConfidentialEnv
}
