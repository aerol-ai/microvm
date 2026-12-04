package cluster

import (
	"errors"
	"fmt"
	"strings"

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
// So a server stamps two fields on the placement when it reserves a
// Firecracker sandbox on a node whose capacity lease says it runs
// confidential guests (capacity.Snapshot.ConfidentialGuests):
// Confidential, and ConfidentialImage, the create's image. Then:
//
//   - only a server's opReserve sets them (peerMayPropose refuses any other
//     node's command that carries them, whatever the op);
//   - every later write keeps them: opPlace copies them from the
//     reservation, and every other op edits the stored row in place;
//   - a reservation that expires and is reserved again, or a delete and a
//     new create of the ID, is a new lifetime with the new server's record.
//
// The service reads them: ReleaseGuestTokenFor checks PCR16 against
// ConfidentialImage, and SignIdentityTokenFor refuses a confidential
// sandbox (its token goes only sealed to its attested guest).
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

// ConfidentialRecordFSMOpsVersion is confidentialRecordFSMOpsVersion for
// other packages.
const ConfidentialRecordFSMOpsVersion = confidentialRecordFSMOpsVersion

// ErrInvalidConfidentialRecord is a reservation whose confidential record
// does not match its own spec.
var ErrInvalidConfidentialRecord = errors.New("cluster: invalid confidential record")

// confidentialRecordFor is the record a server stamps on a reservation of
// spec on a node that runs confidential guests (or not): a Firecracker
// create, as placement reads the runtime (CapacityRequestFromCreate: a
// template means Firecracker, no runtime means docker).
func confidentialRecordFor(confidentialNode bool, spec *models.CreateSandboxRequest) (bool, string) {
	if !confidentialNode || spec == nil {
		return false, ""
	}
	rt := strings.TrimSpace(spec.Runtime)
	if rt == "" && strings.TrimSpace(spec.TemplateID) != "" {
		rt = models.RuntimeFirecracker
	}
	if !models.IsFirecracker(rt) {
		return false, ""
	}
	return true, strings.TrimSpace(spec.Image)
}

// hasConfidentialRecord reports whether cmd, or any reservation it
// carries, sets a confidential record.
func hasConfidentialRecord(cmd command) bool {
	if cmd.Confidential || cmd.ConfidentialImage != "" {
		return true
	}
	for _, r := range cmd.Reservations {
		if r.Confidential || r.ConfidentialImage != "" {
			return true
		}
	}
	return false
}

// checkConfidentialRecord refuses a record that is not the reservation's
// own: an image with no flag, or an image that is not the spec's.
func checkConfidentialRecord(cmd command) error {
	if !cmd.Confidential && cmd.ConfidentialImage == "" {
		return nil
	}
	if !cmd.Confidential || cmd.Spec == nil || strings.TrimSpace(cmd.ConfidentialImage) != strings.TrimSpace(cmd.Spec.Image) {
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
}

// keptConfidentialImage is the record's image a place keeps.
func keptConfidentialImage(existing Placement, exists bool) string {
	if !exists {
		return ""
	}
	return existing.ConfidentialImage
}
