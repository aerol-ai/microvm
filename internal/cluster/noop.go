package cluster

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Noop is the single-node-mode Client implementation. Every method behaves as
// if this node owns every sandbox and is the only cluster member. Used when
// cfg.EnableCluster is false so callsites can be unconditional.
type Noop struct {
	nodeID     string
	apiURL     string
	publicHost string

	// In-memory platform-volume metadata so the single-node Client is a correct
	// standalone store (useful in tests and any clustering-off code path that
	// happens to route through the cluster seam). Real deployments with
	// EnableCluster=false use the SQLite store directly; this just keeps the
	// interface honest rather than silently dropping writes.
	volMu                   sync.Mutex
	volumes                 map[string]models.Volume // key: tenant\x00id
	volNames                map[string]string        // key: tenant\x00name -> id
	volAttachments          map[string]models.VolumeAttachment
	volAttachmentsByVolume  map[string]map[string]struct{}
	volAttachmentsBySandbox map[string]map[string]struct{}
}

// NewNoop returns a single-node Client. nodeID and apiURL are reported back
// for observability but never actually used for routing. publicHost is the
// operator-configured public ingress address (config.EffectivePublicHost)
// that IngressTargets reports as the single-member target. Empty when the
// daemon runs in IP-only mode (no SB_PUBLIC_HOST / SB_DOMAIN), which also
// means custom domains are disabled.
func NewNoop(nodeID, apiURL, publicHost string) *Noop {
	if nodeID == "" {
		nodeID = "standalone"
	}
	return &Noop{nodeID: nodeID, apiURL: apiURL, publicHost: publicHost}
}

func (n *Noop) SelfNodeID() string { return n.nodeID }
func (n *Noop) SelfAPIURL() string { return n.apiURL }

func (n *Noop) OwnerOf(sandboxID string) (OwnerInfo, error) {
	return OwnerInfo{NodeID: n.nodeID, APIURL: n.apiURL, IsSelf: true}, nil
}

func (n *Noop) OwnerOfName(ownerRef, name string) (string, OwnerInfo, error) {
	return "", OwnerInfo{}, ErrUnknownSandbox
}

func (n *Noop) OwnerOfNameKey(key string) (string, OwnerInfo, error) {
	return "", OwnerInfo{}, ErrUnknownSandbox
}

func (n *Noop) SelectPlacement(req capacity.Request) (PlacementTarget, error) {
	target, _, err := n.SelectPlacementWithCandidates(req)
	return target, err
}

func (n *Noop) SelectPlacementWithCandidates(req capacity.Request) (PlacementTarget, []Member, error) {
	if req.RequiredNodeID != "" && req.RequiredNodeID != n.nodeID {
		return PlacementTarget{}, nil, ErrNoPlacementTarget
	}
	self := PlacementTarget{NodeID: n.nodeID, APIURL: n.apiURL, IsSelf: true}
	return self, []Member{{NodeID: n.nodeID, APIURL: n.apiURL, Alive: true}}, nil
}

func (n *Noop) SelectPlacementForCreate(req capacity.Request, sandboxID string, recipientBackups int) (PlacementTarget, []string, error) {
	target, candidates, err := n.SelectPlacementWithCandidates(req)
	if err != nil {
		return PlacementTarget{}, nil, err
	}
	if recipientBackups <= 0 {
		return target, nil, nil
	}
	return target, SelectSecretRecipients(sandboxID, candidates, target.NodeID, recipientBackups), nil
}

func (n *Noop) RecordPlacement(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	return nil
}
func (n *Noop) ClaimOrphan(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	return nil
}
func (n *Noop) UpsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	return nil
}
func (n *Noop) UpdatePlacementSecretRecipients(ctx context.Context, sandboxID string, recipients []string, secrets PlacementSecrets, expectedIncarnationID, expectedOwnerNodeID string, expectedSealGeneration int64) error {
	return nil
}
func (n *Noop) SpecOf(sandboxID string) *models.CreateSandboxRequest { return nil }
func (n *Noop) SecretsOf(sandboxID string) PlacementSecrets          { return PlacementSecrets{} }
func (n *Noop) AddExposedPort(ctx context.Context, sandboxID string, port int, route ExposedPortRoute) error {
	return nil
}
func (n *Noop) RemoveExposedPort(ctx context.Context, sandboxID string, port int) error { return nil }
func (n *Noop) ExposedPortsOf(sandboxID string) map[int]ExposedPortRoute                { return nil }
func (n *Noop) AddCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	return nil
}
func (n *Noop) RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	return nil
}
func (n *Noop) CustomDomainsOf(sandboxID string) []string          { return nil }
func (n *Noop) ResolveCustomDomain(hostname string) (string, bool) { return "", false }

// Snapshot-home routing is a cluster concern; single-node serves every snapshot
// locally, so the index writes are no-ops and the lookup always says "not
// found" (serve locally — the local SQLite row is the sole source of truth).
func (n *Noop) RegisterSnapshotNode(_ context.Context, snapshotName, nodeID string) error {
	return nil
}
func (n *Noop) ForgetSnapshotNode(_ context.Context, snapshotName string) error { return nil }
func (n *Noop) SnapshotHomeNode(_ context.Context, snapshotName string) (string, bool, error) {
	return "", false, nil
}

// SnapshotIndexPage: single-node has no index; the local store is the whole
// list.
func (n *Noop) SnapshotIndexPage(_ context.Context, owner string, allOwners bool, after string, limit int) ([]SnapshotIndexEntry, bool, error) {
	return nil, true, nil
}

func (n *Noop) DeletePlacement(_ context.Context, sandboxID string) error {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	n.releaseVolumeAttachmentsForSandboxLocked(strings.TrimSpace(sandboxID))
	return nil
}

func (n *Noop) DeletePlacementExact(_ context.Context, sandboxID, _, incarnationID string) error {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	n.releaseVolumeAttachmentsForIncarnationLocked(strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID))
	return nil
}

func (n *Noop) BeginDeletePlacementExact(context.Context, string, string, string) error { return nil }

func (n *Noop) AuditOwnerRef(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func (n *Noop) AuditACLForSandbox(context.Context, string, string) (AuditACL, bool, error) {
	return AuditACL{}, false, nil
}

func (n *Noop) PruneAuditACL(context.Context, time.Time) error { return nil }
func (n *Noop) ReserveOnTarget(ctx context.Context, sandboxID string, target PlacementTarget, redacted *models.CreateSandboxRequest, secrets PlacementSecrets, ttl time.Duration) error {
	return nil
}
func (n *Noop) CancelReservation(ctx context.Context, sandboxID string) error { return nil }

// RenewReservation: with cluster mode off no reservation expires.
func (n *Noop) RenewReservation(context.Context, string, string, time.Duration) error { return nil }
func (n *Noop) SetNodeDrainState(ctx context.Context, nodeID string, drained bool) error {
	return nil
}
func (n *Noop) ReassignPlacement(ctx context.Context, sandboxID string, target PlacementTarget) error {
	return nil
}

func (n *Noop) VolumeUpsert(_ context.Context, v models.Volume, maxPerTenant int) (models.Volume, bool, error) {
	tenant := strings.TrimSpace(v.Tenant)
	name := strings.TrimSpace(v.Name)
	if tenant == "" || name == "" || strings.TrimSpace(v.ID) == "" {
		return models.Volume{}, false, ErrUnknownVolume
	}
	n.volMu.Lock()
	defer n.volMu.Unlock()
	if n.volumes == nil {
		n.volumes = make(map[string]models.Volume)
		n.volNames = make(map[string]string)
	}
	if id, ok := n.volNames[volumeNameKey(tenant, name)]; ok {
		return n.volumes[volumeKey(tenant, id)], false, nil
	}
	if maxPerTenant > 0 {
		count := 0
		for k := range n.volumes {
			if strings.HasPrefix(k, tenant+"\x00") {
				count++
			}
		}
		if count >= maxPerTenant {
			return models.Volume{}, false, ErrVolumeQuotaExceeded
		}
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	n.volumes[volumeKey(tenant, v.ID)] = v
	n.volNames[volumeNameKey(tenant, name)] = v.ID
	return v, true, nil
}

func (n *Noop) VolumeDelete(_ context.Context, tenant, id string) error {
	tenant = strings.TrimSpace(tenant)
	id = strings.TrimSpace(id)
	n.volMu.Lock()
	defer n.volMu.Unlock()
	row, ok := n.volumes[volumeKey(tenant, id)]
	if !ok {
		return ErrUnknownVolume
	}
	if n.volumeAttachmentCountLocked(tenant, id) > 0 {
		return ErrVolumeInUse
	}
	delete(n.volumes, volumeKey(tenant, id))
	delete(n.volNames, volumeNameKey(tenant, row.Name))
	return nil
}

func (n *Noop) VolumeByID(_ context.Context, tenant, id string) (models.Volume, error) {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	v, ok := n.volumes[volumeKey(strings.TrimSpace(tenant), strings.TrimSpace(id))]
	if !ok {
		return models.Volume{}, ErrUnknownVolume
	}
	return v, nil
}

func (n *Noop) VolumeByName(_ context.Context, tenant, name string) (models.Volume, error) {
	tenant = strings.TrimSpace(tenant)
	n.volMu.Lock()
	defer n.volMu.Unlock()
	id, ok := n.volNames[volumeNameKey(tenant, strings.TrimSpace(name))]
	if !ok {
		return models.Volume{}, ErrUnknownVolume
	}
	return n.volumes[volumeKey(tenant, id)], nil
}

func (n *Noop) VolumesForTenant(_ context.Context, tenant string) ([]models.Volume, error) {
	prefix := strings.TrimSpace(tenant) + "\x00"
	n.volMu.Lock()
	defer n.volMu.Unlock()
	out := []models.Volume{}
	for k, v := range n.volumes {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (n *Noop) VolumeExistsForSource(_ context.Context, source string) (bool, error) {
	source = strings.TrimSpace(source)
	n.volMu.Lock()
	defer n.volMu.Unlock()
	for _, v := range n.volumes {
		if v.Source == source {
			return true, nil
		}
	}
	return false, nil
}

func (n *Noop) VolumeAttachmentCount(_ context.Context, tenant, id string) (int, error) {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	return n.volumeAttachmentCountLocked(strings.TrimSpace(tenant), strings.TrimSpace(id)), nil
}

func (n *Noop) VolumeAttachmentsForSandbox(_ context.Context, sandboxID string) ([]models.VolumeAttachment, error) {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	out := []models.VolumeAttachment{}
	for key := range n.volAttachmentsBySandbox[strings.TrimSpace(sandboxID)] {
		if a, ok := n.volAttachments[key]; ok {
			out = append(out, a)
		}
	}
	sortVolumeAttachments(out)
	return out, nil
}

func (n *Noop) PutVolumeAttachments(_ context.Context, attachments []models.VolumeAttachment) error {
	if len(attachments) == 0 {
		return nil
	}
	n.volMu.Lock()
	defer n.volMu.Unlock()
	n.ensureVolumeAttachmentMapsLocked()
	for _, a := range attachments {
		tenant := strings.TrimSpace(a.Tenant)
		volumeID := strings.TrimSpace(a.VolumeID)
		sandboxID := strings.TrimSpace(a.SandboxID)
		incarnationID := strings.TrimSpace(a.IncarnationID)
		target := strings.TrimSpace(a.Target)
		source := strings.TrimSpace(a.Source)
		if tenant == "" || volumeID == "" || sandboxID == "" || incarnationID == "" || target == "" || source == "" {
			return ErrUnknownVolume
		}
		if _, ok := n.volumes[volumeKey(tenant, volumeID)]; !ok {
			return ErrUnknownVolume
		}
		a.Tenant, a.VolumeID, a.SandboxID, a.IncarnationID, a.Target, a.Source = tenant, volumeID, sandboxID, incarnationID, target, source
		if a.CreatedAt.IsZero() {
			a.CreatedAt = time.Now().UTC()
		}
		n.putVolumeAttachmentLocked(a)
	}
	return nil
}

func (n *Noop) DeleteVolumeAttachmentsForSandbox(_ context.Context, sandboxID, incarnationID string) error {
	n.volMu.Lock()
	defer n.volMu.Unlock()
	n.releaseVolumeAttachmentsForIncarnationLocked(strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID))
	return nil
}

func (n *Noop) ensureVolumeAttachmentMapsLocked() {
	if n.volAttachments == nil {
		n.volAttachments = make(map[string]models.VolumeAttachment)
		n.volAttachmentsByVolume = make(map[string]map[string]struct{})
		n.volAttachmentsBySandbox = make(map[string]map[string]struct{})
	}
}

func (n *Noop) volumeAttachmentCountLocked(tenant, volumeID string) int {
	if tenant == "" || volumeID == "" {
		return 0
	}
	return len(n.volAttachmentsByVolume[volumeKey(tenant, volumeID)])
}

func (n *Noop) putVolumeAttachmentLocked(a models.VolumeAttachment) {
	n.ensureVolumeAttachmentMapsLocked()
	key := volumeAttachmentKey(a.Tenant, a.VolumeID, a.SandboxID, a.Target)
	if existing, ok := n.volAttachments[key]; ok {
		n.releaseVolumeAttachmentKeyLocked(key, existing)
	}
	n.volAttachments[key] = a
	vKey := volumeKey(a.Tenant, a.VolumeID)
	if n.volAttachmentsByVolume[vKey] == nil {
		n.volAttachmentsByVolume[vKey] = make(map[string]struct{})
	}
	n.volAttachmentsByVolume[vKey][key] = struct{}{}
	if n.volAttachmentsBySandbox[a.SandboxID] == nil {
		n.volAttachmentsBySandbox[a.SandboxID] = make(map[string]struct{})
	}
	n.volAttachmentsBySandbox[a.SandboxID][key] = struct{}{}
}

func (n *Noop) releaseVolumeAttachmentKeyLocked(key string, a models.VolumeAttachment) {
	delete(n.volAttachments, key)
	vKey := volumeKey(a.Tenant, a.VolumeID)
	if refs := n.volAttachmentsByVolume[vKey]; refs != nil {
		delete(refs, key)
		if len(refs) == 0 {
			delete(n.volAttachmentsByVolume, vKey)
		}
	}
	if refs := n.volAttachmentsBySandbox[a.SandboxID]; refs != nil {
		delete(refs, key)
		if len(refs) == 0 {
			delete(n.volAttachmentsBySandbox, a.SandboxID)
		}
	}
}

func (n *Noop) releaseVolumeAttachmentsForSandboxLocked(sandboxID string) {
	n.releaseVolumeAttachmentsLocked(sandboxID, "")
}

func (n *Noop) releaseVolumeAttachmentsForIncarnationLocked(sandboxID, incarnationID string) {
	if incarnationID == "" {
		return
	}
	n.releaseVolumeAttachmentsLocked(sandboxID, incarnationID)
}

func (n *Noop) releaseVolumeAttachmentsLocked(sandboxID, incarnationID string) {
	if sandboxID == "" {
		return
	}
	for key := range n.volAttachmentsBySandbox[sandboxID] {
		if a, ok := n.volAttachments[key]; ok {
			if incarnationID != "" && strings.TrimSpace(a.IncarnationID) != incarnationID {
				continue
			}
			n.releaseVolumeAttachmentKeyLocked(key, a)
		}
	}
}
func (n *Noop) RemoveMember(ctx context.Context, nodeID string, force bool) error {
	return ErrUnknownMember
}
func (n *Noop) IsNodeDrained(nodeID string) bool                       { return false }
func (n *Noop) ApplyEncoded(ctx context.Context, payload []byte) error { return nil }

func (n *Noop) AssertOwnership(ctx context.Context, local []LocalSandboxState) error { return nil }

func (n *Noop) ForwardHTTP(target Endpoint, w http.ResponseWriter, r *http.Request) {
	// Should never be called in single-node mode (OwnerOf always reports
	// IsSelf=true). If it is, surface the bug rather than silently 200.
	http.Error(w, "cluster: forwarding requested in single-node mode", http.StatusInternalServerError)
}

// AttachInternalHandler is a no-op for single-node mode — there's no mTLS
// listener to wire into, so nothing to do.
func (n *Noop) AttachInternalHandler(h http.Handler) {}

func (n *Noop) Members() []Member {
	return []Member{{NodeID: n.nodeID, APIURL: n.apiURL, PublicHost: n.publicHost, Alive: true}}
}

// LocalMembers mirrors Members in single-node mode.
func (n *Noop) LocalMembers() []Member { return n.Members() }

// LookupMember resolves the single Noop member when id matches.
func (n *Noop) LookupMember(id string) (Member, bool) {
	if n == nil || id == "" || id != n.nodeID {
		return Member{}, false
	}
	return Member{NodeID: n.nodeID, APIURL: n.apiURL, PublicHost: n.publicHost, Alive: true}, true
}

func (n *Noop) PeerInternalHTTPClient() *http.Client { return nil }

// IngressTargets reports the single-node deployment's public address as the
// DNS target. Empty publicHost (IP-only mode) returns the Unknown source so
// the service layer can surface a clean 412 rather than fake records.
func (n *Noop) IngressTargets() models.IngressTarget {
	if n.publicHost == "" {
		return models.IngressTarget{Source: models.IngressTargetSourceUnknown}
	}
	return composeIngressTarget([]string{n.publicHost})
}

func (n *Noop) Placements() []Placement { return nil }

func (n *Noop) PlacementsForShards(PlacementShardFilter) []Placement { return nil }

func (n *Noop) PlacementPage(PlacementPageRequest) PlacementPageResponse {
	// Not authoritative: single-node Noop has no placement index. List paths
	// treat this as cold-start (keep local rows) rather than an empty tenant.
	return PlacementPageResponse{}
}

// PlacementOf has no record in single-node mode — there's no FSM. Returns
// the zero Placement and false so callers fall back to the local sandbox row.
func (n *Noop) PlacementOf(sandboxID string) (Placement, bool) { return Placement{}, false }

// PlacementsByIDs is empty in single-node mode (no FSM).
func (n *Noop) PlacementsByIDs(ids []string) map[string]Placement {
	return map[string]Placement{}
}

func (n *Noop) AuthoritativePlacementsByIDs(context.Context, []string) (map[string]Placement, error) {
	return map[string]Placement{}, nil
}

// PlacementVersion always returns 0 in single-node mode — there's no FSM and
// no need to wake an ingress reconciler that isn't running.
func (n *Noop) PlacementVersion() uint64 { return 0 }

// PlacementViewForShards has no view in single-node mode. A test fake that
// embeds Noop and overrides PlacementsForShards must override this too: the
// ingress reconciler reads its view here, and would read Noop's empty one.
func (n *Noop) PlacementViewForShards(PlacementShardFilter) ([]Placement, uint64) { return nil, 0 }

// SubscribePlacement returns nil in single-node mode. Selecting on a nil
// channel never proceeds, so an ingress reconciler that select{}s on this
// channel + a slow ticker just behaves as if the cluster never has
// placement events — which is exactly the truth.
func (n *Noop) SubscribePlacement(ctx context.Context) <-chan struct{} { return nil }

func (n *Noop) Leader() string { return n.nodeID }

func (n *Noop) Close() error { return nil }
