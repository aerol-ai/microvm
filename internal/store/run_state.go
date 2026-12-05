package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// RunState is what a lifecycle step records about a sandbox's run: a
// start, a stop, a runtime exit or start event, a WASM rehydrate and a
// reconcile pass. These steps read the row, call the runtime (a VM stop or
// an isolate's bundle load can take seconds) and then record the outcome.
// They used to write the whole row back from that read, so a change another
// writer made in between was undone: a policy PUT, new tags, a resize, a
// lifecycle change, a fleet suspend, a later activity time. WriteRunState
// writes only the columns below, so every other writer keeps its own.
type RunState struct {
	Status      models.SandboxStatus
	Reason      string
	ExitCode    *int
	LastError   string
	ContainerID string
	ContainerIP string
	WakeArmed   bool
	UpdatedAt   time.Time
	// LastActiveAt, when set, is written: a start is activity. Unset keeps
	// the stored value, which Touch keeps current.
	LastActiveAt *time.Time
	// PublicURL, when set, is written only while allow_public_traffic is
	// still PublicURLAllow, the value the URL was made for: reconcile
	// rewrites the URL, and a public-traffic change since its read wrote
	// both columns itself.
	PublicURL      *string
	PublicURLAllow *bool
	// CheckpointPath, when set, is written: a WASM rehydrate clears it.
	CheckpointPath *string
	// IncarnationID, when set, fences the write to the sandbox the caller
	// read: a later sandbox with the same ID is not written.
	IncarnationID string
}

// RunStateOf is sb's run state, as a lifecycle step has set it.
func RunStateOf(sb *models.Sandbox) RunState {
	return RunState{
		Status:        sb.Status,
		Reason:        sb.StatusReason,
		ExitCode:      sb.ExitCode,
		LastError:     sb.LastError,
		ContainerID:   sb.ContainerID,
		ContainerIP:   sb.ContainerIP,
		WakeArmed:     sb.WakeArmed,
		UpdatedAt:     sb.UpdatedAt,
		IncarnationID: sb.AuditIncarnationID,
	}
}

// WriteRunState records st on sandbox id and leaves every other column as
// it is. The status rules are Upsert's: the reason and exit code are
// written only by the write that changes the status, and a write that moves
// the row to started clears program_exited_at and counts one more run. A
// row that is gone (or is a later sandbox with the same ID) is not written
// again: ErrNotFound.
func (s *Store) WriteRunState(ctx context.Context, id string, st RunState) error {
	var lastActive any
	if st.LastActiveAt != nil {
		lastActive = st.LastActiveAt.UTC()
	}
	var publicURL any
	if st.PublicURL != nil {
		publicURL = *st.PublicURL
	}
	var checkpoint any
	if st.CheckpointPath != nil {
		checkpoint = strings.TrimSpace(*st.CheckpointPath)
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes SET
			status = ?1,
			status_reason = CASE WHEN ?1 <> status THEN ?2 ELSE status_reason END,
			exit_code = CASE WHEN ?1 <> status THEN ?3 ELSE exit_code END,
			program_exited_at = CASE WHEN ?1 = 'started' AND status <> 'started' THEN NULL ELSE program_exited_at END,
			run_generation = CASE WHEN ?1 = 'started' AND status <> 'started' THEN run_generation + 1 ELSE run_generation END,
			last_error = ?4,
			container_id = ?5,
			container_ip = ?6,
			wake_armed = ?7,
			updated_at = ?8,
			last_active_at = COALESCE(?9, last_active_at),
			public_url = CASE WHEN ?10 IS NOT NULL AND allow_public_traffic = ?11 THEN ?10 ELSE public_url END,
			checkpoint_path = COALESCE(?12, checkpoint_path)
		WHERE id = ?13 AND (?14 = '' OR audit_incarnation_id = '' OR audit_incarnation_id = ?14)
	`,
		string(st.Status), strings.TrimSpace(st.Reason), nullableInt(st.ExitCode),
		st.LastError, st.ContainerID, st.ContainerIP, boolToInt(st.WakeArmed), st.UpdatedAt.UTC(),
		lastActive, publicURL, allowPublicTrafficToInt(st.PublicURLAllow), checkpoint,
		id, strings.TrimSpace(st.IncarnationID),
	)
	if err != nil {
		return fmt.Errorf("write run state: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("write run state: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetResources records a resize's new size and leaves the rest of the row
// alone. A resize does not hold the lifecycle boundary, so a whole-row write
// from its read would put back the status of a start or stop that ran
// during it. incarnationID fences it as it fences WriteRunState: a sandbox
// destroyed during the resize and created again with the same ID is a
// different sandbox, and keeps its own size (ErrNotFound).
func (s *Store) SetResources(ctx context.Context, id, incarnationID string, cpu float64, memoryMB, diskGB int, updatedAt time.Time) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes SET cpu = ?1, memory_mb = ?2, disk_gb = ?3, updated_at = ?4
		WHERE id = ?5 AND (?6 = '' OR audit_incarnation_id = '' OR audit_incarnation_id = ?6)
	`, cpu, memoryMB, diskGB, updatedAt.UTC(), id, strings.TrimSpace(incarnationID))
	if err != nil {
		return fmt.Errorf("set resources: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("set resources: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
