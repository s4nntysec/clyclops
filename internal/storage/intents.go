package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const intentCols = `id, mission_id, seq, inject_id, technique_id, target_host, priority, rationale, status,
	campaign_id, outcome, claimed_by, claimed_at, finished_at, created_at`

func scanIntent(r interface{ Scan(...any) error }) (*Intent, error) {
	var i Intent
	if err := r.Scan(&i.ID, &i.MissionID, &i.Seq, &i.InjectID, &i.TechniqueID, &i.TargetHost, &i.Priority, &i.Rationale,
		&i.Status, &i.CampaignID, &i.Outcome, &i.ClaimedBy, &i.ClaimedAt, &i.FinishedAt, &i.CreatedAt); err != nil {
		return nil, err
	}
	return &i, nil
}

// InsertIntent admits an intent as "queued". It returns ErrDuplicate when
// another queued or claimed intent already targets the same (host, inject), or
// when (mission, seq) is already taken: the caller must not run it.
func (s *Store) InsertIntent(ctx context.Context, i *Intent) error {
	if i.Priority == 0 {
		i.Priority = 5
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO mission_intents (mission_id, seq, inject_id, technique_id, target_host, priority, rationale)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, status, created_at`,
		i.MissionID, i.Seq, i.InjectID, i.TechniqueID, i.TargetHost, i.Priority, i.Rationale,
	).Scan(&i.ID, &i.Status, &i.CreatedAt)
	return mapErr("storage.InsertIntent", err)
}

// ClaimIntent atomically takes the best queued intent of a mission (highest
// priority, oldest first) and marks it claimed by worker. Concurrent claimers
// never receive the same row (FOR UPDATE SKIP LOCKED). ErrNotFound when none.
func (s *Store) ClaimIntent(ctx context.Context, missionID uuid.UUID, worker string) (*Intent, error) {
	i, err := scanIntent(s.pool.QueryRow(ctx, `
		UPDATE mission_intents SET status='claimed', claimed_by=$2, claimed_at=now()
		WHERE id = (SELECT id FROM mission_intents WHERE mission_id=$1 AND status='queued'
		            ORDER BY priority DESC, created_at, seq LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING `+intentCols, missionID, worker))
	if err != nil {
		return nil, mapErr("storage.ClaimIntent", err)
	}
	return i, nil
}

// ClaimNextIntent atomically takes the best queued intent among the given
// active missions (highest priority, oldest first) and marks it claimed by
// worker. Scoping to active missions keeps orphaned intents of dead processes
// (or other instances) out of this worker pool: they are closed by
// RecoverOrphans, never re-run. Concurrent claimers never receive the same row
// (FOR UPDATE SKIP LOCKED). ErrNotFound when the queue is empty.
func (s *Store) ClaimNextIntent(ctx context.Context, missionIDs []uuid.UUID, worker string) (*Intent, error) {
	if len(missionIDs) == 0 {
		return nil, fmt.Errorf("storage.ClaimNextIntent: %w", ErrNotFound)
	}
	args := make([]any, 0, len(missionIDs)+1)
	args = append(args, worker)
	ph := make([]string, len(missionIDs))
	for i, id := range missionIDs {
		args = append(args, id)
		ph[i] = fmt.Sprintf("$%d", i+2)
	}
	i, err := scanIntent(s.pool.QueryRow(ctx, `
		UPDATE mission_intents SET status='claimed', claimed_by=$1, claimed_at=now()
		WHERE id = (SELECT id FROM mission_intents WHERE status='queued'
		            AND mission_id IN (`+strings.Join(ph, ",")+`)
		            ORDER BY priority DESC, created_at, seq LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING `+intentCols, args...))
	if err != nil {
		return nil, mapErr("storage.ClaimNextIntent", err)
	}
	return i, nil
}

// AttachIntentCampaign links the campaign a claimed intent started.
func (s *Store) AttachIntentCampaign(ctx context.Context, id, campaignID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE mission_intents SET campaign_id=$2 WHERE id=$1 AND status='claimed'`, id, campaignID)
	if err != nil {
		return mapErr("storage.AttachIntentCampaign", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.AttachIntentCampaign: %w", ErrNotPending)
	}
	return nil
}

// FinishIntent moves an active (queued or claimed) intent to a terminal status
// (done|failed|cancelled). A terminal intent is never changed again (ErrNotPending).
func (s *Store) FinishIntent(ctx context.Context, id uuid.UUID, status, outcome string) error {
	switch status {
	case "done", "failed", "cancelled":
	default:
		return fmt.Errorf("storage.FinishIntent: invalid status %q", status)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE mission_intents SET status=$2, outcome=$3, finished_at=now()
		WHERE id=$1 AND status IN ('queued','claimed')`, id, status, outcome)
	if err != nil {
		return mapErr("storage.FinishIntent", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.FinishIntent: %w", ErrNotPending)
	}
	return nil
}

// CancelMissionIntents closes every active intent of a mission and returns how
// many it closed. Used when a mission ends and for orphans after a restart.
func (s *Store) CancelMissionIntents(ctx context.Context, missionID uuid.UUID, reason string) (int, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mission_intents SET status='cancelled', outcome=$2, finished_at=now()
		WHERE mission_id=$1 AND status IN ('queued','claimed')`, missionID, reason)
	if err != nil {
		return 0, mapErr("storage.CancelMissionIntents", err)
	}
	return int(tag.RowsAffected()), nil
}

// ListIntents returns a mission's intents in decision order.
func (s *Store) ListIntents(ctx context.Context, missionID uuid.UUID) ([]Intent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+intentCols+` FROM mission_intents WHERE mission_id=$1 ORDER BY seq`, missionID)
	if err != nil {
		return nil, mapErr("storage.ListIntents", err)
	}
	defer rows.Close()
	out := []Intent{}
	for rows.Next() {
		i, err := scanIntent(rows)
		if err != nil {
			return nil, mapErr("storage.ListIntents", err)
		}
		out = append(out, *i)
	}
	return out, mapErr("storage.ListIntents", rows.Err())
}
