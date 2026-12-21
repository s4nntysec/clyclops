package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const retestCols = `id, sigma_rule_id, gap_id, baseline_campaign_id, inject_id, technique_id, target_host, mode, status,
	last_result, attempts, not_before, campaign_id, note, created_at, started_at, finished_at`

func scanRetest(r interface{ Scan(...any) error }) (*Retest, error) {
	var x Retest
	if err := r.Scan(&x.ID, &x.SigmaRuleID, &x.GapID, &x.BaselineCampaignID, &x.InjectID, &x.TechniqueID, &x.TargetHost,
		&x.Mode, &x.Status, &x.LastResult, &x.Attempts, &x.NotBefore, &x.CampaignID, &x.Note, &x.CreatedAt,
		&x.StartedAt, &x.FinishedAt); err != nil {
		return nil, err
	}
	return &x, nil
}

// ListRetestCandidates returns unresolved gaps whose linked rule is promoted and
// that have no retest. Telemetry gaps are excluded: a detection rule cannot fix
// missing log sources. Only gaps whose baseline was a real, completed miss or
// partial count (the baseline is the negative control).
func (s *Store) ListRetestCandidates(ctx context.Context, limit int) ([]RetestCandidate, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT g.id, r.id, c.id, c.inject_id, c.technique_id, c.target_host, c.mode, r.updated_at
		FROM gaps g
		JOIN sigma_rules r ON r.id = g.sigma_rule_id AND r.status = 'promoted'
		JOIN campaigns c ON c.id = g.campaign_id AND c.status = 'completed' AND c.verdict IN ('partial','miss')
		WHERE NOT g.resolved AND g.gap_type <> 'telemetry_gap'
		  AND NOT EXISTS (SELECT 1 FROM retests t WHERE t.gap_id = g.id AND t.sigma_rule_id = r.id)
		ORDER BY r.updated_at, g.id LIMIT $1`, limit)
	if err != nil {
		return nil, mapErr("storage.ListRetestCandidates", err)
	}
	defer rows.Close()
	out := []RetestCandidate{}
	for rows.Next() {
		var c RetestCandidate
		if err := rows.Scan(&c.GapID, &c.RuleID, &c.BaselineCampaignID, &c.InjectID, &c.TechniqueID, &c.Host, &c.Mode, &c.PromotedAt); err != nil {
			return nil, mapErr("storage.ListRetestCandidates", err)
		}
		out = append(out, c)
	}
	return out, mapErr("storage.ListRetestCandidates", rows.Err())
}

// InsertRetest creates a pending retest. It returns (false, nil) when the
// (gap, rule) pair already has one, so scheduling is idempotent.
func (s *Store) InsertRetest(ctx context.Context, t *Retest) (bool, error) {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO retests (sigma_rule_id, gap_id, baseline_campaign_id, inject_id, technique_id, target_host, mode, not_before)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (gap_id, sigma_rule_id) DO NOTHING
		RETURNING id, status, created_at`,
		t.SigmaRuleID, t.GapID, t.BaselineCampaignID, t.InjectID, t.TechniqueID, t.TargetHost, t.Mode, t.NotBefore,
	).Scan(&t.ID, &t.Status, &t.CreatedAt)
	if err != nil {
		if errors.Is(err, errNoRows) { // ON CONFLICT DO NOTHING returned no row
			return false, nil
		}
		return false, mapErr("storage.InsertRetest", err)
	}
	return true, nil
}

// ClaimDueRetests atomically moves up to limit due pending retests to running
// (attempts+1). Concurrent callers never receive the same row.
func (s *Store) ClaimDueRetests(ctx context.Context, limit int) ([]Retest, error) {
	rows, err := s.pool.Query(ctx, `
		UPDATE retests SET status='running', attempts=attempts+1, started_at=now(), campaign_id=NULL
		WHERE id IN (SELECT id FROM retests WHERE status='pending' AND not_before <= now()
		             ORDER BY not_before, id LIMIT $1 FOR UPDATE SKIP LOCKED)
		RETURNING `+retestCols, limit)
	if err != nil {
		return nil, mapErr("storage.ClaimDueRetests", err)
	}
	defer rows.Close()
	out := []Retest{}
	for rows.Next() {
		t, err := scanRetest(rows)
		if err != nil {
			return nil, mapErr("storage.ClaimDueRetests", err)
		}
		out = append(out, *t)
	}
	return out, mapErr("storage.ClaimDueRetests", rows.Err())
}

// AttachRetestCampaign links the campaign a running retest submitted.
func (s *Store) AttachRetestCampaign(ctx context.Context, id, campaignID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE retests SET campaign_id=$2 WHERE id=$1 AND status='running'`, id, campaignID)
	if err != nil {
		return mapErr("storage.AttachRetestCampaign", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.AttachRetestCampaign: %w", ErrNotPending)
	}
	return nil
}

// RetestUpdate is the settlement of a running retest.
type RetestUpdate struct {
	Status     string     // pending (retry) | fixed | still_gap | inconclusive | cancelled | error
	LastResult *string    // fixed|still_gap|inconclusive
	NotBefore  *time.Time // for a retry
	Note       string
	Refund     bool // the attempt was not a measurement (e.g. host busy): give it back
}

// SettleRetest moves a RUNNING retest to its next state. A retest in any other
// state is left untouched (ErrNotPending), so a settlement is applied once.
func (s *Store) SettleRetest(ctx context.Context, id uuid.UUID, u RetestUpdate) error {
	switch u.Status {
	case "pending", "fixed", "still_gap", "inconclusive", "cancelled", "error":
	default:
		return fmt.Errorf("storage.SettleRetest: invalid status %q", u.Status)
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE retests SET status=$2, last_result=COALESCE($3, last_result), not_before=COALESCE($4, not_before), note=$5,
			attempts = GREATEST(attempts - CASE WHEN $6 THEN 1 ELSE 0 END, 0),
			finished_at = CASE WHEN $2 = 'pending' THEN NULL ELSE now() END
		WHERE id=$1 AND status='running'`, id, u.Status, u.LastResult, u.NotBefore, u.Note, u.Refund)
	if err != nil {
		return mapErr("storage.SettleRetest", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.SettleRetest: %w", ErrNotPending)
	}
	return nil
}

// RetestNow makes a pending retest due immediately (the rule is already deployed).
func (s *Store) RetestNow(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE retests SET not_before=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return mapErr("storage.RetestNow", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetRetest(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage.RetestNow: %w", ErrNotPending)
	}
	return nil
}

// GetRetest returns one retest.
func (s *Store) GetRetest(ctx context.Context, id uuid.UUID) (*Retest, error) {
	t, err := scanRetest(s.pool.QueryRow(ctx, `SELECT `+retestCols+` FROM retests WHERE id=$1`, id))
	if err != nil {
		return nil, mapErr("storage.GetRetest", err)
	}
	return t, nil
}

// ListRunningRetests returns retests waiting on a campaign.
func (s *Store) ListRunningRetests(ctx context.Context) ([]Retest, error) {
	return s.listRetests(ctx, `WHERE status='running' ORDER BY started_at, id`, "storage.ListRunningRetests")
}

// ListRetests returns the newest retests first (limit capped at 200).
func (s *Store) ListRetests(ctx context.Context, limit int) ([]Retest, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.listRetests(ctx, `ORDER BY created_at DESC, id LIMIT `+fmt.Sprint(limit), "storage.ListRetests")
}

func (s *Store) listRetests(ctx context.Context, tail, op string) ([]Retest, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+retestCols+` FROM retests `+tail)
	if err != nil {
		return nil, mapErr(op, err)
	}
	defer rows.Close()
	out := []Retest{}
	for rows.Next() {
		t, err := scanRetest(rows)
		if err != nil {
			return nil, mapErr(op, err)
		}
		out = append(out, *t)
	}
	return out, mapErr(op, rows.Err())
}

// ResolveGap marks a gap as closed.
func (s *Store) ResolveGap(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE gaps SET resolved=true WHERE id=$1`, id)
	if err != nil {
		return mapErr("storage.ResolveGap", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.ResolveGap: %w", ErrNotFound)
	}
	return nil
}

// RetestMetrics computes the loop's counters, mean time to close and regressions.
func (s *Store) RetestMetrics(ctx context.Context) (*RetestMetrics, error) {
	var m RetestMetrics
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='running'),
		       count(*) FILTER (WHERE status='fixed'), count(*) FILTER (WHERE status='still_gap'),
		       count(*) FILTER (WHERE status='inconclusive'),
		       (SELECT avg(extract(epoch FROM t.finished_at - g.created_at))
		          FROM retests t JOIN gaps g ON g.id=t.gap_id WHERE t.status='fixed'),
		       (SELECT count(*) FROM retests t WHERE t.status='fixed' AND EXISTS (
		          SELECT 1 FROM campaigns c WHERE c.inject_id=t.inject_id AND lower(c.target_host)=lower(t.target_host)
		            AND c.status='completed' AND c.verdict IN ('partial','miss') AND c.created_at > t.finished_at
		            AND COALESCE(c.metadata->>'dry_run','false') <> 'true'))
		FROM retests`).Scan(&m.Pending, &m.Running, &m.Fixed, &m.StillGap, &m.Inconclusive, &m.MeanSecondsToClose, &m.Regressions)
	if err != nil {
		return nil, mapErr("storage.RetestMetrics", err)
	}
	return &m, nil
}
