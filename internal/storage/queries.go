package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/soow-sigma/cyclops/internal/auditlog"
)

var errNoRows = pgx.ErrNoRows

// ---------------------------------------------------------------- campaigns

const campaignCols = `id, technique_id, inject_id, target_host, target_user, status, mode,
	initiated_by, authorized_by, t0, t_expected_end, verdict, mttd_seconds,
	created_at, updated_at, metadata`

func scanCampaign(r pgx.Row) (*Campaign, error) {
	var c Campaign
	err := r.Scan(&c.ID, &c.TechniqueID, &c.InjectID, &c.TargetHost, &c.TargetUser, &c.Status,
		&c.Mode, &c.InitiatedBy, &c.AuthorizedBy, &c.T0, &c.TExpectedEnd, &c.Verdict,
		&c.MTTDSeconds, &c.CreatedAt, &c.UpdatedAt, &c.Metadata)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// InsertCampaign stores c and fills ID, CreatedAt and UpdatedAt.
func (s *Store) InsertCampaign(ctx context.Context, c *Campaign) error {
	if c.Metadata == nil {
		c.Metadata = map[string]any{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO campaigns (technique_id, inject_id, target_host, target_user, status, mode,
			initiated_by, authorized_by, t0, t_expected_end, metadata)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id, created_at, updated_at`,
		c.TechniqueID, c.InjectID, c.TargetHost, c.TargetUser, c.Status, c.Mode,
		c.InitiatedBy, c.AuthorizedBy, c.T0, c.TExpectedEnd, c.Metadata,
	).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt)
	return mapErr("storage.InsertCampaign", err)
}

// GetCampaign returns the campaign with the given id.
func (s *Store) GetCampaign(ctx context.Context, id uuid.UUID) (*Campaign, error) {
	c, err := scanCampaign(s.pool.QueryRow(ctx, `SELECT `+campaignCols+` FROM campaigns WHERE id=$1`, id))
	return c, mapErr("storage.GetCampaign", err)
}

// ListCampaigns returns campaigns newest-first plus the total matching count.
// Empty status/techniqueID mean "no filter".
func (s *Store) ListCampaigns(ctx context.Context, status, techniqueID string, limit, offset int) ([]Campaign, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	where := `WHERE ($1 = '' OR status = $1) AND ($2 = '' OR technique_id = $2)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM campaigns `+where, status, techniqueID).Scan(&total); err != nil {
		return nil, 0, mapErr("storage.ListCampaigns", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+campaignCols+` FROM campaigns `+where+
		` ORDER BY created_at DESC, id LIMIT $3 OFFSET $4`, status, techniqueID, limit, offset)
	if err != nil {
		return nil, 0, mapErr("storage.ListCampaigns", err)
	}
	defer rows.Close()
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, 0, mapErr("storage.ListCampaigns", err)
		}
		out = append(out, *c)
	}
	return out, total, mapErr("storage.ListCampaigns", rows.Err())
}

// UpdateCampaignStatus sets the status and applies any non-nil fields of upd.
func (s *Store) UpdateCampaignStatus(ctx context.Context, id uuid.UUID, status string, upd CampaignUpdate) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE campaigns SET status=$2,
			authorized_by   = COALESCE($3, authorized_by),
			t0              = COALESCE($4, t0),
			t_expected_end  = COALESCE($5, t_expected_end),
			verdict         = COALESCE($6, verdict),
			mttd_seconds    = COALESCE($7, mttd_seconds),
			updated_at      = now()
		WHERE id=$1`,
		id, status, upd.AuthorizedBy, upd.T0, upd.TExpectedEnd, upd.Verdict, upd.MTTDSeconds)
	if err != nil {
		return mapErr("storage.UpdateCampaignStatus", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.UpdateCampaignStatus: %w", ErrNotFound)
	}
	return nil
}

// TransitionCampaignStatus atomically moves a campaign from one status to
// another and applies any non-nil fields of upd. It succeeds only if the
// campaign is currently in status from: otherwise it returns ErrNotPending (or
// ErrNotFound when the campaign does not exist). This is what guarantees a
// campaign can be claimed, finished or aborted by exactly one caller.
func (s *Store) TransitionCampaignStatus(ctx context.Context, id uuid.UUID, from, to string, upd CampaignUpdate) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE campaigns SET status=$3,
			authorized_by   = COALESCE($4, authorized_by),
			t0              = COALESCE($5, t0),
			t_expected_end  = COALESCE($6, t_expected_end),
			verdict         = COALESCE($7, verdict),
			mttd_seconds    = COALESCE($8, mttd_seconds),
			updated_at      = now()
		WHERE id=$1 AND status=$2`,
		id, from, to, upd.AuthorizedBy, upd.T0, upd.TExpectedEnd, upd.Verdict, upd.MTTDSeconds)
	if err != nil {
		return mapErr("storage.TransitionCampaignStatus", err)
	}
	if tag.RowsAffected() == 0 {
		var cur string
		if err := s.pool.QueryRow(ctx, `SELECT status FROM campaigns WHERE id=$1`, id).Scan(&cur); err != nil {
			return mapErr("storage.TransitionCampaignStatus", err)
		}
		return fmt.Errorf("storage.TransitionCampaignStatus: %w (status is %q, want %q)", ErrNotPending, cur, from)
	}
	return nil
}

// ----------------------------------------------------------------- verdicts

// InsertVerdict stores v and fills ID and CreatedAt.
func (s *Store) InsertVerdict(ctx context.Context, v *Verdict) error {
	if v.EventsFound == nil {
		v.EventsFound = []any{}
	}
	if v.EventsExpected == nil {
		v.EventsExpected = map[string]any{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO verdicts (campaign_id, technique_id, inject_id, target_host, t0, t_queried,
			events_found, events_expected, verdict, mttd_seconds, siem_query)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id, created_at`,
		v.CampaignID, v.TechniqueID, v.InjectID, v.TargetHost, v.T0, v.TQueried,
		v.EventsFound, v.EventsExpected, v.Verdict, v.MTTDSeconds, v.SIEMQuery,
	).Scan(&v.ID, &v.CreatedAt)
	return mapErr("storage.InsertVerdict", err)
}

// GetVerdictByCampaign returns the latest verdict of a campaign.
func (s *Store) GetVerdictByCampaign(ctx context.Context, campaignID uuid.UUID) (*Verdict, error) {
	var v Verdict
	err := s.pool.QueryRow(ctx, `
		SELECT id, campaign_id, technique_id, inject_id, target_host, t0, t_queried,
			events_found, events_expected, verdict, mttd_seconds, siem_query, created_at
		FROM verdicts WHERE campaign_id=$1 ORDER BY created_at DESC LIMIT 1`, campaignID,
	).Scan(&v.ID, &v.CampaignID, &v.TechniqueID, &v.InjectID, &v.TargetHost, &v.T0, &v.TQueried,
		&v.EventsFound, &v.EventsExpected, &v.Verdict, &v.MTTDSeconds, &v.SIEMQuery, &v.CreatedAt)
	if err != nil {
		return nil, mapErr("storage.GetVerdictByCampaign", err)
	}
	return &v, nil
}

// --------------------------------------------------------------------- gaps

// InsertGap stores g and fills ID and CreatedAt.
func (s *Store) InsertGap(ctx context.Context, g *Gap) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO gaps (campaign_id, verdict_id, technique_id, gap_type, description, sigma_rule_id, resolved)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		g.CampaignID, g.VerdictID, g.TechniqueID, g.GapType, g.Description, g.SigmaRuleID, g.Resolved,
	).Scan(&g.ID, &g.CreatedAt)
	return mapErr("storage.InsertGap", err)
}

// ListGapsByCampaign returns the gaps of a campaign, oldest first.
func (s *Store) ListGapsByCampaign(ctx context.Context, campaignID uuid.UUID) ([]Gap, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, campaign_id, verdict_id, technique_id, gap_type, description, sigma_rule_id, resolved, created_at
		FROM gaps WHERE campaign_id=$1 ORDER BY created_at, id`, campaignID)
	if err != nil {
		return nil, mapErr("storage.ListGapsByCampaign", err)
	}
	defer rows.Close()
	out := []Gap{}
	for rows.Next() {
		var g Gap
		if err := rows.Scan(&g.ID, &g.CampaignID, &g.VerdictID, &g.TechniqueID, &g.GapType,
			&g.Description, &g.SigmaRuleID, &g.Resolved, &g.CreatedAt); err != nil {
			return nil, mapErr("storage.ListGapsByCampaign", err)
		}
		out = append(out, g)
	}
	return out, mapErr("storage.ListGapsByCampaign", rows.Err())
}

// -------------------------------------------------------------- sigma rules

const sigmaCols = `id, technique_id, title, status, sigma_yaml, generated_by,
	reviewed_by, promoted_by, pr_url, created_at, updated_at`

func scanSigma(r pgx.Row) (*SigmaRule, error) {
	var x SigmaRule
	err := r.Scan(&x.ID, &x.TechniqueID, &x.Title, &x.Status, &x.SigmaYAML, &x.GeneratedBy,
		&x.ReviewedBy, &x.PromotedBy, &x.PRURL, &x.CreatedAt, &x.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &x, nil
}

// InsertSigmaRule stores r and fills ID, timestamps and defaults.
func (s *Store) InsertSigmaRule(ctx context.Context, r *SigmaRule) error {
	if r.Status == "" {
		r.Status = "draft"
	}
	if r.GeneratedBy == "" {
		r.GeneratedBy = "cyclops"
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO sigma_rules (technique_id, title, status, sigma_yaml, generated_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at, updated_at`,
		r.TechniqueID, r.Title, r.Status, r.SigmaYAML, r.GeneratedBy,
	).Scan(&r.ID, &r.CreatedAt, &r.UpdatedAt)
	return mapErr("storage.InsertSigmaRule", err)
}

// GetSigmaRule returns the rule with the given id.
func (s *Store) GetSigmaRule(ctx context.Context, id uuid.UUID) (*SigmaRule, error) {
	r, err := scanSigma(s.pool.QueryRow(ctx, `SELECT `+sigmaCols+` FROM sigma_rules WHERE id=$1`, id))
	return r, mapErr("storage.GetSigmaRule", err)
}

// ListSigmaRules returns rules newest-first; empty status means no filter.
func (s *Store) ListSigmaRules(ctx context.Context, status string) ([]SigmaRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sigmaCols+` FROM sigma_rules
		WHERE ($1 = '' OR status = $1) ORDER BY created_at DESC, id`, status)
	if err != nil {
		return nil, mapErr("storage.ListSigmaRules", err)
	}
	defer rows.Close()
	out := []SigmaRule{}
	for rows.Next() {
		r, err := scanSigma(rows)
		if err != nil {
			return nil, mapErr("storage.ListSigmaRules", err)
		}
		out = append(out, *r)
	}
	return out, mapErr("storage.ListSigmaRules", rows.Err())
}

// UpdateSigmaRuleStatus sets the status and applies any non-nil fields of upd.
func (s *Store) UpdateSigmaRuleStatus(ctx context.Context, id uuid.UUID, status string, upd SigmaRuleUpdate) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE sigma_rules SET status=$2,
			reviewed_by = COALESCE($3, reviewed_by),
			promoted_by = COALESCE($4, promoted_by),
			pr_url      = COALESCE($5, pr_url),
			updated_at  = now()
		WHERE id=$1`, id, status, upd.ReviewedBy, upd.PromotedBy, upd.PRURL)
	if err != nil {
		return mapErr("storage.UpdateSigmaRuleStatus", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.UpdateSigmaRuleStatus: %w", ErrNotFound)
	}
	return nil
}

// TransitionSigmaRuleStatus atomically moves a rule to `to` only if its current
// status is one of from, applying any non-nil fields of upd. It returns
// ErrNotFound for an unknown rule and ErrNotPending when the current status is
// not allowed, so two reviewers can never overwrite each other's decision.
func (s *Store) TransitionSigmaRuleStatus(ctx context.Context, id uuid.UUID, from []string, to string, upd SigmaRuleUpdate) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE sigma_rules SET status=$2,
			reviewed_by = COALESCE($3, reviewed_by),
			promoted_by = COALESCE($4, promoted_by),
			pr_url      = COALESCE($5, pr_url),
			updated_at  = now()
		WHERE id=$1 AND status = ANY($6)`, id, to, upd.ReviewedBy, upd.PromotedBy, upd.PRURL, from)
	if err != nil {
		return mapErr("storage.TransitionSigmaRuleStatus", err)
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.GetSigmaRule(ctx, id); gerr != nil {
			return gerr
		}
		return fmt.Errorf("storage.TransitionSigmaRuleStatus: %w", ErrNotPending)
	}
	return nil
}

// FindOpenSigmaRule returns the most recent rule for techniqueID that is not
// rejected (draft, pending_review, approved or promoted), or ErrNotFound. It
// lets the writer reuse an existing candidate instead of creating duplicates.
func (s *Store) FindOpenSigmaRule(ctx context.Context, techniqueID string) (*SigmaRule, error) {
	r, err := scanSigma(s.pool.QueryRow(ctx, `SELECT `+sigmaCols+` FROM sigma_rules
		WHERE technique_id=$1 AND status <> 'rejected'
		ORDER BY created_at DESC, id LIMIT 1`, techniqueID))
	return r, mapErr("storage.FindOpenSigmaRule", err)
}

// LinkGapToSigmaRule points a gap at the rule generated for it.
func (s *Store) LinkGapToSigmaRule(ctx context.Context, gapID, ruleID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE gaps SET sigma_rule_id=$2 WHERE id=$1`, gapID, ruleID)
	if err != nil {
		return mapErr("storage.LinkGapToSigmaRule", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.LinkGapToSigmaRule: %w", ErrNotFound)
	}
	return nil
}

// -------------------------------------------------------------------- planning

// InjectStats returns one InjectStat per inject that has any campaign. Only
// completed campaigns with a verdict count as "run": dry runs and aborted or
// errored campaigns are not evidence that the inject was actually tested.
func (s *Store) InjectStats(ctx context.Context) ([]InjectStat, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.inject_id,
		  count(*) FILTER (WHERE c.status IN ('planned','running')),
		  max(COALESCE(c.t0, c.created_at)) FILTER (WHERE c.status='completed' AND c.verdict IS NOT NULL),
		  (SELECT c2.verdict FROM campaigns c2
		     WHERE c2.inject_id=c.inject_id AND c2.status='completed' AND c2.verdict IS NOT NULL
		     ORDER BY COALESCE(c2.t0, c2.created_at) DESC, c2.id LIMIT 1),
		  (SELECT count(*) FROM gaps g JOIN campaigns c3 ON c3.id=g.campaign_id
		     WHERE c3.inject_id=c.inject_id AND NOT g.resolved)
		FROM campaigns c GROUP BY c.inject_id ORDER BY c.inject_id`)
	if err != nil {
		return nil, mapErr("storage.InjectStats", err)
	}
	defer rows.Close()
	out := []InjectStat{}
	for rows.Next() {
		var st InjectStat
		if err := rows.Scan(&st.InjectID, &st.Active, &st.LastRun, &st.LastVerdict, &st.OpenGaps); err != nil {
			return nil, mapErr("storage.InjectStats", err)
		}
		out = append(out, st)
	}
	return out, mapErr("storage.InjectStats", rows.Err())
}

// InsertPlanItem stores a pending queue item and fills ID and timestamps.
func (s *Store) InsertPlanItem(ctx context.Context, p *PlanItem) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO plan_queue (inject_id, priority, reason, requested_by)
		VALUES ($1,$2,$3,$4) RETURNING id, status, created_at, updated_at`,
		p.InjectID, p.Priority, p.Reason, p.RequestedBy,
	).Scan(&p.ID, &p.Status, &p.CreatedAt, &p.UpdatedAt)
	return mapErr("storage.InsertPlanItem", err)
}

// ListPendingPlanItems returns pending items, highest priority first then oldest.
func (s *Store) ListPendingPlanItems(ctx context.Context) ([]PlanItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, inject_id, priority, reason, requested_by, status, created_at, updated_at
		FROM plan_queue WHERE status='pending' ORDER BY priority DESC, created_at, id`)
	if err != nil {
		return nil, mapErr("storage.ListPendingPlanItems", err)
	}
	defer rows.Close()
	out := []PlanItem{}
	for rows.Next() {
		var p PlanItem
		if err := rows.Scan(&p.ID, &p.InjectID, &p.Priority, &p.Reason, &p.RequestedBy,
			&p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, mapErr("storage.ListPendingPlanItems", err)
		}
		out = append(out, p)
	}
	return out, mapErr("storage.ListPendingPlanItems", rows.Err())
}

// UpdatePlanItemStatus moves a pending item to consumed or cancelled. It
// returns ErrNotPending if the item was already moved, ErrNotFound if unknown.
func (s *Store) UpdatePlanItemStatus(ctx context.Context, id uuid.UUID, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE plan_queue SET status=$2, updated_at=now()
		WHERE id=$1 AND status='pending'`, id, status)
	if err != nil {
		return mapErr("storage.UpdatePlanItemStatus", err)
	}
	if tag.RowsAffected() == 0 {
		var cur string
		if err := s.pool.QueryRow(ctx, `SELECT status FROM plan_queue WHERE id=$1`, id).Scan(&cur); err != nil {
			return mapErr("storage.UpdatePlanItemStatus", err)
		}
		return fmt.Errorf("storage.UpdatePlanItemStatus: %w", ErrNotPending)
	}
	return nil
}

// -------------------------------------------------------------------- scoreboard

// maxScoreRows bounds ListScoreRows so a huge history cannot exhaust memory.
const maxScoreRows = 100000

// ListScoreRows returns measured campaigns (completed, with a verdict) whose
// reference time is at or after since, oldest first. Dry runs, aborted and
// errored campaigns are excluded: they are not detection measurements.
func (s *Store) ListScoreRows(ctx context.Context, since time.Time) ([]ScoreRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT inject_id, technique_id, COALESCE(t0, created_at) AS at, verdict, mttd_seconds
		FROM campaigns
		WHERE status='completed' AND verdict IS NOT NULL AND COALESCE(t0, created_at) >= $1
		ORDER BY at, id LIMIT $2`, since, maxScoreRows)
	if err != nil {
		return nil, mapErr("storage.ListScoreRows", err)
	}
	defer rows.Close()
	out := []ScoreRow{}
	for rows.Next() {
		var r ScoreRow
		if err := rows.Scan(&r.InjectID, &r.TechniqueID, &r.At, &r.Verdict, &r.MTTDSeconds); err != nil {
			return nil, mapErr("storage.ListScoreRows", err)
		}
		out = append(out, r)
	}
	return out, mapErr("storage.ListScoreRows", rows.Err())
}

// CountOpenGapsByType returns the number of unresolved gaps per gap type.
// Types with no open gaps are absent from the map.
func (s *Store) CountOpenGapsByType(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT gap_type, count(*) FROM gaps WHERE NOT resolved GROUP BY gap_type`)
	if err != nil {
		return nil, mapErr("storage.CountOpenGapsByType", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, mapErr("storage.CountOpenGapsByType", err)
		}
		out[k] = n
	}
	return out, mapErr("storage.CountOpenGapsByType", rows.Err())
}

// -------------------------------------------------------------------- users

// InsertUser stores u and fills ID and CreatedAt. Returns ErrDuplicate if the
// username is taken.
func (s *Store) InsertUser(ctx context.Context, u *User) error {
	if u.Role == "" {
		u.Role = "operator"
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (username, password_hash, role) VALUES ($1,$2,$3)
		RETURNING id, created_at`, u.Username, u.PasswordHash, u.Role,
	).Scan(&u.ID, &u.CreatedAt)
	return mapErr("storage.InsertUser", err)
}

// GetUserByUsername returns the user or ErrNotFound.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `SELECT id, username, password_hash, role, created_at
		FROM users WHERE username=$1`, username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if err != nil {
		return nil, mapErr("storage.GetUserByUsername", err)
	}
	return &u, nil
}

// UpdateUserPasswordHash replaces a user's bcrypt hash (credential rotation).
func (s *Store) UpdateUserPasswordHash(ctx context.Context, id uuid.UUID, passwordHash string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, id, passwordHash)
	if err != nil {
		return mapErr("storage.UpdateUserPasswordHash", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.UpdateUserPasswordHash: %w", ErrNotFound)
	}
	return nil
}

// CountUsers returns the number of users (0 means first run).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, mapErr("storage.CountUsers", err)
}

// ---------------------------------------------------------------- approvals

const approvalCols = `id, entity_type, entity_id, requested_by, requested_at, status,
	decided_by, decided_at, reason, expires_at`

func scanApproval(r pgx.Row) (*Approval, error) {
	var a Approval
	err := r.Scan(&a.ID, &a.EntityType, &a.EntityID, &a.RequestedBy, &a.RequestedAt, &a.Status,
		&a.DecidedBy, &a.DecidedAt, &a.Reason, &a.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// InsertApproval stores a pending approval and fills ID, RequestedAt, Status.
func (s *Store) InsertApproval(ctx context.Context, a *Approval) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO approvals (entity_type, entity_id, requested_by, expires_at)
		VALUES ($1,$2,$3,$4) RETURNING id, requested_at, status`,
		a.EntityType, a.EntityID, a.RequestedBy, a.ExpiresAt,
	).Scan(&a.ID, &a.RequestedAt, &a.Status)
	return mapErr("storage.InsertApproval", err)
}

// GetApproval returns the approval or ErrNotFound.
func (s *Store) GetApproval(ctx context.Context, id uuid.UUID) (*Approval, error) {
	a, err := scanApproval(s.pool.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id=$1`, id))
	return a, mapErr("storage.GetApproval", err)
}

// ListPendingApprovals returns approvals that are pending and not yet expired,
// oldest first.
func (s *Store) ListPendingApprovals(ctx context.Context) ([]Approval, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE status='pending' AND expires_at > now() ORDER BY requested_at, id`)
	if err != nil {
		return nil, mapErr("storage.ListPendingApprovals", err)
	}
	defer rows.Close()
	out := []Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, mapErr("storage.ListPendingApprovals", err)
		}
		out = append(out, *a)
	}
	return out, mapErr("storage.ListPendingApprovals", rows.Err())
}

// LatestApprovalForEntity returns the most recently requested approval for an
// entity (any status), or ErrNotFound when none was ever requested.
func (s *Store) LatestApprovalForEntity(ctx context.Context, entityType string, entityID uuid.UUID) (*Approval, error) {
	a, err := scanApproval(s.pool.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE entity_type=$1 AND entity_id=$2 ORDER BY requested_at DESC, id LIMIT 1`, entityType, entityID))
	return a, mapErr("storage.LatestApprovalForEntity", err)
}

// ListExpiredPendingApprovals returns approvals still marked pending whose
// expires_at has passed, so a janitor can mark them expired.
func (s *Store) ListExpiredPendingApprovals(ctx context.Context) ([]Approval, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE status='pending' AND expires_at <= now() ORDER BY requested_at, id`)
	if err != nil {
		return nil, mapErr("storage.ListExpiredPendingApprovals", err)
	}
	defer rows.Close()
	out := []Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, mapErr("storage.ListExpiredPendingApprovals", err)
		}
		out = append(out, *a)
	}
	return out, mapErr("storage.ListExpiredPendingApprovals", rows.Err())
}

// UpdateApprovalStatus records a decision. The transition is atomic and only
// succeeds from 'pending': an approve/reject of an already-decided or expired
// approval returns ErrNotPending, so a decision can never be overwritten or
// granted after expiry. Setting status "expired" skips the expiry check.
func (s *Store) UpdateApprovalStatus(ctx context.Context, id uuid.UUID, status, decidedBy string, reason *string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE approvals SET status=$2, decided_by=$3, reason=$4, decided_at=now()
		WHERE id=$1 AND status='pending' AND ($2 = 'expired' OR expires_at > now())`,
		id, status, decidedBy, reason)
	if err != nil {
		return mapErr("storage.UpdateApprovalStatus", err)
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.GetApproval(ctx, id); gerr != nil {
			return gerr
		}
		return fmt.Errorf("storage.UpdateApprovalStatus: %w", ErrNotPending)
	}
	return nil
}

// ---------------------------------------------------------------- audit log

const auditCols = `seq, event_id, prev_hash, event_hash, entity_type, entity_id, action, actor, payload, created_at`

func scanAudit(r pgx.Row) (*auditlog.Entry, error) {
	var e auditlog.Entry
	if err := r.Scan(&e.Seq, &e.EventID, &e.PrevHash, &e.EventHash, &e.EntityType,
		&e.EntityID, &e.Action, &e.Actor, &e.Payload, &e.CreatedAt); err != nil {
		return nil, err
	}
	return &e, nil
}

// auditLockKey is the advisory-lock id serializing audit appends across
// processes ("CYCLAUDT").
const auditLockKey int64 = 0x4359434c41554454

// InsertAuditEntry appends e to the hash chain inside a transaction holding an
// advisory lock. It returns ErrChainConflict if e.PrevHash is not the current
// head hash (GENESIS when empty), so concurrent writers on several instances
// can never fork the chain.
func (s *Store) InsertAuditEntry(ctx context.Context, e *auditlog.Entry) (*auditlog.Entry, error) {
	const op = "storage.InsertAuditEntry"
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, mapErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLockKey); err != nil {
		return nil, mapErr(op, err)
	}
	head := auditlog.GenesisHash
	err = tx.QueryRow(ctx, `SELECT event_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&head)
	if err != nil && err != pgx.ErrNoRows {
		return nil, mapErr(op, err)
	}
	if e.PrevHash != head {
		return nil, fmt.Errorf("%s: %w", op, ErrChainConflict)
	}
	payload := e.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	stored, err := scanAudit(tx.QueryRow(ctx, `
		INSERT INTO audit_log (event_id, prev_hash, event_hash, entity_type, entity_id, action, actor, payload, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+auditCols,
		e.EventID, e.PrevHash, e.EventHash, e.EntityType, e.EntityID, e.Action, e.Actor, payload, e.CreatedAt))
	if err != nil {
		return nil, mapErr(op, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, mapErr(op, err)
	}
	return stored, nil
}

// GetLastAuditEntry returns the head of the chain, or (nil, nil) when empty.
func (s *Store) GetLastAuditEntry(ctx context.Context) (*auditlog.Entry, error) {
	e, err := scanAudit(s.pool.QueryRow(ctx, `SELECT `+auditCols+` FROM audit_log ORDER BY seq DESC LIMIT 1`))
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return e, mapErr("storage.GetLastAuditEntry", err)
}

// ListAuditEntries returns entries newest-first, optionally filtered.
func (s *Store) ListAuditEntries(ctx context.Context, entityType, entityID string, limit int) ([]auditlog.Entry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+auditCols+` FROM audit_log
		WHERE ($1 = '' OR entity_type = $1) AND ($2 = '' OR entity_id = $2)
		ORDER BY seq DESC LIMIT $3`, entityType, entityID, limit)
	if err != nil {
		return nil, mapErr("storage.ListAuditEntries", err)
	}
	return collectAudit(rows, "storage.ListAuditEntries")
}

func collectAudit(rows pgx.Rows, op string) ([]auditlog.Entry, error) {
	defer rows.Close()
	out := []auditlog.Entry{}
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, mapErr(op, err)
		}
		out = append(out, *e)
	}
	return out, mapErr(op, rows.Err())
}

// The three methods below make *Store satisfy auditlog.Store.

// LastEntry implements auditlog.Store.
func (s *Store) LastEntry(ctx context.Context) (*auditlog.Entry, error) {
	return s.GetLastAuditEntry(ctx)
}

// Append implements auditlog.Store.
func (s *Store) Append(ctx context.Context, e *auditlog.Entry) (*auditlog.Entry, error) {
	return s.InsertAuditEntry(ctx, e)
}

// Range implements auditlog.Store: entries with fromSeq<=seq<=toSeq ascending.
func (s *Store) Range(ctx context.Context, fromSeq, toSeq int64) ([]auditlog.Entry, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+auditCols+` FROM audit_log
		WHERE seq >= $1 AND seq <= $2 ORDER BY seq`, fromSeq, toSeq)
	if err != nil {
		return nil, mapErr("storage.Range", err)
	}
	return collectAudit(rows, "storage.Range")
}

var _ auditlog.Store = (*Store)(nil)

// ------------------------------------------------------------------ missions

const missionCols = `id, goal, target_host, mode, dry_run, planner, status, stop_reason, budget, usage, initiated_by, created_at, updated_at`

func scanMission(r pgx.Row) (*Mission, error) {
	var m Mission
	if err := r.Scan(&m.ID, &m.Goal, &m.TargetHost, &m.Mode, &m.DryRun, &m.Planner, &m.Status,
		&m.StopReason, &m.Budget, &m.Usage, &m.InitiatedBy, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}

// InsertMission stores a running mission and fills ID and timestamps.
func (s *Store) InsertMission(ctx context.Context, m *Mission) error {
	if m.Usage == nil {
		m.Usage = map[string]any{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO missions (goal, target_host, mode, dry_run, planner, status, budget, usage, initiated_by)
		VALUES ($1,$2,$3,$4,$5,'running',$6,$7,$8) RETURNING id, status, created_at, updated_at`,
		m.Goal, m.TargetHost, m.Mode, m.DryRun, m.Planner, m.Budget, m.Usage, m.InitiatedBy,
	).Scan(&m.ID, &m.Status, &m.CreatedAt, &m.UpdatedAt)
	return mapErr("storage.InsertMission", err)
}

// GetMission returns one mission.
func (s *Store) GetMission(ctx context.Context, id uuid.UUID) (*Mission, error) {
	m, err := scanMission(s.pool.QueryRow(ctx, `SELECT `+missionCols+` FROM missions WHERE id=$1`, id))
	if err != nil {
		return nil, mapErr("storage.GetMission", err)
	}
	return m, nil
}

// ListMissions returns the newest missions first (limit capped at 200).
func (s *Store) ListMissions(ctx context.Context, limit int) ([]Mission, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT `+missionCols+` FROM missions ORDER BY created_at DESC, id LIMIT $1`, limit)
	if err != nil {
		return nil, mapErr("storage.ListMissions", err)
	}
	defer rows.Close()
	out := []Mission{}
	for rows.Next() {
		m, err := scanMission(rows)
		if err != nil {
			return nil, mapErr("storage.ListMissions", err)
		}
		out = append(out, *m)
	}
	return out, mapErr("storage.ListMissions", rows.Err())
}

// UpdateMissionUsage stores the running usage counters of a running mission.
func (s *Store) UpdateMissionUsage(ctx context.Context, id uuid.UUID, usage map[string]any) error {
	_, err := s.pool.Exec(ctx, `UPDATE missions SET usage=$2, updated_at=now() WHERE id=$1 AND status='running'`, id, usage)
	return mapErr("storage.UpdateMissionUsage", err)
}

// FinishMission moves a running mission to a terminal status. It returns
// ErrNotPending if the mission was already finished (e.g. aborted by a human).
func (s *Store) FinishMission(ctx context.Context, id uuid.UUID, status, reason string, usage map[string]any) error {
	tag, err := s.pool.Exec(ctx, `UPDATE missions SET status=$2, stop_reason=$3, usage=$4, updated_at=now()
		WHERE id=$1 AND status='running'`, id, status, reason, usage)
	if err != nil {
		return mapErr("storage.FinishMission", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetMission(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("storage.FinishMission: %w", ErrNotPending)
	}
	return nil
}

// InsertMissionStep records one decision.
func (s *Store) InsertMissionStep(ctx context.Context, st *MissionStep) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO mission_steps (mission_id, seq, action, inject_id, rationale, campaign_id, outcome)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		st.MissionID, st.Seq, st.Action, st.InjectID, st.Rationale, st.CampaignID, st.Outcome,
	).Scan(&st.ID, &st.CreatedAt)
	return mapErr("storage.InsertMissionStep", err)
}

// UpdateMissionStepOutcome sets the outcome text of a step.
func (s *Store) UpdateMissionStepOutcome(ctx context.Context, id uuid.UUID, outcome string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mission_steps SET outcome=$2 WHERE id=$1`, id, outcome)
	return mapErr("storage.UpdateMissionStepOutcome", err)
}

// ListMissionSteps returns a mission's steps in order.
func (s *Store) ListMissionSteps(ctx context.Context, missionID uuid.UUID) ([]MissionStep, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, mission_id, seq, action, inject_id, rationale, campaign_id, outcome, created_at
		FROM mission_steps WHERE mission_id=$1 ORDER BY seq`, missionID)
	if err != nil {
		return nil, mapErr("storage.ListMissionSteps", err)
	}
	defer rows.Close()
	out := []MissionStep{}
	for rows.Next() {
		var st MissionStep
		if err := rows.Scan(&st.ID, &st.MissionID, &st.Seq, &st.Action, &st.InjectID, &st.Rationale,
			&st.CampaignID, &st.Outcome, &st.CreatedAt); err != nil {
			return nil, mapErr("storage.ListMissionSteps", err)
		}
		out = append(out, st)
	}
	return out, mapErr("storage.ListMissionSteps", rows.Err())
}

// ListRunningMissions is used at startup to fail missions orphaned by a crash.
func (s *Store) ListRunningMissions(ctx context.Context) ([]Mission, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+missionCols+` FROM missions WHERE status='running'`)
	if err != nil {
		return nil, mapErr("storage.ListRunningMissions", err)
	}
	defer rows.Close()
	out := []Mission{}
	for rows.Next() {
		m, err := scanMission(rows)
		if err != nil {
			return nil, mapErr("storage.ListRunningMissions", err)
		}
		out = append(out, *m)
	}
	return out, mapErr("storage.ListRunningMissions", rows.Err())
}

// ------------------------------------------------------------ catalog injects

// InsertCatalogInject stores a new (unapproved) custom inject. A duplicate id
// is reported as ErrNotPending-free generic error from the primary key.
func (s *Store) InsertCatalogInject(ctx context.Context, c *CatalogInject) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO catalog_injects (id, spec, created_by) VALUES ($1,$2,$3)
		RETURNING approved, created_at`, c.ID, c.Spec, c.CreatedBy).Scan(&c.Approved, &c.CreatedAt)
	return mapErr("storage.InsertCatalogInject", err)
}

// ListCatalogInjects returns every custom inject, oldest first.
func (s *Store) ListCatalogInjects(ctx context.Context) ([]CatalogInject, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, spec, created_by, approved_by, approved, created_at FROM catalog_injects ORDER BY created_at, id`)
	if err != nil {
		return nil, mapErr("storage.ListCatalogInjects", err)
	}
	defer rows.Close()
	out := []CatalogInject{}
	for rows.Next() {
		var c CatalogInject
		if err := rows.Scan(&c.ID, &c.Spec, &c.CreatedBy, &c.ApprovedBy, &c.Approved, &c.CreatedAt); err != nil {
			return nil, mapErr("storage.ListCatalogInjects", err)
		}
		out = append(out, c)
	}
	return out, mapErr("storage.ListCatalogInjects", rows.Err())
}

// SetCatalogInjectApproval approves (by someone other than the creator, enforced
// by a CHECK) or revokes a custom inject.
func (s *Store) SetCatalogInjectApproval(ctx context.Context, id string, approved bool, by string) error {
	var approver *string
	if approved {
		approver = &by
	}
	tag, err := s.pool.Exec(ctx, `UPDATE catalog_injects SET approved=$2, approved_by=$3 WHERE id=$1`, id, approved, approver)
	if err != nil {
		return mapErr("storage.SetCatalogInjectApproval", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.SetCatalogInjectApproval: %w", ErrNotFound)
	}
	return nil
}

// DeleteCatalogInject removes a custom inject.
func (s *Store) DeleteCatalogInject(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM catalog_injects WHERE id=$1`, id)
	if err != nil {
		return mapErr("storage.DeleteCatalogInject", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("storage.DeleteCatalogInject: %w", ErrNotFound)
	}
	return nil
}
