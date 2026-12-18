// Package approval is the human approval gate in front of sensitive actions.
//
// Rules enforced here (each covered by tests):
//
//   - Only the roles reviewer and admin may decide.
//   - Separation of duties: whoever requested an approval can never decide it.
//     There is deliberately no switch to disable this.
//   - A decision is final: it cannot be overwritten, and nothing can be
//     approved or rejected after the request expired (the storage layer makes
//     the transition atomic, so concurrent deciders cannot both win).
//   - A granted approval is short-lived: it authorizes execution only within
//     ExecuteWindow of the decision. Afterwards it is "stale" and a new
//     request is needed, so an old approval cannot be reused later.
//   - Rejections require a reason.
//   - blast_radius "high" always requires approval, even if the configured
//     policy omits it. Dry runs and measure-only mode execute nothing and so
//     never need approval.
//
// TODO(clarify): the real approval policy (per campaign, per technique or a
// weekly window; which role) is open point 6 of the plan. The defaults below
// are conservative (everything above "low" needs approval, any reviewer may
// decide) and configurable through Policy.
//
// Time note: pending/expiry checks made here use the application clock for
// friendly errors, while the authoritative atomic transition uses the database
// clock. Keep both hosts NTP-synced.
package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Approval states reported by Check.
const (
	StateNotRequested = "not_requested"
	StatePending      = "pending"
	StateApproved     = "approved"
	StateRejected     = "rejected"
	StateExpired      = "expired"
	StateStale        = "stale" // approved, but the execution window has passed
)

// Entity types that can be gated.
const (
	EntityCampaign  = "campaign"
	EntitySigmaRule = "sigma_rule"
)

const (
	auditActorSystem = "system"
	maxReasonRunes   = 500
	defaultTTL       = 24 * time.Hour
	defaultWindow    = time.Hour
)

// Sentinel errors.
var (
	// ErrForbidden means the decider's role may not decide approvals.
	ErrForbidden = errors.New("approval: role may not decide approvals")
	// ErrSelfApproval means the decider is the requester.
	ErrSelfApproval = errors.New("approval: requester cannot decide their own request")
	// ErrReasonRequired means a rejection came without a reason.
	ErrReasonRequired = errors.New("approval: a reason is required to reject")
	// ErrExpired means the approval request expired before a decision.
	ErrExpired = errors.New("approval: request expired")
	// ErrNotGranted means execution is not authorized (see Check for the state).
	ErrNotGranted = errors.New("approval: not granted")
	// ErrNotFound means the approval does not exist.
	ErrNotFound = storage.ErrNotFound
	// ErrNotPending means the approval was already decided.
	ErrNotPending = storage.ErrNotPending
)

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	InsertApproval(ctx context.Context, a *storage.Approval) error
	GetApproval(ctx context.Context, id uuid.UUID) (*storage.Approval, error)
	ListPendingApprovals(ctx context.Context) ([]storage.Approval, error)
	ListExpiredPendingApprovals(ctx context.Context) ([]storage.Approval, error)
	LatestApprovalForEntity(ctx context.Context, entityType string, entityID uuid.UUID) (*storage.Approval, error)
	UpdateApprovalStatus(ctx context.Context, id uuid.UUID, status, decidedBy string, reason *string) error
}

// Auditor records audit entries (satisfied by *auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// Policy configures when approval is needed and how long it lasts.
type Policy struct {
	// RequireFor lists blast radii that need approval for execute-mode runs.
	// Default: medium and high. "high" is always enforced.
	RequireFor []string
	// TTL is how long a request stays decidable. Default 24h.
	TTL time.Duration
	// ExecuteWindow is how long a granted approval authorizes execution.
	// Default 1h.
	ExecuteWindow time.Duration
}

// Options tunes the Gate.
type Options struct {
	Policy Policy
	Now    func() time.Time
}

// Actor identifies who is acting, taken from the authenticated session.
type Actor struct {
	Username string
	Role     string // operator|reviewer|admin
}

// Request asks for approval of an action on an entity.
type Request struct {
	EntityType  string
	EntityID    uuid.UUID
	RequestedBy string
	// Context is free-form audit detail (inject id, target host, ...).
	Context map[string]any
}

// Gate enforces the approval rules.
type Gate struct {
	store   Store
	audit   Auditor
	require map[string]bool
	ttl     time.Duration
	window  time.Duration
	now     func() time.Time
}

// New builds a Gate, applying defaults and the "high always" floor.
func New(store Store, audit Auditor, opt Options) *Gate {
	g := &Gate{store: store, audit: audit, require: map[string]bool{}, ttl: opt.Policy.TTL,
		window: opt.Policy.ExecuteWindow, now: opt.Now}
	rf := opt.Policy.RequireFor
	if len(rf) == 0 {
		rf = []string{"medium", "high"}
	}
	for _, r := range rf {
		g.require[strings.ToLower(strings.TrimSpace(r))] = true
	}
	g.require["high"] = true // floor: never optional
	if g.ttl <= 0 {
		g.ttl = defaultTTL
	}
	if g.window <= 0 {
		g.window = defaultWindow
	}
	if g.now == nil {
		g.now = func() time.Time { return time.Now().UTC() }
	}
	return g
}

// NeedsApproval reports whether running spec needs a human decision first,
// with the reason. Dry runs and measure mode execute nothing, so they never do.
func (g *Gate) NeedsApproval(spec catalog.InjectSpec, mode string, dryRun bool) (bool, string) {
	if dryRun {
		return false, "dry run executes nothing"
	}
	if mode == "measure" {
		return false, "measure mode executes nothing"
	}
	if g.require[strings.ToLower(spec.BlastRadius)] {
		return true, fmt.Sprintf("blast radius %q requires approval", spec.BlastRadius)
	}
	return false, fmt.Sprintf("blast radius %q does not require approval", spec.BlastRadius)
}

// Request opens an approval request. It is idempotent: if a still-valid
// pending or granted approval already exists for the entity it is returned
// with created=false instead of piling up duplicates. If only the audit write
// fails, the approval is returned with the error.
func (g *Gate) Request(ctx context.Context, req Request) (a *storage.Approval, created bool, err error) {
	const op = "approval.Request"
	if req.EntityType != EntityCampaign && req.EntityType != EntitySigmaRule {
		return nil, false, fmt.Errorf("%s: unsupported entity type %q", op, req.EntityType)
	}
	if req.EntityID == uuid.Nil {
		return nil, false, fmt.Errorf("%s: entity id is required", op)
	}
	if strings.TrimSpace(req.RequestedBy) == "" {
		return nil, false, fmt.Errorf("%s: requested_by is required", op)
	}

	state, existing, err := g.Check(ctx, req.EntityType, req.EntityID)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", op, err)
	}
	if state == StatePending || state == StateApproved {
		return existing, false, nil
	}

	a = &storage.Approval{EntityType: req.EntityType, EntityID: req.EntityID,
		RequestedBy: req.RequestedBy, ExpiresAt: g.now().Add(g.ttl)}
	if err := g.store.InsertApproval(ctx, a); err != nil {
		return nil, false, fmt.Errorf("%s: store: %w", op, err)
	}
	payload := map[string]any{"entity_type": a.EntityType, "entity_id": a.EntityID.String(),
		"expires_at": a.ExpiresAt.UTC().Format(time.RFC3339)}
	for k, v := range req.Context {
		if _, taken := payload[k]; !taken {
			payload[k] = v
		}
	}
	if _, err := g.audit.Log(ctx, "approval", a.ID.String(), "approval_requested", req.RequestedBy, payload); err != nil {
		return a, true, fmt.Errorf("%s: audit: %w", op, err)
	}
	return a, true, nil
}

// Decide approves or rejects a pending approval on behalf of decider. If only
// the audit write fails, the decided approval is returned with the error.
func (g *Gate) Decide(ctx context.Context, id uuid.UUID, decider Actor, approve bool, reason string) (*storage.Approval, error) {
	const op = "approval.Decide"
	if decider.Role != "reviewer" && decider.Role != "admin" {
		return nil, fmt.Errorf("%s: %w", op, ErrForbidden)
	}
	if strings.TrimSpace(decider.Username) == "" {
		return nil, fmt.Errorf("%s: decider username is required", op)
	}
	reason = clean(reason, maxReasonRunes)
	if !approve && reason == "" {
		return nil, fmt.Errorf("%s: %w", op, ErrReasonRequired)
	}

	cur, err := g.store.GetApproval(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if sameUser(cur.RequestedBy, decider.Username) {
		return nil, fmt.Errorf("%s: %w", op, ErrSelfApproval)
	}
	if cur.Status != "pending" {
		return nil, fmt.Errorf("%s: %w", op, ErrNotPending)
	}
	if !g.now().Before(cur.ExpiresAt) {
		return nil, fmt.Errorf("%s: %w", op, ErrExpired)
	}

	status, action := "rejected", "approval_rejected"
	if approve {
		status, action = "approved", "approval_approved"
	}
	var rp *string
	if reason != "" {
		rp = &reason
	}
	if err := g.store.UpdateApprovalStatus(ctx, id, status, decider.Username, rp); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	decided, err := g.store.GetApproval(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%s: reload: %w", op, err)
	}
	if _, err := g.audit.Log(ctx, "approval", id.String(), action, decider.Username,
		map[string]any{"entity_type": cur.EntityType, "entity_id": cur.EntityID.String(),
			"requested_by": cur.RequestedBy, "reason": reason}); err != nil {
		return decided, fmt.Errorf("%s: audit: %w", op, err)
	}
	return decided, nil
}

// Check reports the authorization state of an entity and the approval behind
// it (nil when never requested). Only StateApproved authorizes execution.
func (g *Gate) Check(ctx context.Context, entityType string, entityID uuid.UUID) (string, *storage.Approval, error) {
	a, err := g.store.LatestApprovalForEntity(ctx, entityType, entityID)
	if errors.Is(err, storage.ErrNotFound) {
		return StateNotRequested, nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("approval.Check: %w", err)
	}
	now := g.now()
	switch a.Status {
	case "pending":
		if !now.Before(a.ExpiresAt) {
			return StateExpired, a, nil
		}
		return StatePending, a, nil
	case "approved":
		if a.DecidedAt == nil || !now.Before(a.DecidedAt.Add(g.window)) {
			return StateStale, a, nil
		}
		return StateApproved, a, nil
	case "rejected":
		return StateRejected, a, nil
	default:
		return StateExpired, a, nil
	}
}

// Authorize returns nil only when the entity has a granted, unexpired approval
// whose execution window is still open; otherwise it wraps ErrNotGranted with
// the state, so callers cannot accidentally proceed.
func (g *Gate) Authorize(ctx context.Context, entityType string, entityID uuid.UUID) error {
	state, _, err := g.Check(ctx, entityType, entityID)
	if err != nil {
		return err
	}
	if state != StateApproved {
		return fmt.Errorf("approval.Authorize: %w: state %s", ErrNotGranted, state)
	}
	return nil
}

// ListPending returns decidable approvals (pending and not expired).
func (g *Gate) ListPending(ctx context.Context) ([]storage.Approval, error) {
	l, err := g.store.ListPendingApprovals(ctx)
	if err != nil {
		return nil, fmt.Errorf("approval.ListPending: %w", err)
	}
	return l, nil
}

// ExpireStale marks pending-but-expired approvals as expired and audits each.
// It is safe to run repeatedly and from several instances.
func (g *Gate) ExpireStale(ctx context.Context) (int, error) {
	const op = "approval.ExpireStale"
	list, err := g.store.ListExpiredPendingApprovals(ctx)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	n := 0
	for _, a := range list {
		if err := g.store.UpdateApprovalStatus(ctx, a.ID, "expired", auditActorSystem, nil); err != nil {
			if errors.Is(err, storage.ErrNotPending) {
				continue // another instance got there first
			}
			return n, fmt.Errorf("%s: %w", op, err)
		}
		n++
		if _, err := g.audit.Log(ctx, "approval", a.ID.String(), "approval_expired", auditActorSystem,
			map[string]any{"entity_type": a.EntityType, "entity_id": a.EntityID.String(),
				"requested_by": a.RequestedBy}); err != nil {
			return n, fmt.Errorf("%s: audit: %w", op, err)
		}
	}
	return n, nil
}

func sameUser(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

// Compile-time checks that the production types satisfy the ports.
var (
	_ Store   = (*storage.Store)(nil)
	_ Auditor = (*auditlog.Logger)(nil)
)
