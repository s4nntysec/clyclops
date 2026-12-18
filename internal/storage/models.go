package storage

import (
	"time"

	"github.com/google/uuid"
)

// Campaign is one execution of an inject against a canary host.
type Campaign struct {
	ID           uuid.UUID
	TechniqueID  string
	InjectID     string
	TargetHost   string
	TargetUser   *string
	Status       string // planned|running|completed|aborted|error
	Mode         string // measure|execute
	InitiatedBy  string
	AuthorizedBy *string
	T0           *time.Time
	TExpectedEnd *time.Time
	Verdict      *string // detected|partial|miss|inconclusive
	MTTDSeconds  *int
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Metadata     map[string]any
}

// CampaignUpdate carries optional fields applied by UpdateCampaignStatus.
// Nil fields leave the stored value unchanged.
type CampaignUpdate struct {
	AuthorizedBy *string
	T0           *time.Time
	TExpectedEnd *time.Time
	Verdict      *string
	MTTDSeconds  *int
}

// Verdict is the correlated SIEM outcome of a campaign.
type Verdict struct {
	ID             uuid.UUID
	CampaignID     uuid.UUID
	TechniqueID    string
	InjectID       string
	TargetHost     string
	T0             time.Time
	TQueried       time.Time
	EventsFound    []any
	EventsExpected map[string]any
	Verdict        string
	MTTDSeconds    *int
	SIEMQuery      string
	CreatedAt      time.Time
}

// SigmaRule is a candidate detection rule awaiting human review.
type SigmaRule struct {
	ID          uuid.UUID
	TechniqueID string
	Title       string
	Status      string // draft|pending_review|approved|promoted|rejected
	SigmaYAML   string
	GeneratedBy string
	ReviewedBy  *string
	PromotedBy  *string
	PRURL       *string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// SigmaRuleUpdate carries optional fields applied by UpdateSigmaRuleStatus.
type SigmaRuleUpdate struct {
	ReviewedBy *string
	PromotedBy *string
	PRURL      *string
}

// Gap is a detection weakness found by a campaign.
type Gap struct {
	ID          uuid.UUID
	CampaignID  uuid.UUID
	VerdictID   uuid.UUID
	TechniqueID string
	GapType     string // telemetry_gap|rule_gap|rule_silent|tuning_gap
	Description string
	SigmaRuleID *uuid.UUID
	Resolved    bool
	CreatedAt   time.Time
}

// User is a UI operator.
type User struct {
	ID           uuid.UUID
	Username     string
	PasswordHash string
	Role         string // operator|reviewer|admin
	CreatedAt    time.Time
}

// Approval is a human decision gate on a sensitive action.
type Approval struct {
	ID          uuid.UUID
	EntityType  string
	EntityID    uuid.UUID
	RequestedBy string
	RequestedAt time.Time
	Status      string // pending|approved|rejected|expired
	DecidedBy   *string
	DecidedAt   *time.Time
	Reason      *string
	ExpiresAt   time.Time
}

// InjectStat summarizes the campaign history of one inject, for planning.
type InjectStat struct {
	InjectID    string
	Active      int        // campaigns currently planned or running
	LastRun     *time.Time // latest completed campaign that produced a verdict
	LastVerdict *string    // verdict of that campaign
	OpenGaps    int        // unresolved gaps from this inject's campaigns
}

// PlanItem is a manually enqueued campaign suggestion.
type PlanItem struct {
	ID          uuid.UUID
	InjectID    string
	Priority    int // 1 (low) .. 10 (high)
	Reason      string
	RequestedBy string
	Status      string // pending|consumed|cancelled
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// ScoreRow is one measured campaign, the raw input for scoreboard metrics.
type ScoreRow struct {
	InjectID    string
	TechniqueID string
	At          time.Time // t0, or created_at when t0 is unset
	Verdict     string
	MTTDSeconds *int
}

// Mission is an autonomous goal-driven run: the agent chains campaigns inside
// a budget. Budget and Usage are JSON documents owned by the agent package.
type Mission struct {
	ID          uuid.UUID
	Goal        string
	TargetHost  string
	Mode        string // measure|execute
	DryRun      bool
	Planner     string
	Status      string // running|completed|exhausted|aborted|error
	StopReason  *string
	Budget      map[string]any
	Usage       map[string]any
	InitiatedBy string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// MissionStep is one decision of the agent and, for "run", its campaign.
type MissionStep struct {
	ID         uuid.UUID
	MissionID  uuid.UUID
	Seq        int
	Action     string // run|stop
	InjectID   *string
	Rationale  string
	CampaignID *uuid.UUID
	Outcome    *string
	CreatedAt  time.Time
}

// CatalogInject is a user-created inject definition persisted as JSON.
type CatalogInject struct {
	ID         string
	Spec       map[string]any
	CreatedBy  string
	ApprovedBy *string
	Approved   bool
	CreatedAt  time.Time
}
