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

// Asset is a host the coverage frontier tracks (mirrors the canary scope and,
// later, the ThreatOps endpoint inventory).
type Asset struct {
	ID        uuid.UUID
	Name      string
	Platform  string
	Source    string // scope|openaev
	LastSeen  time.Time
	CreatedAt time.Time
}

// CoverageCell is the tested state of one (asset, technique, data source).
// "stale" is never stored: it is derived from NextDue when read.
type CoverageCell struct {
	ID             uuid.UUID
	AssetID        uuid.UUID
	AssetName      string // filled on reads (join)
	TechniqueID    string
	DataSource     string
	State          string // untested|tested_detected|tested_gap|fixed
	LastVerdict    *string
	LastCampaignID *uuid.UUID
	LastTested     *time.Time
	NextDue        *time.Time
	Attempts       int
	UpdatedAt      time.Time
}

// Intent is one decision of a mission ("run InjectID on TargetHost"), tracked
// from admission to outcome.
type Intent struct {
	ID          uuid.UUID
	MissionID   uuid.UUID
	Seq         int
	InjectID    string
	TechniqueID string
	TargetHost  string
	Priority    int // 1 (low) .. 10 (high)
	Rationale   string
	Status      string // queued|claimed|done|failed|cancelled
	CampaignID  *uuid.UUID
	Outcome     *string
	ClaimedBy   *string
	ClaimedAt   *time.Time
	FinishedAt  *time.Time
	CreatedAt   time.Time
}

// Retest re-measures a gap after the Sigma rule written for it was promoted.
type Retest struct {
	ID                 uuid.UUID
	SigmaRuleID        uuid.UUID
	GapID              uuid.UUID
	BaselineCampaignID uuid.UUID
	InjectID           string
	TechniqueID        string
	TargetHost         string
	Mode               string
	Status             string // pending|running|fixed|still_gap|inconclusive|cancelled|error
	LastResult         *string
	Attempts           int
	NotBefore          time.Time
	CampaignID         *uuid.UUID
	Note               string
	CreatedAt          time.Time
	StartedAt          *time.Time
	FinishedAt         *time.Time
}

// RetestCandidate is an unresolved gap whose rule was promoted and which has no retest yet.
type RetestCandidate struct {
	GapID, RuleID, BaselineCampaignID uuid.UUID
	InjectID, TechniqueID, Host, Mode string
	PromotedAt                        time.Time
}

// LLMUsage is one planner LLM call. It never stores prompts or keys.
type LLMUsage struct {
	ID        uuid.UUID
	MissionID *uuid.UUID
	Profile   string
	Model     string
	TokensIn  int
	TokensOut int
	CostUSD   float64
	OK        bool
	CreatedAt time.Time
}

// LLMUsageSummary aggregates planner spend since a point in time.
type LLMUsageSummary struct {
	Calls     int
	TokensIn  int
	TokensOut int
	CostUSD   float64
}

// Lesson is an auditable, deterministic fact learned from a finished mission.
// Text and evidence are computed by CyclOps from verdicts and gap types, never
// copied from raw SIEM/OpenAEV output.
type Lesson struct {
	ID           uuid.UUID
	Host         string
	TechniqueID  string
	InjectID     string
	Kind         string
	Text         string
	Confidence   int
	Observations int
	SourceType   string
	SourceID     *uuid.UUID
	Evidence     map[string]any
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// RetestMetrics summarizes the retest loop.
type RetestMetrics struct {
	Pending, Running, Fixed, StillGap, Inconclusive int
	MeanSecondsToClose                              *float64 // gap created -> retest fixed
	Regressions                                     int      // fixed, then a later real run was partial/miss again
}
