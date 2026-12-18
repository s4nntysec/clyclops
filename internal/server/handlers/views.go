package handlers

import (
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/scoreboard"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Views give the API a stable snake_case contract independent of the storage
// structs and keep internal fields (password hashes, raw SIEM queries) out.

type campaignView struct {
	ID           uuid.UUID  `json:"id"`
	TechniqueID  string     `json:"technique_id"`
	InjectID     string     `json:"inject_id"`
	TargetHost   string     `json:"target_host"`
	TargetUser   *string    `json:"target_user"`
	Status       string     `json:"status"`
	Mode         string     `json:"mode"`
	InitiatedBy  string     `json:"initiated_by"`
	AuthorizedBy *string    `json:"authorized_by"`
	T0           *time.Time `json:"t0"`
	TExpectedEnd *time.Time `json:"t_expected_end"`
	Verdict      *string    `json:"verdict"`
	MTTDSeconds  *int       `json:"mttd_seconds"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func toCampaign(c *storage.Campaign) campaignView {
	return campaignView{c.ID, c.TechniqueID, c.InjectID, c.TargetHost, c.TargetUser, c.Status, c.Mode, c.InitiatedBy,
		c.AuthorizedBy, c.T0, c.TExpectedEnd, c.Verdict, c.MTTDSeconds, c.CreatedAt, c.UpdatedAt}
}

type verdictView struct {
	ID          uuid.UUID `json:"id"`
	Verdict     string    `json:"verdict"`
	MTTDSeconds *int      `json:"mttd_seconds"`
	EventsFound int       `json:"events_found"`
	TargetHost  string    `json:"target_host"`
	T0          time.Time `json:"t0"`
	TQueried    time.Time `json:"t_queried"`
}

func toVerdict(v *storage.Verdict) *verdictView {
	if v == nil {
		return nil
	}
	return &verdictView{v.ID, v.Verdict, v.MTTDSeconds, len(v.EventsFound), v.TargetHost, v.T0, v.TQueried}
}

type gapView struct {
	ID          uuid.UUID  `json:"id"`
	TechniqueID string     `json:"technique_id"`
	GapType     string     `json:"gap_type"`
	Description string     `json:"description"`
	SigmaRuleID *uuid.UUID `json:"sigma_rule_id"`
	Resolved    bool       `json:"resolved"`
	CreatedAt   time.Time  `json:"created_at"`
}

func toGap(g storage.Gap) gapView {
	return gapView{g.ID, g.TechniqueID, g.GapType, g.Description, g.SigmaRuleID, g.Resolved, g.CreatedAt}
}

type sigmaView struct {
	ID          uuid.UUID `json:"id"`
	TechniqueID string    `json:"technique_id"`
	Title       string    `json:"title"`
	Status      string    `json:"status"`
	GeneratedBy string    `json:"generated_by"`
	ReviewedBy  *string   `json:"reviewed_by"`
	PromotedBy  *string   `json:"promoted_by"`
	PRURL       *string   `json:"pr_url"`
	SigmaYAML   string    `json:"sigma_yaml,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toSigma(r *storage.SigmaRule, withYAML bool) sigmaView {
	v := sigmaView{ID: r.ID, TechniqueID: r.TechniqueID, Title: r.Title, Status: r.Status, GeneratedBy: r.GeneratedBy,
		ReviewedBy: r.ReviewedBy, PromotedBy: r.PromotedBy, PRURL: r.PRURL, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if withYAML {
		v.SigmaYAML = r.SigmaYAML
	}
	return v
}

type approvalView struct {
	ID          uuid.UUID  `json:"id"`
	EntityType  string     `json:"entity_type"`
	EntityID    uuid.UUID  `json:"entity_id"`
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	Status      string     `json:"status"`
	DecidedBy   *string    `json:"decided_by"`
	DecidedAt   *time.Time `json:"decided_at"`
	Reason      *string    `json:"reason"`
	ExpiresAt   time.Time  `json:"expires_at"`
}

func toApproval(a *storage.Approval) *approvalView {
	if a == nil {
		return nil
	}
	return &approvalView{a.ID, a.EntityType, a.EntityID, a.RequestedBy, a.RequestedAt, a.Status, a.DecidedBy, a.DecidedAt, a.Reason, a.ExpiresAt}
}

type injectView struct {
	ID                     string   `json:"id"`
	TechniqueID            string   `json:"technique_id"`
	TechniqueName          string   `json:"technique_name"`
	Tactic                 string   `json:"tactic"`
	Description            string   `json:"description"`
	DataSources            []string `json:"data_sources"`
	ExpectedEventIDs       []string `json:"expected_event_ids"`
	DetectionWindowSeconds int      `json:"detection_window_seconds"`
	BlastRadius            string   `json:"blast_radius"`
	Approved               bool     `json:"approved"`
	CostEstimate           string   `json:"cost_estimate"`
	Source                 string   `json:"source"`
	CreatedBy              string   `json:"created_by,omitempty"`
	ApprovedBy             string   `json:"approved_by,omitempty"`
	// Executable: a ThreatOps contract is mapped (the contract id itself is not exposed).
	Executable bool   `json:"executable"`
	Platform   string `json:"platform"`
}

func toInject(s catalog.InjectSpec) injectView {
	return injectView{s.ID, s.TechniqueID, s.TechniqueName, s.Tactic, s.Description, nz(s.DataSources), nz(s.ExpectedEventIDs),
		s.DetectionWindowSeconds, s.BlastRadius, s.Approved, s.CostEstimate, s.Source, s.CreatedBy, s.ApprovedBy, s.InjectorContractID != "", s.Platform}
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type auditView struct {
	Seq        int64          `json:"seq"`
	EventID    uuid.UUID      `json:"event_id"`
	EntityType string         `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	Action     string         `json:"action"`
	Actor      string         `json:"actor"`
	Payload    map[string]any `json:"payload"`
	EventHash  string         `json:"event_hash"`
	CreatedAt  time.Time      `json:"created_at"`
}

func toAudit(e auditlog.Entry) auditView {
	return auditView{e.Seq, e.EventID, e.EntityType, e.EntityID, e.Action, e.Actor, e.Payload, e.EventHash, e.CreatedAt}
}

type summaryView struct {
	Days            int            `json:"days"`
	Since           time.Time      `json:"since"`
	Until           time.Time      `json:"until"`
	Campaigns       int            `json:"campaigns"`
	Detected        int            `json:"detected"`
	Partial         int            `json:"partial"`
	Miss            int            `json:"miss"`
	Inconclusive    int            `json:"inconclusive"`
	Conclusive      int            `json:"conclusive"`
	HasData         bool           `json:"has_data"` // false: rates are null, render "no data", never 0%
	DetectionRate   *float64       `json:"detection_rate"`
	PartialRate     *float64       `json:"partial_rate"`
	MTTDP50Seconds  *int           `json:"mttd_p50_seconds"`
	MTTDP95Seconds  *int           `json:"mttd_p95_seconds"`
	CampaignsLast7d int            `json:"campaigns_last_7d"`
	OpenGaps        map[string]int `json:"open_gaps"`
}

func toSummary(s *scoreboard.Summary) summaryView {
	return summaryView{s.Days, s.Since, s.Until, s.Campaigns, s.Detected, s.Partial, s.Miss, s.Inconclusive, s.Conclusive,
		s.Conclusive > 0, s.DetectionRate, s.PartialRate, s.MTTDP50Seconds, s.MTTDP95Seconds, s.CampaignsLast7d, s.OpenGaps}
}

type tacticView struct {
	Tactic             string   `json:"tactic"`
	TechniquesTotal    int      `json:"techniques_total"`
	TechniquesTested   int      `json:"techniques_tested"`
	TechniquesDetected int      `json:"techniques_detected"`
	Detected           int      `json:"detected"`
	Partial            int      `json:"partial"`
	Miss               int      `json:"miss"`
	Inconclusive       int      `json:"inconclusive"`
	DetectionRate      *float64 `json:"detection_rate"`
}

type trendView struct {
	Start   time.Time `json:"start"`
	Value   *float64  `json:"value"`
	Samples int       `json:"samples"`
}
