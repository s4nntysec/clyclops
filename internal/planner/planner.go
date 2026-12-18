// Package planner decides which campaigns are worth running next.
//
// The planner only SUGGESTS. It never starts a campaign, never picks a target
// host (scope is a human decision enforced downstream) and never contacts
// OpenAEV or the SIEM; it reads the catalog and campaign history.
//
// Automatic suggestions cover only APPROVED injects and exclude blast_radius
// "high" (high-impact scenarios are only ever run on explicit human request).
// An inject is not suggested while one of its campaigns is already planned or
// running, nor within MinInterval of its last run.
//
// Scoring (higher runs sooner):
//
//	enqueued by a human      1000 + 10*priority
//	last verdict miss/partial  80   known weakness; re-test to track it
//	last verdict inconclusive  60   the measurement must be repeated
//	never tested               50   (the highest-value unknown; see below)
//	stale detected             40 + days overdue (capped at +30)
//	fresh detected             not suggested
//
// Known weaknesses outrank never-tested injects because they are the ones with
// open work; never-tested injects outrank stale detections because an unknown
// is a bigger blind spot than a once-proven detection. Ties break on cheaper
// cost_estimate, then inject id, so output is deterministic.
//
// Only completed campaigns that produced a verdict count as "tested": dry runs,
// aborted and errored campaigns are not evidence of coverage.
package planner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Sources of a suggestion.
const (
	SourceEnqueued     = "enqueued"
	SourceKnownWeak    = "known_weakness"
	SourceInconclusive = "inconclusive"
	SourceNeverTested  = "never_tested"
	SourceStale        = "stale"
)

// Coverage-gap reasons.
const (
	ReasonNoApprovedInject = "no_approved_inject"
	ReasonNeverTested      = "never_tested"
	ReasonLastMiss         = "last_miss"
	ReasonLastPartial      = "last_partial"
	ReasonLastInconclusive = "last_inconclusive"
	ReasonStale            = "stale"
)

const (
	auditActor      = "cyclops-planner"
	defaultFresh    = 30 * 24 * time.Hour
	defaultMinInt   = 24 * time.Hour
	maxReasonRunes  = 500
	defaultPriority = 5
)

// Sentinel errors.
var (
	// ErrUnknownInject means the inject id is not in the catalog.
	ErrUnknownInject = errors.New("planner: unknown inject")
	// ErrNotApproved means the inject exists but is not approved for execution.
	ErrNotApproved = errors.New("planner: inject is not approved")
	// ErrAlreadyQueued means a pending queue item for the inject already exists.
	ErrAlreadyQueued = errors.New("planner: inject already queued")
)

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	InjectStats(ctx context.Context) ([]storage.InjectStat, error)
	InsertPlanItem(ctx context.Context, p *storage.PlanItem) error
	ListPendingPlanItems(ctx context.Context) ([]storage.PlanItem, error)
}

// Auditor records audit entries (satisfied by *auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// Options tunes the Planner.
type Options struct {
	// Freshness is how long a "detected" result stays valid. Default 30 days.
	Freshness time.Duration
	// MinInterval is the cooldown before an inject is auto-suggested again.
	// Default 24h.
	MinInterval time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Planner computes suggestions.
type Planner struct {
	cat   *catalog.Catalog
	store Store
	audit Auditor
	opt   Options
}

// Suggestion is one proposed campaign. It carries no target host.
type Suggestion struct {
	InjectID    string
	TechniqueID string
	Tactic      string
	BlastRadius string
	Source      string
	Score       int
	Reason      string
	QueueItemID string // set when Source == enqueued
}

// CoverageGap is a technique without current, proven detection coverage.
type CoverageGap struct {
	TechniqueID   string
	TechniqueName string
	Tactic        string
	Reason        string
	LastTested    *time.Time
}

// EnqueueRequest is a human request to run an inject soon.
type EnqueueRequest struct {
	InjectID    string
	Priority    int // 1..10, 0 means default (5)
	Reason      string
	RequestedBy string
}

// New builds a Planner.
func New(cat *catalog.Catalog, store Store, audit Auditor, opt Options) *Planner {
	if opt.Freshness <= 0 {
		opt.Freshness = defaultFresh
	}
	if opt.MinInterval <= 0 {
		opt.MinInterval = defaultMinInt
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Planner{cat: cat, store: store, audit: audit, opt: opt}
}

// Plan returns up to limit suggestions, best first. limit <= 0 means 10.
func (p *Planner) Plan(ctx context.Context, limit int) ([]Suggestion, error) {
	const op = "planner.Plan"
	if limit <= 0 {
		limit = 10
	}
	stats, err := p.stats(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	queue, err := p.store.ListPendingPlanItems(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: queue: %w", op, err)
	}
	now := p.opt.Now()

	var out []Suggestion
	queued := map[string]bool{}
	for _, item := range queue {
		spec, err := p.cat.Get(item.InjectID)
		if err != nil || !spec.Approved {
			// The catalog changed after enqueueing; never suggest it.
			slog.WarnContext(ctx, "planner: dropping stale queue item", "inject_id", item.InjectID, "queue_item", item.ID)
			continue
		}
		if queued[spec.ID] {
			continue // a higher-priority item for this inject already won
		}
		queued[spec.ID] = true
		out = append(out, Suggestion{InjectID: spec.ID, TechniqueID: spec.TechniqueID, Tactic: spec.Tactic,
			BlastRadius: spec.BlastRadius, Source: SourceEnqueued, Score: 1000 + 10*item.Priority,
			Reason:      fmt.Sprintf("requested by %s (priority %d): %s", item.RequestedBy, item.Priority, item.Reason),
			QueueItemID: item.ID.String()})
	}

	for _, spec := range p.cat.ListApproved() {
		if queued[spec.ID] || spec.BlastRadius == "high" {
			continue
		}
		st := stats[spec.ID]
		if st != nil && st.Active > 0 {
			continue
		}
		if st != nil && st.LastRun != nil && now.Sub(*st.LastRun) < p.opt.MinInterval {
			continue
		}
		score, source, reason, ok := p.score(st, now)
		if !ok {
			continue
		}
		out = append(out, Suggestion{InjectID: spec.ID, TechniqueID: spec.TechniqueID, Tactic: spec.Tactic,
			BlastRadius: spec.BlastRadius, Source: source, Score: score, Reason: reason})
	}

	cost := map[string]int{"low": 0, "medium": 1, "high": 2}
	costOf := func(id string) int { s, _ := p.cat.Get(id); return cost[s.CostEstimate] }
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if ca, cb := costOf(a.InjectID), costOf(b.InjectID); ca != cb {
			return ca < cb
		}
		return a.InjectID < b.InjectID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// score classifies an approved, idle inject. ok=false means "do not suggest".
func (p *Planner) score(st *storage.InjectStat, now time.Time) (int, string, string, bool) {
	if st == nil || st.LastRun == nil {
		return 50, SourceNeverTested, "never tested: unknown detection coverage", true
	}
	age := now.Sub(*st.LastRun)
	verdict := ""
	if st.LastVerdict != nil {
		verdict = *st.LastVerdict
	}
	switch verdict {
	case "miss", "partial":
		return 80, SourceKnownWeak, fmt.Sprintf("last result %s %s ago; %d open gap(s)", verdict, humanAge(age), st.OpenGaps), true
	case "inconclusive":
		return 60, SourceInconclusive, fmt.Sprintf("last result inconclusive %s ago; measurement must be repeated", humanAge(age)), true
	case "detected":
		if age < p.opt.Freshness {
			return 0, "", "", false
		}
		over := int((age - p.opt.Freshness) / (24 * time.Hour))
		if over > 30 {
			over = 30
		}
		return 40 + over, SourceStale, fmt.Sprintf("last detected %s ago (freshness window %s)", humanAge(age), humanAge(p.opt.Freshness)), true
	}
	// A completed run with an unrecognised verdict is not trustworthy evidence.
	return 50, SourceNeverTested, "no usable previous verdict", true
}

// Gaps lists catalog techniques lacking current, proven detection coverage.
// A technique is covered when at least one APPROVED inject for it was detected
// within the freshness window.
func (p *Planner) Gaps(ctx context.Context) ([]CoverageGap, error) {
	const op = "planner.Gaps"
	stats, err := p.stats(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	now := p.opt.Now()

	type tech struct {
		name, tactic string
		injects      []catalog.InjectSpec
	}
	byTech := map[string]*tech{}
	for _, spec := range p.cat.All() {
		t := byTech[spec.TechniqueID]
		if t == nil {
			t = &tech{name: spec.TechniqueName, tactic: spec.Tactic}
			byTech[spec.TechniqueID] = t
		}
		if spec.Approved {
			t.injects = append(t.injects, spec)
		}
	}

	var out []CoverageGap
	for id, t := range byTech {
		g := CoverageGap{TechniqueID: id, TechniqueName: t.name, Tactic: t.tactic}
		if len(t.injects) == 0 {
			g.Reason = ReasonNoApprovedInject
			out = append(out, g)
			continue
		}
		covered := false
		var latest *storage.InjectStat
		for _, spec := range t.injects {
			st := stats[spec.ID]
			if st == nil || st.LastRun == nil {
				continue
			}
			if st.LastVerdict != nil && *st.LastVerdict == "detected" && now.Sub(*st.LastRun) < p.opt.Freshness {
				covered = true
				break
			}
			if latest == nil || st.LastRun.After(*latest.LastRun) {
				latest = st
			}
		}
		if covered {
			continue
		}
		if latest == nil {
			g.Reason = ReasonNeverTested
		} else {
			g.LastTested = latest.LastRun
			switch v := deref(latest.LastVerdict); v {
			case "miss":
				g.Reason = ReasonLastMiss
			case "partial":
				g.Reason = ReasonLastPartial
			case "inconclusive":
				g.Reason = ReasonLastInconclusive
			default:
				g.Reason = ReasonStale
			}
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TechniqueID < out[j].TechniqueID })
	return out, nil
}

// Enqueue records a human request to run an inject soon. It validates the
// inject but starts nothing; the item appears in Plan with top priority. If
// only the audit write fails, the stored item is returned with the error.
func (p *Planner) Enqueue(ctx context.Context, req EnqueueRequest) (*storage.PlanItem, error) {
	const op = "planner.Enqueue"
	spec, err := p.cat.Get(req.InjectID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %q", op, ErrUnknownInject, req.InjectID)
	}
	if !spec.Approved {
		return nil, fmt.Errorf("%s: %w: %q", op, ErrNotApproved, req.InjectID)
	}
	if strings.TrimSpace(req.RequestedBy) == "" {
		return nil, fmt.Errorf("%s: requested_by is required", op)
	}
	reason := clean(req.Reason, maxReasonRunes)
	if reason == "" {
		return nil, fmt.Errorf("%s: reason is required", op)
	}
	prio := req.Priority
	if prio == 0 {
		prio = defaultPriority
	}
	if prio < 1 || prio > 10 {
		return nil, fmt.Errorf("%s: priority must be 1..10, got %d", op, prio)
	}
	pending, err := p.store.ListPendingPlanItems(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: queue: %w", op, err)
	}
	for _, it := range pending {
		if it.InjectID == spec.ID {
			return nil, fmt.Errorf("%s: %w: %q", op, ErrAlreadyQueued, spec.ID)
		}
	}

	item := &storage.PlanItem{InjectID: spec.ID, Priority: prio, Reason: reason, RequestedBy: req.RequestedBy}
	if err := p.store.InsertPlanItem(ctx, item); err != nil {
		return nil, fmt.Errorf("%s: store: %w", op, err)
	}
	if _, err := p.audit.Log(ctx, "plan_item", item.ID.String(), "plan_enqueued", req.RequestedBy,
		map[string]any{"inject_id": spec.ID, "technique_id": spec.TechniqueID, "priority": prio,
			"blast_radius": spec.BlastRadius, "reason": reason, "recorded_by": auditActor}); err != nil {
		return item, fmt.Errorf("%s: audit: %w", op, err)
	}
	return item, nil
}

func (p *Planner) stats(ctx context.Context) (map[string]*storage.InjectStat, error) {
	list, err := p.store.InjectStats(ctx)
	if err != nil {
		return nil, fmt.Errorf("stats: %w", err)
	}
	m := make(map[string]*storage.InjectStat, len(list))
	for i := range list {
		m[list[i].InjectID] = &list[i]
	}
	return m, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func humanAge(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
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
