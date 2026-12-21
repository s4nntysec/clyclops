// Package retest closes the loop of the pipeline: after a human promotes the
// Sigma rule written for a gap, the same inject is measured again on the same
// host, and the gap is marked fixed only if the new measurement proves it.
//
// Control. The baseline is the campaign that produced the gap (a real, completed
// partial/miss; the candidate query enforces it). The re-measurement runs after
// the promotion plus a deploy delay, through the normal orchestrator path, so
// scope, approved catalog, approval gate and per-host exclusivity all apply.
// Only a conclusive "detected" from a real execution is "fixed"; "partial" and
// "miss" are "still_gap"; anything else (dry run, aborted, inconclusive) proves
// nothing and is retried later, never counted as progress.
//
// The retester never writes a command and never runs blast radius "high": such
// a retest is cancelled with a note and left to a human.
package retest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Results of a re-measurement.
const (
	Fixed        = "fixed"
	StillGap     = "still_gap"
	Inconclusive = "inconclusive"
)

// Options tunes the retester. Zero values take the defaults.
type Options struct {
	DeployDelay      time.Duration // promotion -> first retest (rule must reach the SIEM); default 4h
	StillGapRetry    time.Duration // wait before measuring a still-open gap again; default 24h
	InconclusiveWait time.Duration // wait before retrying an inconclusive run; default 1h
	BusyWait         time.Duration // wait when the host is busy; default 10m
	MaxAttempts      int           // measurements per retest; default 3
	RunTimeout       time.Duration // a campaign not finished by then is aborted; default 24h (covers approval)
	Batch            int           // retests launched per tick; default 3
	MaxBlast         string        // highest blast radius run unattended: low|medium; default medium
}

func (o *Options) defaults() {
	if o.DeployDelay <= 0 {
		o.DeployDelay = 4 * time.Hour
	}
	if o.StillGapRetry <= 0 {
		o.StillGapRetry = 24 * time.Hour
	}
	if o.InconclusiveWait <= 0 {
		o.InconclusiveWait = time.Hour
	}
	if o.BusyWait <= 0 {
		o.BusyWait = 10 * time.Minute
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 3
	}
	if o.RunTimeout <= 0 {
		o.RunTimeout = 24 * time.Hour
	}
	if o.Batch <= 0 {
		o.Batch = 3
	}
	if o.MaxBlast != "low" {
		o.MaxBlast = "medium"
	}
}

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	ListRetestCandidates(ctx context.Context, limit int) ([]storage.RetestCandidate, error)
	InsertRetest(ctx context.Context, t *storage.Retest) (bool, error)
	ClaimDueRetests(ctx context.Context, limit int) ([]storage.Retest, error)
	AttachRetestCampaign(ctx context.Context, id, campaignID uuid.UUID) error
	SettleRetest(ctx context.Context, id uuid.UUID, u storage.RetestUpdate) error
	ListRunningRetests(ctx context.Context) ([]storage.Retest, error)
	GetCampaign(ctx context.Context, id uuid.UUID) (*storage.Campaign, error)
	ResolveGap(ctx context.Context, id uuid.UUID) error
}

// Runner is the orchestrator surface (satisfied by *orchestrator.Orchestrator).
type Runner interface {
	Submit(ctx context.Context, req orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error)
	Abort(ctx context.Context, id uuid.UUID, actor orchestrator.Actor) error
}

// Catalog resolves injects (satisfied by *catalog.Catalog).
type Catalog interface {
	Get(id string) (*catalog.InjectSpec, error)
}

// Auditor records audit entries (*auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string, payload map[string]any) (*auditlog.Entry, error)
}

// Retester schedules, launches and settles retests.
type Retester struct {
	st    Store
	run   Runner
	cat   Catalog
	au    Auditor
	opt   Options
	now   func() time.Time
	actor orchestrator.Actor
}

// New builds a Retester.
func New(st Store, run Runner, cat Catalog, au Auditor, opt Options) *Retester {
	opt.defaults()
	return &Retester{st: st, run: run, cat: cat, au: au, opt: opt, now: time.Now,
		actor: orchestrator.Actor{Username: "retester", Role: "operator"}}
}

var blastRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// Classify maps a finished retest campaign to a result. Dry runs, aborted and
// errored campaigns and inconclusive verdicts prove nothing.
func Classify(c *storage.Campaign) string {
	if c == nil || c.Status != "completed" || c.Verdict == nil {
		return Inconclusive
	}
	if c.Metadata != nil && c.Metadata["dry_run"] == true {
		return Inconclusive
	}
	switch *c.Verdict {
	case "detected":
		return Fixed
	case "partial", "miss":
		return StillGap
	}
	return Inconclusive
}

// Sync schedules a retest for every unresolved gap whose rule was promoted. It
// is idempotent, so it is safe to run on every tick and after a restart.
func (r *Retester) Sync(ctx context.Context) (int, error) {
	const op = "retest.Sync"
	cands, err := r.st.ListRetestCandidates(ctx, 100)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	n := 0
	for _, c := range cands {
		t := &storage.Retest{SigmaRuleID: c.RuleID, GapID: c.GapID, BaselineCampaignID: c.BaselineCampaignID,
			InjectID: c.InjectID, TechniqueID: c.TechniqueID, TargetHost: c.Host, Mode: c.Mode,
			NotBefore: c.PromotedAt.Add(r.opt.DeployDelay)}
		created, err := r.st.InsertRetest(ctx, t)
		if err != nil {
			return n, fmt.Errorf("%s: %w", op, err)
		}
		if created {
			n++
			r.audit(ctx, t.ID, "retest_scheduled", map[string]any{"gap_id": c.GapID.String(), "rule_id": c.RuleID.String(),
				"inject_id": c.InjectID, "host": c.Host, "not_before": t.NotBefore.UTC().Format(time.RFC3339)})
		}
	}
	return n, nil
}

// Launch submits the due retests. A retest whose launch fails is rescheduled or
// closed; it is never submitted twice for the same attempt.
func (r *Retester) Launch(ctx context.Context) (int, error) {
	const op = "retest.Launch"
	due, err := r.st.ClaimDueRetests(ctx, r.opt.Batch)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	launched := 0
	for _, t := range due {
		if r.launchOne(ctx, t) {
			launched++
		}
	}
	return launched, nil
}

func (r *Retester) launchOne(ctx context.Context, t storage.Retest) bool {
	bg := context.WithoutCancel(ctx)
	spec, err := r.cat.Get(t.InjectID)
	switch {
	case err != nil || spec == nil || !spec.Approved:
		r.settle(bg, t, storage.RetestUpdate{Status: "cancelled", Note: "inject is no longer in the approved catalog"})
		return false
	case blastRank[strings.ToLower(spec.BlastRadius)] == 0 || blastRank[strings.ToLower(spec.BlastRadius)] > blastRank[r.opt.MaxBlast]:
		r.settle(bg, t, storage.RetestUpdate{Status: "cancelled",
			Note: "blast radius " + spec.BlastRadius + " is above the unattended ceiling; retest it manually"})
		return false
	}
	res, err := r.run.Submit(ctx, orchestrator.SubmitRequest{InjectID: t.InjectID, TargetHost: t.TargetHost, Mode: t.Mode, Actor: r.actor})
	if err != nil {
		if errors.Is(err, governor.ErrRateLimited) || errors.Is(err, governor.ErrOutsideWindow) {
			nb := r.now().Add(r.opt.BusyWait * 3) // the SOC limit or window, not a measurement attempt
			r.settle(bg, t, storage.RetestUpdate{Status: "pending", NotBefore: &nb, Note: clip(err.Error(), 200), Refund: true})
			return false
		}
		if errors.Is(err, orchestrator.ErrHostBusy) { // a busy host is not a measurement attempt
			nb := r.now().Add(r.opt.BusyWait)
			r.settle(bg, t, storage.RetestUpdate{Status: "pending", NotBefore: &nb, Note: "host busy", Refund: true})
			return false
		}
		r.retryOrClose(bg, t, "", time.Hour, "submit failed: "+clip(err.Error(), 200), "error")
		return false
	}
	if err := r.st.AttachRetestCampaign(bg, t.ID, res.Campaign.ID); err != nil {
		slog.Warn("retest: attach campaign", "retest", t.ID, "err", err)
	}
	r.audit(bg, t.ID, "retest_launched", map[string]any{"campaign_id": res.Campaign.ID.String(), "attempt": t.Attempts,
		"approval_required": res.ApprovalRequired})
	return true
}

// Reconcile settles running retests whose campaign has ended and aborts the
// ones that outlived RunTimeout (for example an approval nobody answered).
func (r *Retester) Reconcile(ctx context.Context) (int, error) {
	const op = "retest.Reconcile"
	running, err := r.st.ListRunningRetests(ctx)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	bg := context.WithoutCancel(ctx)
	settled := 0
	for _, t := range running {
		started := r.now()
		if t.StartedAt != nil {
			started = *t.StartedAt
		}
		age := r.now().Sub(started)
		if t.CampaignID == nil {
			// Crashed between claim and attach: whether it fired is unknown and a fire is never retried.
			if age > 10*time.Minute {
				r.settle(bg, t, storage.RetestUpdate{Status: "error", Note: "orphaned before its campaign was linked; not re-run"})
				settled++
			}
			continue
		}
		c, err := r.st.GetCampaign(ctx, *t.CampaignID)
		if err != nil {
			slog.Warn("retest: read campaign", "retest", t.ID, "err", err)
			continue
		}
		switch c.Status {
		case "completed", "aborted", "error":
			r.conclude(bg, t, c)
			settled++
		default:
			if age > r.opt.RunTimeout {
				if err := r.run.Abort(bg, c.ID, r.actor); err != nil && !errors.Is(err, orchestrator.ErrNotAbortable) {
					slog.Warn("retest: abort timed-out campaign", "retest", t.ID, "err", err)
					continue
				}
				r.retryOrClose(bg, t, Inconclusive, r.opt.InconclusiveWait, "campaign did not finish in time (waiting for approval?)", "inconclusive")
				settled++
			}
		}
	}
	return settled, nil
}

func (r *Retester) conclude(ctx context.Context, t storage.Retest, c *storage.Campaign) {
	switch res := Classify(c); res {
	case Fixed:
		if err := r.st.ResolveGap(ctx, t.GapID); err != nil {
			slog.Warn("retest: resolve gap", "retest", t.ID, "err", err)
		}
		r.settle(ctx, t, storage.RetestUpdate{Status: Fixed, LastResult: ptr(Fixed), Note: "re-measured after promotion: detected"})
	case StillGap:
		r.retryOrClose(ctx, t, StillGap, r.opt.StillGapRetry, "re-measured after promotion: "+*c.Verdict, StillGap)
	default:
		r.retryOrClose(ctx, t, Inconclusive, r.opt.InconclusiveWait, "campaign "+c.Status+" without a conclusive verdict", Inconclusive)
	}
}

// retryOrClose schedules another attempt, or closes the retest with finalStatus
// once the attempts are used up.
func (r *Retester) retryOrClose(ctx context.Context, t storage.Retest, last string, wait time.Duration, note, finalStatus string) {
	u := storage.RetestUpdate{Note: note}
	if last != "" {
		u.LastResult = &last
	}
	if t.Attempts >= r.opt.MaxAttempts {
		u.Status = finalStatus
		u.Note = note + fmt.Sprintf(" (attempt %d of %d)", t.Attempts, r.opt.MaxAttempts)
	} else {
		nb := r.now().Add(wait)
		u.Status, u.NotBefore = "pending", &nb
	}
	r.settle(ctx, t, u)
}

func (r *Retester) settle(ctx context.Context, t storage.Retest, u storage.RetestUpdate) {
	if err := r.st.SettleRetest(ctx, t.ID, u); err != nil {
		if !errors.Is(err, storage.ErrNotPending) {
			slog.Warn("retest: settle", "retest", t.ID, "err", err)
		}
		return
	}
	data := map[string]any{"status": u.Status, "note": u.Note, "attempt": t.Attempts, "gap_id": t.GapID.String()}
	if u.LastResult != nil {
		data["result"] = *u.LastResult
	}
	r.audit(ctx, t.ID, "retest_"+u.Status, data)
}

// Tick runs one full cycle: schedule, settle, launch.
func (r *Retester) Tick(ctx context.Context) {
	if _, err := r.Sync(ctx); err != nil {
		slog.Warn("retest: sync", "err", err)
	}
	if _, err := r.Reconcile(ctx); err != nil {
		slog.Warn("retest: reconcile", "err", err)
	}
	if _, err := r.Launch(ctx); err != nil {
		slog.Warn("retest: launch", "err", err)
	}
}

// Run ticks until ctx is done.
func (r *Retester) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		r.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *Retester) audit(ctx context.Context, id uuid.UUID, action string, payload map[string]any) {
	if r.au == nil {
		return
	}
	if _, err := r.au.Log(ctx, "retest", id.String(), action, r.actor.Username, payload); err != nil {
		slog.WarnContext(ctx, "retest: audit failed", "retest", id, "action", action, "err", err)
	}
}

func ptr(s string) *string { return &s }

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
