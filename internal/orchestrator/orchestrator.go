// Package orchestrator runs a campaign end to end:
//
//	simulate (OpenAEV) -> wait for the detection window -> correlate (SIEM)
//	-> classify gaps -> draft Sigma rules, publishing progress events.
//
// It is the only component that can start a simulation, so the order of its
// safeguards is an invariant, enforced both when a campaign is submitted and
// again right before it runs (the catalog, scope or approval may have changed
// in between):
//
//  1. target host (and user) must be on the canary allow-list;
//  2. the inject must exist and be approved in the catalog;
//  3. if the policy requires it, a human approval must be granted and fresh;
//  4. the campaign is claimed with an atomic planned->running transition, so
//     concurrent callers can never fire the same campaign twice;
//  5. only then is OpenAEV called.
//
// Failures never strand a campaign: after the claim, every exit path (error,
// panic, abort, shutdown) moves it to a terminal status using a context that
// outlives cancellation. RecoverOrphans handles process crashes.
//
// Semantics worth knowing:
//
//   - T0 is the instant recorded just before OpenAEV is called; only events at
//     or after it count as detection.
//   - dry_run never contacts the SIEM or OpenAEV's execution API and produces no
//     verdict (so it is not counted as tested anywhere).
//   - mode "measure" fires nothing: it correlates telemetry already in the SIEM
//     for a window that has already closed.
//   - A failed or timed-out execution yields an "inconclusive" verdict, never a
//     "miss": nothing (provably) ran, so nothing can be missing.
//   - FireInject is never retried. If it errors, the campaign is marked error
//     and the inject may or may not have started; it is not re-sent.
//   - Abort stops CyclOps from waiting and correlating; it cannot recall a
//     simulation OpenAEV already started. TODO(clarify): OpenAEV cancel API.
//   - RecoverOrphans assumes a single CyclOps instance per database.
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/correlator"
	"github.com/soow-sigma/cyclops/internal/gapanalyzer"
	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/sigmawriter"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Campaign statuses and modes.
const (
	StatusPlanned   = "planned"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusAborted   = "aborted"
	StatusError     = "error"

	ModeMeasure = "measure"
	ModeExecute = "execute"
)

const (
	auditActor      = "cyclops-orchestrator"
	cleanupTimeout  = 15 * time.Second
	defaultExecWait = 10 * time.Minute
	defaultPoll     = 2 * time.Second
	defaultGrace    = 30 * time.Second
	defaultMargin   = 2 * time.Minute
	defaultMaxConc  = 4
)

// Sentinel errors.
var (
	ErrUnknownInject = errors.New("orchestrator: unknown inject")
	ErrNotApproved   = errors.New("orchestrator: inject is not approved in the catalog")
	ErrOutOfScope    = errors.New("orchestrator: target outside approved canary scope")
	ErrInvalidMode   = errors.New("orchestrator: invalid mode")
	ErrHostBusy      = errors.New("orchestrator: another campaign is already running on this host (submit again when it finishes)")
	ErrNotPlanned    = errors.New("orchestrator: campaign is not in planned status")
	ErrNotAbortable  = errors.New("orchestrator: campaign already finished")
)

// ---- ports ----

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	InsertCampaign(ctx context.Context, c *storage.Campaign) error
	GetCampaign(ctx context.Context, id uuid.UUID) (*storage.Campaign, error)
	ListCampaigns(ctx context.Context, status, techniqueID string, limit, offset int) ([]storage.Campaign, int, error)
	TransitionCampaignStatus(ctx context.Context, id uuid.UUID, from, to string, upd storage.CampaignUpdate) error
	UpdatePlanItemStatus(ctx context.Context, id uuid.UUID, status string) error
}

// Correlator classifies a campaign against the SIEM (*correlator.Correlator).
type Correlator interface {
	Correlate(ctx context.Context, req correlator.Request) (*storage.Verdict, error)
}

// Analyzer classifies gaps (*gapanalyzer.Analyzer).
type Analyzer interface {
	Analyze(ctx context.Context, in gapanalyzer.Input) (*gapanalyzer.Result, error)
}

// Writer drafts Sigma rules (*sigmawriter.Writer).
type Writer interface {
	Generate(ctx context.Context, in sigmawriter.Input) (*sigmawriter.Generated, error)
}

// Gate is the approval gate (*approval.Gate).
type Gate interface {
	NeedsApproval(spec catalog.InjectSpec, mode string, dryRun bool) (bool, string)
	Request(ctx context.Context, req approval.Request) (*storage.Approval, bool, error)
	Authorize(ctx context.Context, entityType string, entityID uuid.UUID) error
	Check(ctx context.Context, entityType string, entityID uuid.UUID) (string, *storage.Approval, error)
}

// Coverage folds a finished campaign's verdict into the detection-coverage
// frontier (*coverage.Service). Optional.
type Coverage interface {
	Record(ctx context.Context, v *storage.Verdict, spec catalog.InjectSpec) error
}

// Expectations writes a conclusive verdict back to the OpenAEV simulation that
// ran the inject (*expectations.Reporter). Optional.
type Expectations interface {
	Report(ctx context.Context, atomicTestingID string, v *storage.Verdict) (int, error)
}

// Governor protects the SOC from noise (*governor.Governor): real executions are
// admitted only inside the agreed windows and under an hourly budget. Optional.
type Governor interface {
	Admit(ctx context.Context, host, mode string, dryRun bool) error
	CheckWindow(real bool) error
}

// Auditor records audit entries (*auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// Event is a progress event for SSE subscribers.
type Event struct {
	Type string // status|gap|sigma|done
	Data map[string]any
}

// Publisher delivers progress events (the server's SSE broker adapts to it).
// The orchestrator defines it here so that package server can depend on the
// orchestrator without an import cycle.
type Publisher interface {
	Publish(campaignID string, e Event)
}

// multiPublisher fans one event out to several publishers.
type multiPublisher []Publisher

func (m multiPublisher) Publish(id string, e Event) {
	for _, p := range m {
		p.Publish(id, e)
	}
}

// MultiPublisher delivers each event to every non-nil publisher (SSE broker, mission wake-ups).
func MultiPublisher(ps ...Publisher) Publisher {
	var out multiPublisher
	for _, p := range ps {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}

// ---- configuration ----

// Options configures the Orchestrator.
type Options struct {
	Scope config.ScopeConfig // canary allow-list, enforced independently of OpenAEV's
	// ExecutionTimeout bounds the wait for OpenAEV to finish. Default 10m.
	ExecutionTimeout time.Duration
	PollInterval     time.Duration // OpenAEV status polling, default 2s
	// IngestionGrace must be >= the correlator's IngestionGrace: the run waits
	// until T0+window+grace before correlating. Default 30s.
	IngestionGrace time.Duration
	// MeasureMargin is how far in the past a measure-mode window ends; it must
	// exceed IngestionGrace so the window counts as closed. Default 2m.
	MeasureMargin time.Duration
	MaxConcurrent int // simultaneous campaigns, default 4
	Now           func() time.Time
	// Sleep waits for d or until ctx ends (tests inject a fake).
	Sleep func(ctx context.Context, d time.Duration) error
}

// Dependencies groups the collaborators.
type Dependencies struct {
	Catalog    *catalog.Catalog
	Store      Store
	OpenAEV    openaev.Iface
	Correlator Correlator
	Analyzer   Analyzer
	Writer     Writer
	Gate       Gate
	Audit      Auditor
	Publisher  Publisher // optional
	Coverage   Coverage  // optional: the frontier is updated when set
	// Expectations (optional): verdicts of executed campaigns are answered in OpenAEV.
	Expectations Expectations
	// Governor (optional): the SOC noise limits for real executions.
	Governor Governor
}

// Actor is the authenticated user behind a request.
type Actor struct {
	Username string
	Role     string
}

// SubmitRequest asks for a new campaign.
type SubmitRequest struct {
	InjectID    string
	TargetHost  string
	TargetUser  *string
	Mode        string // measure|execute
	DryRun      bool
	Actor       Actor
	QueueItemID *uuid.UUID // plan_queue item this campaign fulfils, if any
}

// SubmitResult describes what Submit did.
type SubmitResult struct {
	Campaign         *storage.Campaign
	ApprovalRequired bool
	ApprovalID       *uuid.UUID
}

// Orchestrator runs campaigns.
type Orchestrator struct {
	d    Dependencies
	opt  Options
	base context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
	sem  chan struct{}

	// admitMu serializes the governor's budget check with the insert that check
	// counts, so concurrent submits cannot all pass a budget only one of them
	// fits. It is independent of mu and never held across execution.
	admitMu sync.Mutex

	mu       sync.Mutex
	hosts    map[string]chan struct{} // one slot per host: campaigns on a host run one at a time
	cancels  map[uuid.UUID]context.CancelFunc
	aborting map[uuid.UUID]bool
}

// New builds an Orchestrator.
func New(d Dependencies, opt Options) *Orchestrator {
	if opt.ExecutionTimeout <= 0 {
		opt.ExecutionTimeout = defaultExecWait
	}
	if opt.PollInterval <= 0 {
		opt.PollInterval = defaultPoll
	}
	if opt.IngestionGrace <= 0 {
		opt.IngestionGrace = defaultGrace
	}
	if opt.MeasureMargin <= opt.IngestionGrace {
		opt.MeasureMargin = opt.IngestionGrace + defaultMargin
	}
	if opt.MaxConcurrent <= 0 {
		opt.MaxConcurrent = defaultMaxConc
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	if opt.Sleep == nil {
		opt.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	base, stop := context.WithCancel(context.Background())
	return &Orchestrator{d: d, opt: opt, base: base, stop: stop, sem: make(chan struct{}, opt.MaxConcurrent),
		hosts: map[string]chan struct{}{}, cancels: map[uuid.UUID]context.CancelFunc{}, aborting: map[uuid.UUID]bool{}}
}

// Wait blocks until every background campaign has finished (tests, shutdown).
func (o *Orchestrator) Wait() { o.wg.Wait() }

// Shutdown cancels running campaigns (they end in a terminal status) and waits
// for them, or for ctx to expire.
func (o *Orchestrator) Shutdown(ctx context.Context) error {
	o.stop()
	done := make(chan struct{})
	go func() { o.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---- submit ----

// Submit validates and records a campaign. Depending on policy it then either
// starts running in the background, or opens an approval request and leaves the
// campaign "planned" until HandleDecision is called with the outcome.
func (o *Orchestrator) Submit(ctx context.Context, req SubmitRequest) (*SubmitResult, error) {
	const op = "orchestrator.Submit"
	if strings.TrimSpace(req.Actor.Username) == "" {
		return nil, fmt.Errorf("%s: actor is required", op)
	}
	if req.Mode != ModeMeasure && req.Mode != ModeExecute {
		return nil, fmt.Errorf("%s: %w: %q", op, ErrInvalidMode, req.Mode)
	}
	spec, err := o.checkInjectAndScope(req.InjectID, req.TargetHost, req.TargetUser)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	needs, why := o.d.Gate.NeedsApproval(*spec, req.Mode, req.DryRun)
	if !req.DryRun && req.Mode == ModeExecute {
		if busy, err := o.hostRunning(ctx, req.TargetHost); err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		} else if busy {
			return nil, fmt.Errorf("%s: %w: %q", op, ErrHostBusy, req.TargetHost)
		}
	}

	// The governor's budget check and the insert it counts must be one atomic
	// step. Otherwise concurrent submits all read "budget left" before any of
	// them has inserted its campaign, and all are admitted (a TOCTOU race). The
	// lock is released as soon as the campaign exists — before approval and
	// before the campaign is started — so it never spans execution.
	// The governor's budget check and the insert it counts must be one atomic
	// step. Otherwise concurrent submits all read "budget left" before any of
	// them has inserted its campaign, and all are admitted (a TOCTOU race). The
	// lock is released as soon as the campaign exists — before approval and
	// before the campaign is started — so it never spans execution.
	// The governor's budget check and the insert it counts must be one atomic
	// step. Otherwise concurrent submits all read "budget left" before any of
	// them has inserted its campaign, and all are admitted (a TOCTOU race). The
	// lock is released as soon as the campaign exists — before approval and
	// before the campaign is started — so it never spans execution.
	var admitHeld bool
	if o.d.Governor != nil {
		o.admitMu.Lock()
		admitHeld = true
		if gerr := o.d.Governor.Admit(ctx, req.TargetHost, req.Mode, req.DryRun); gerr != nil {
			o.admitMu.Unlock()
			if _, aerr := o.d.Audit.Log(ctx, "governor", strings.ToLower(req.TargetHost), "submit_refused", req.Actor.Username,
				map[string]any{"inject_id": spec.ID, "reason": gerr.Error()}); aerr != nil {
				slog.WarnContext(ctx, "orchestrator: governor audit failed", "err", aerr)
			}
			return nil, fmt.Errorf("%s: %w", op, gerr)
		}
	}

	c := &storage.Campaign{TechniqueID: spec.TechniqueID, InjectID: spec.ID, TargetHost: req.TargetHost,
		TargetUser: req.TargetUser, Status: StatusPlanned, Mode: req.Mode, InitiatedBy: req.Actor.Username,
		Metadata: map[string]any{"dry_run": req.DryRun, "approval_reason": why}}
	err = o.d.Store.InsertCampaign(ctx, c)
	if admitHeld {
		o.admitMu.Unlock()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: store: %w", op, err)
	}
	o.audit(ctx, c.ID, "campaign_created", req.Actor.Username, map[string]any{
		"inject_id": spec.ID, "target_host": c.TargetHost, "mode": c.Mode, "dry_run": req.DryRun, "needs_approval": needs})
	if req.QueueItemID != nil {
		if err := o.d.Store.UpdatePlanItemStatus(ctx, *req.QueueItemID, "consumed"); err != nil && !errors.Is(err, storage.ErrNotPending) {
			slog.WarnContext(ctx, "orchestrator: could not mark plan item consumed", "item", req.QueueItemID, "err", err)
		}
	}

	res := &SubmitResult{Campaign: c}
	if needs {
		a, _, err := o.d.Gate.Request(ctx, approval.Request{EntityType: approval.EntityCampaign, EntityID: c.ID,
			RequestedBy: req.Actor.Username,
			Context:     map[string]any{"inject_id": spec.ID, "target_host": c.TargetHost, "blast_radius": spec.BlastRadius}})
		if a == nil {
			// The campaign exists but no approval could be opened: do not leave it dangling.
			o.abortPlanned(ctx, c.ID, "could not request approval")
			return nil, fmt.Errorf("%s: request approval: %w", op, err)
		}
		if err != nil {
			slog.WarnContext(ctx, "orchestrator: approval audit failed", "campaign", c.ID, "err", err)
		}
		res.ApprovalRequired, res.ApprovalID = true, &a.ID
		return res, nil
	}
	o.spawn(c.ID)
	return res, nil
}

// HandleDecision continues a campaign after its approval was decided: approved
// starts it, rejected or expired aborts it. Call it from the approval handler
// after approval.Gate.Decide (or ExpireStale).
func (o *Orchestrator) HandleDecision(ctx context.Context, a *storage.Approval) error {
	const op = "orchestrator.HandleDecision"
	if a == nil || a.EntityType != approval.EntityCampaign {
		return nil // not ours
	}
	switch a.Status {
	case "approved":
		o.spawn(a.EntityID) // Run re-checks the gate and records authorized_by
	case "rejected", "expired":
		if !o.abortPlanned(ctx, a.EntityID, "approval "+a.Status) {
			return fmt.Errorf("%s: campaign %s not in planned status", op, a.EntityID)
		}
	}
	return nil
}

// Abort stops a planned or running campaign. It returns ErrNotAbortable if the
// campaign already finished.
func (o *Orchestrator) Abort(ctx context.Context, id uuid.UUID, actor Actor) error {
	const op = "orchestrator.Abort"
	o.mu.Lock()
	o.aborting[id] = true
	cancel := o.cancels[id]
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, from := range []string{StatusRunning, StatusPlanned} {
		err := o.d.Store.TransitionCampaignStatus(ctx, id, from, StatusAborted, storage.CampaignUpdate{})
		if err == nil {
			if cancel == nil { // not running in this process: nothing else will clear the flag
				o.mu.Lock()
				delete(o.aborting, id)
				o.mu.Unlock()
			}
			o.audit(ctx, id, "campaign_aborted", actor.Username, map[string]any{"from": from})
			o.publishTerminal(id, map[string]any{"status": StatusAborted})
			return nil
		}
		if !errors.Is(err, storage.ErrNotPending) {
			if cancel == nil {
				o.mu.Lock()
				delete(o.aborting, id)
				o.mu.Unlock()
			}
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	o.mu.Lock()
	delete(o.aborting, id)
	o.mu.Unlock()
	return fmt.Errorf("%s: %w", op, ErrNotAbortable)
}

// RecoverOrphans marks campaigns stuck in "running" (for example after a crash)
// whose last update is older than olderThan as error. Call it at startup.
func (o *Orchestrator) RecoverOrphans(ctx context.Context, olderThan time.Duration) (int, error) {
	const op = "orchestrator.RecoverOrphans"
	list, _, err := o.d.Store.ListCampaigns(ctx, StatusRunning, "", 500, 0)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	n := 0
	for _, c := range list {
		if o.opt.Now().Sub(c.UpdatedAt) < olderThan {
			continue
		}
		err := o.d.Store.TransitionCampaignStatus(ctx, c.ID, StatusRunning, StatusError, storage.CampaignUpdate{})
		if errors.Is(err, storage.ErrNotPending) {
			continue
		}
		if err != nil {
			return n, fmt.Errorf("%s: %w", op, err)
		}
		n++
		o.audit(ctx, c.ID, "campaign_error", auditActor, map[string]any{"reason": "orphaned in running status"})
		o.publishTerminal(c.ID, map[string]any{"status": StatusError, "reason": "interrupted"})
	}
	return n, nil
}

// ---- run ----

func (o *Orchestrator) spawn(id uuid.UUID) {
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		if err := o.Run(o.base, id); err != nil {
			if errors.Is(err, context.Canceled) {
				slog.InfoContext(o.base, "orchestrator: campaign cancelled", "campaign", id)
				return
			}
			slog.ErrorContext(o.base, "orchestrator: campaign did not run", "campaign", id, "err", err)
		}
	}()
}

// Run executes a planned campaign synchronously. It is safe to call more than
// once for the same campaign: only one call can claim it.
func (o *Orchestrator) Run(ctx context.Context, id uuid.UUID) (err error) {
	const op = "orchestrator.Run"
	c, err := o.d.Store.GetCampaign(ctx, id)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if c.Status != StatusPlanned {
		return fmt.Errorf("%s: %w (status %q)", op, ErrNotPlanned, c.Status)
	}

	// Re-validate: catalog and scope may have changed since submission.
	spec, verr := o.checkInjectAndScope(c.InjectID, c.TargetHost, c.TargetUser)
	if verr != nil {
		o.abortPlanned(ctx, id, "revalidation failed: "+verr.Error())
		return fmt.Errorf("%s: %w", op, verr)
	}
	dryRun, _ := c.Metadata["dry_run"].(bool)
	var authorizedBy *string
	if needs, _ := o.d.Gate.NeedsApproval(*spec, c.Mode, dryRun); needs {
		if aerr := o.d.Gate.Authorize(ctx, approval.EntityCampaign, id); aerr != nil {
			return fmt.Errorf("%s: %w", op, aerr) // campaign stays planned
		}
		// Record who authorized it (traceability); Authorize above is the gate.
		if _, a, cerr := o.d.Gate.Check(ctx, approval.EntityCampaign, id); cerr == nil && a != nil && a.DecidedBy != nil {
			authorizedBy = a.DecidedBy
		}
	}

	// The window is checked again here: an approval can arrive hours after the
	// submission, outside the window the SOC agreed to. The campaign stays planned.
	if o.d.Governor != nil {
		if gerr := o.d.Governor.CheckWindow(!dryRun && c.Mode == ModeExecute); gerr != nil {
			return fmt.Errorf("%s: %w", op, gerr)
		}
	}

	// Concurrency limits. Campaigns on the same host run one at a time (two
	// simulations on one machine would contaminate each other's verdicts); a
	// campaign that finds its host busy WAITS its turn instead of failing, so a
	// duplicate Run can never abort the legitimate one.
	releaseHost, herr := o.acquireHost(ctx, c.TargetHost)
	if herr != nil {
		return fmt.Errorf("%s: waiting for host %q: %w", op, c.TargetHost, herr)
	}
	defer releaseHost()
	select {
	case o.sem <- struct{}{}:
		defer func() { <-o.sem }()
	case <-ctx.Done():
		return fmt.Errorf("%s: %w", op, ctx.Err())
	}

	// Claim atomically; T0 and the expected end are recorded in the same step.
	window := time.Duration(spec.DetectionWindowSeconds) * time.Second
	t0 := o.opt.Now()
	if c.Mode == ModeMeasure && !dryRun {
		t0 = t0.Add(-(window + o.opt.MeasureMargin))
	}
	end := t0.Add(window)
	if err := o.d.Store.TransitionCampaignStatus(ctx, id, StatusPlanned, StatusRunning,
		storage.CampaignUpdate{T0: &t0, TExpectedEnd: &end, AuthorizedBy: authorizedBy}); err != nil {
		if errors.Is(err, storage.ErrNotPending) {
			return fmt.Errorf("%s: %w", op, ErrNotPlanned) // lost the race: someone else owns it
		}
		return fmt.Errorf("%s: claim: %w", op, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	o.mu.Lock()
	o.cancels[id] = cancel
	o.mu.Unlock()
	defer func() {
		cancel()
		o.mu.Lock()
		delete(o.cancels, id)
		delete(o.aborting, id)
		o.mu.Unlock()
	}()

	o.audit(runCtx, id, "campaign_started", auditActor, map[string]any{"t0": t0.Format(time.RFC3339), "mode": c.Mode, "dry_run": dryRun})
	o.publish(id, "status", map[string]any{"status": StatusRunning, "t0": t0.Format(time.RFC3339)})

	// From here on every path must end in a terminal status.
	terminal := false
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: panic: %v", op, r)
		}
		if terminal {
			return
		}
		o.failRunning(id, runCtx, err)
	}()

	out, runErr := o.execute(runCtx, c, spec, dryRun, t0)
	if runErr != nil {
		err = fmt.Errorf("%s: %w", op, runErr)
		return err
	}
	finalStatus, upd := out.status, out.upd
	cctx, ccancel := o.cleanupCtx()
	defer ccancel()
	// The frontier is updated BEFORE the campaign becomes "completed": a mission
	// that polls for completion and immediately re-plans must already see the
	// cell this verdict closed, or it would repeat the same test.
	o.recordCoverage(cctx, c, spec, out.verdict)
	if terr := o.d.Store.TransitionCampaignStatus(cctx, id, StatusRunning, finalStatus, upd); terr != nil {
		if errors.Is(terr, storage.ErrNotPending) {
			terminal = true // aborted concurrently: Abort already recorded and published it
			return nil
		}
		err = fmt.Errorf("%s: finish: %w", op, terr)
		return err
	}
	terminal = true
	data := map[string]any{"status": finalStatus}
	if upd.Verdict != nil {
		data["verdict"] = *upd.Verdict
	}
	if upd.MTTDSeconds != nil {
		data["mttd_seconds"] = *upd.MTTDSeconds
	}
	o.audit(cctx, id, "campaign_completed", auditActor, data)
	o.publish(id, "status", data)
	o.reportExpectations(cctx, c, out)
	o.analyze(runCtx, c, spec, out.verdict)
	o.publish(id, "done", map[string]any{})
	return nil
}

// outcome is what execute produces for a campaign that ran to completion.
type outcome struct {
	status  string
	upd     storage.CampaignUpdate
	verdict *storage.Verdict // nil for dry runs
	// atomicID is the OpenAEV atomic testing launched ("" in measure mode).
	atomicID string
}

// execute performs the simulation and measurement; it returns the terminal
// outcome to store, or an error (the caller then marks the campaign).
func (o *Orchestrator) execute(ctx context.Context, c *storage.Campaign, spec *catalog.InjectSpec, dryRun bool, t0 time.Time) (*outcome, error) {
	if dryRun {
		// Validates scope again inside the client and sends nothing.
		if _, err := o.d.OpenAEV.FireInject(ctx, spec.ID, c.TargetHost, c.TargetUser, c.ID.String(), true); err != nil {
			return nil, fmt.Errorf("dry run: %w", err)
		}
		return &outcome{status: StatusCompleted}, nil
	}

	executionFailed := false
	marker, atomicID := "", ""
	if c.Mode == ModeExecute {
		fired, err := o.d.OpenAEV.FireInject(ctx, spec.ID, c.TargetHost, c.TargetUser, c.ID.String(), false)
		if err != nil {
			return nil, fmt.Errorf("fire inject (not retried; it may or may not have started): %w", err)
		}
		marker, atomicID = implantMarker(fired), atomicTestingID(fired)
		res, err := o.d.OpenAEV.WaitForCompletion(ctx, c.ID.String(), o.opt.ExecutionTimeout, o.opt.PollInterval)
		switch {
		case errors.Is(err, openaev.ErrTimeout):
			executionFailed = true
		case err != nil:
			return nil, fmt.Errorf("wait for completion: %w", err)
		case res.Status == openaev.StatusFailed:
			executionFailed = true
		}
		if !executionFailed {
			// The detection window must close (plus ingestion grace) before absence means anything.
			if err := o.sleepUntil(ctx, t0.Add(time.Duration(spec.DetectionWindowSeconds)*time.Second).Add(o.opt.IngestionGrace)); err != nil {
				return nil, fmt.Errorf("wait for detection window: %w", err)
			}
		}
	}

	v, err := o.d.Correlator.Correlate(ctx, correlator.Request{CampaignID: c.ID, Inject: *spec,
		TargetHost: c.TargetHost, T0: t0, ExecutionFailed: executionFailed, Marker: marker})
	if err != nil && v == nil {
		return nil, fmt.Errorf("correlate: %w", err)
	}
	if err != nil {
		slog.WarnContext(ctx, "orchestrator: correlator audit failed; verdict was stored", "campaign", c.ID, "err", err)
	}
	return &outcome{status: StatusCompleted, verdict: v, atomicID: atomicID,
		upd: storage.CampaignUpdate{Verdict: &v.Verdict, MTTDSeconds: v.MTTDSeconds}}, nil
}

// recordCoverage updates the coverage frontier. Like analyze, its failure is
// audited but never undoes the already-recorded verdict.
func (o *Orchestrator) recordCoverage(ctx context.Context, c *storage.Campaign, spec *catalog.InjectSpec, v *storage.Verdict) {
	if o.d.Coverage == nil || v == nil {
		return
	}
	if err := o.d.Coverage.Record(ctx, v, *spec); err != nil {
		slog.WarnContext(ctx, "orchestrator: coverage update failed", "campaign", c.ID, "err", err)
		o.audit(ctx, c.ID, "coverage_failed", auditActor, map[string]any{"error": errString(err)})
	}
}

// atomicTestingID is the OpenAEV atomic testing a fired campaign created ("" if unknown).
func atomicTestingID(r *openaev.InjectResult) string {
	if r == nil {
		return ""
	}
	id, _ := r.Raw["atomic_testing_id"].(string)
	return id
}

// reportExpectations answers the OpenAEV expectations of an executed campaign.
// Like analyze, a failure is audited and never undoes the recorded verdict.
func (o *Orchestrator) reportExpectations(ctx context.Context, c *storage.Campaign, out *outcome) {
	if o.d.Expectations == nil || out.verdict == nil || out.atomicID == "" {
		return
	}
	n, err := o.d.Expectations.Report(ctx, out.atomicID, out.verdict)
	if err != nil {
		slog.WarnContext(ctx, "orchestrator: openaev expectations", "campaign", c.ID, "answered", n, "err", err)
		o.audit(ctx, c.ID, "expectations_failed", auditActor, map[string]any{"answered": n, "error": errString(err)})
		return
	}
	if n > 0 {
		o.audit(ctx, c.ID, "expectations_answered", auditActor, map[string]any{"answered": n, "verdict": out.verdict.Verdict})
	}
}

// implantMarker derives the implant process-name prefix of a fired run from the
// OpenAEV atomic testing id; "" when unknown (the correlator then attributes by
// host and window only).
func implantMarker(r *openaev.InjectResult) string {
	if r == nil {
		return ""
	}
	id, _ := r.Raw["atomic_testing_id"].(string)
	m, _ := openaev.ImplantMarker(id)
	return m
}

// analyze classifies gaps and drafts Sigma rules. Its failures are logged and
// audited but never undo the already-recorded verdict.
func (o *Orchestrator) analyze(ctx context.Context, c *storage.Campaign, spec *catalog.InjectSpec, v *storage.Verdict) {
	if v == nil || v.Verdict == correlator.VerdictInconclusive {
		return
	}
	res, err := o.d.Analyzer.Analyze(ctx, gapanalyzer.Input{Verdict: v, Inject: *spec})
	if res == nil {
		o.audit(ctx, c.ID, "analysis_failed", auditActor, map[string]any{"error": errString(err)})
		return
	}
	for _, g := range res.Gaps {
		o.publish(c.ID, "gap", map[string]any{"gap_type": g.GapType, "technique_id": g.TechniqueID})
		switch g.GapType {
		case gapanalyzer.GapRule, gapanalyzer.GapRuleSilent, gapanalyzer.GapTuning:
		default:
			continue
		}
		gen, gerr := o.d.Writer.Generate(ctx, sigmawriter.Input{Gap: g, Inject: *spec})
		switch {
		case errors.Is(gerr, sigmawriter.ErrNotApplicable), errors.Is(gerr, sigmawriter.ErrNoTemplate):
			slog.InfoContext(ctx, "orchestrator: no sigma rule for gap", "gap", g.GapType, "reason", gerr)
		case gen == nil:
			o.audit(ctx, c.ID, "sigma_failed", auditActor, map[string]any{"gap_type": g.GapType, "error": errString(gerr)})
		default:
			o.publish(c.ID, "sigma", map[string]any{"sigma_rule_id": gen.Rule.ID.String(),
				"title": gen.Rule.Title, "status": gen.Rule.Status, "reused": gen.Reused})
		}
	}
}

// ---- helpers ----

// checkInjectAndScope enforces catalog approval and the canary allow-list.
func (o *Orchestrator) checkInjectAndScope(injectID, host string, user *string) (*catalog.InjectSpec, error) {
	spec, err := o.d.Catalog.Get(injectID)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownInject, injectID)
	}
	if !spec.Approved {
		return nil, fmt.Errorf("%w: %q", ErrNotApproved, injectID)
	}
	if !inList(o.opt.Scope.CanaryHosts, host) {
		return nil, fmt.Errorf("%w: host %q", ErrOutOfScope, host)
	}
	if user != nil && !inList(o.opt.Scope.CanaryUsers, *user) {
		return nil, fmt.Errorf("%w: user %q", ErrOutOfScope, *user)
	}
	return spec, nil
}

func inList(list []string, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), v) {
			return true
		}
	}
	return false
}

func (o *Orchestrator) hostRunning(ctx context.Context, host string) (bool, error) {
	list, _, err := o.d.Store.ListCampaigns(ctx, StatusRunning, "", 500, 0)
	if err != nil {
		return false, err
	}
	for _, c := range list {
		if strings.EqualFold(c.TargetHost, host) {
			return true, nil
		}
	}
	return false, nil
}

// acquireHost takes the per-host slot, waiting for it or for ctx. The slot map
// is bounded by the canary host list.
func (o *Orchestrator) acquireHost(ctx context.Context, h string) (release func(), err error) {
	h = strings.ToLower(strings.TrimSpace(h))
	o.mu.Lock()
	slot, ok := o.hosts[h]
	if !ok {
		slot = make(chan struct{}, 1)
		o.hosts[h] = slot
	}
	o.mu.Unlock()
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// abortPlanned moves a planned campaign to aborted; it reports whether it did.
func (o *Orchestrator) abortPlanned(ctx context.Context, id uuid.UUID, reason string) bool {
	cctx, cancel := o.cleanupCtx()
	defer cancel()
	if err := o.d.Store.TransitionCampaignStatus(cctx, id, StatusPlanned, StatusAborted, storage.CampaignUpdate{}); err != nil {
		return false
	}
	o.audit(cctx, id, "campaign_aborted", auditActor, map[string]any{"reason": reason})
	o.publishTerminal(id, map[string]any{"status": StatusAborted, "reason": reason})
	return true
}

// failRunning ends a claimed campaign that did not finish normally. It uses a
// fresh context so cancellation (abort, shutdown) cannot prevent the cleanup.
func (o *Orchestrator) failRunning(id uuid.UUID, runCtx context.Context, cause error) {
	cctx, cancel := o.cleanupCtx()
	defer cancel()
	o.mu.Lock()
	aborted := o.aborting[id]
	o.mu.Unlock()
	status, reason := StatusError, errString(cause)
	if aborted {
		status, reason = StatusAborted, "aborted by operator"
	} else if runCtx.Err() != nil && cause == nil {
		reason = "cancelled: " + runCtx.Err().Error()
	}
	if err := o.d.Store.TransitionCampaignStatus(cctx, id, StatusRunning, status, storage.CampaignUpdate{}); err != nil {
		if !errors.Is(err, storage.ErrNotPending) { // not already terminal: surface it
			slog.ErrorContext(cctx, "orchestrator: could not finalize campaign", "campaign", id, "err", err)
		}
		return
	}
	o.audit(cctx, id, "campaign_"+status, auditActor, map[string]any{"reason": reason})
	o.publishTerminal(id, map[string]any{"status": status, "reason": reason})
}

func (o *Orchestrator) cleanupCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(o.base), cleanupTimeout)
}

func (o *Orchestrator) sleepUntil(ctx context.Context, t time.Time) error {
	d := t.Sub(o.opt.Now())
	if d <= 0 {
		return nil
	}
	return o.opt.Sleep(ctx, d)
}

func (o *Orchestrator) audit(ctx context.Context, id uuid.UUID, action, actor string, payload map[string]any) {
	if _, err := o.d.Audit.Log(context.WithoutCancel(ctx), "campaign", id.String(), action, actor, payload); err != nil {
		slog.ErrorContext(ctx, "orchestrator: audit write failed", "campaign", id, "action", action, "err", err)
	}
}

func (o *Orchestrator) publish(id uuid.UUID, typ string, data map[string]any) {
	if o.d.Publisher != nil {
		o.d.Publisher.Publish(id.String(), Event{Type: typ, Data: data})
	}
}

func (o *Orchestrator) publishTerminal(id uuid.UUID, data map[string]any) {
	o.publish(id, "status", data)
	o.publish(id, "done", map[string]any{})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Compile-time checks that the production types satisfy the ports.
var (
	_ Store      = (*storage.Store)(nil)
	_ Correlator = (*correlator.Correlator)(nil)
	_ Analyzer   = (*gapanalyzer.Analyzer)(nil)
	_ Writer     = (*sigmawriter.Writer)(nil)
	_ Gate       = (*approval.Gate)(nil)
	_ Auditor    = (*auditlog.Logger)(nil)
)
