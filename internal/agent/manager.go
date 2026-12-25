package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/coverage"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	InsertMission(ctx context.Context, m *storage.Mission) error
	GetMission(ctx context.Context, id uuid.UUID) (*storage.Mission, error)
	ListMissions(ctx context.Context, limit int) ([]storage.Mission, error)
	UpdateMissionUsage(ctx context.Context, id uuid.UUID, usage map[string]any) error
	FinishMission(ctx context.Context, id uuid.UUID, status, reason string, usage map[string]any) error
	InsertMissionStep(ctx context.Context, st *storage.MissionStep) error
	UpdateMissionStepOutcome(ctx context.Context, id uuid.UUID, outcome string) error
	ListMissionSteps(ctx context.Context, missionID uuid.UUID) ([]storage.MissionStep, error)
	ListRunningMissions(ctx context.Context) ([]storage.Mission, error)
	GetCampaign(ctx context.Context, id uuid.UUID) (*storage.Campaign, error)
	GetVerdictByCampaign(ctx context.Context, campaignID uuid.UUID) (*storage.Verdict, error)
	ListGapsByCampaign(ctx context.Context, campaignID uuid.UUID) ([]storage.Gap, error)
	// Intent ledger: every "run" decision is admitted here; workers claim it
	// globally (highest priority, oldest first) and close it with the outcome.
	InsertIntent(ctx context.Context, i *storage.Intent) error
	ClaimIntent(ctx context.Context, missionID uuid.UUID, worker string) (*storage.Intent, error)
	ClaimNextIntent(ctx context.Context, missionIDs []uuid.UUID, worker string) (*storage.Intent, error)
	AttachIntentCampaign(ctx context.Context, id, campaignID uuid.UUID) error
	FinishIntent(ctx context.Context, id uuid.UUID, status, outcome string) error
	CancelMissionIntents(ctx context.Context, missionID uuid.UUID, reason string) (int, error)
}

// llmUsageStore is the optional persistence port for planner token/cost
// accounting and the daily quota (satisfied by *storage.Store).
type llmUsageStore interface {
	RecordLLMUsage(ctx context.Context, u *storage.LLMUsage) error
	SumLLMUsageSince(ctx context.Context, since time.Time) (storage.LLMUsageSummary, error)
}

// LessonStore is the optional persistence port for between-mission lessons
// (satisfied by *storage.Store).
type LessonStore interface {
	UpsertLesson(ctx context.Context, l *storage.Lesson) error
	ListLessons(ctx context.Context, host string, limit int) ([]storage.Lesson, error)
}

// Runner starts and aborts campaigns (satisfied by *orchestrator.Orchestrator).
type Runner interface {
	Submit(ctx context.Context, req orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error)
	Abort(ctx context.Context, id uuid.UUID, actor orchestrator.Actor) error
}

// Catalog lists the injects (satisfied by *catalog.Catalog).
type Catalog interface {
	ListApproved() []catalog.InjectSpec
}

// Auditor records audit entries.
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string, payload map[string]any) (*auditlog.Entry, error)
}

// Frontier answers which detection-coverage cells are still open on a host
// (satisfied by *coverage.Service). Optional.
type Frontier interface {
	Frontier(ctx context.Context, host, platform, goal string, n int) ([]coverage.Cell, error)
}

// DefaultFrontierTop is how many candidates the planner sees when a frontier is wired.
const DefaultFrontierTop = 12

// Options configures a Manager.
type Options struct {
	Scope config.ScopeConfig
	// PollInterval is how often a running campaign is polled (default 3s).
	PollInterval time.Duration
	// CampaignTimeout bounds one campaign, approval wait included (default 30m).
	CampaignTimeout time.Duration
	// MaxMissions bounds missions running at once (default 2).
	MaxMissions int
	// Workers is the global intent-execution pool size (default MaxMissions).
	Workers int
	// PlannerDebounce is the quiet period after a campaign result before the
	// planner is called again (default 200ms). Coalesces bursts of events.
	PlannerDebounce time.Duration
	// DailyTokenQuota caps total LLM tokens (in+out) across all missions per
	// UTC day; 0 disables it. Requires Store to persist llm_usage.
	DailyTokenQuota int
	// Lessons (optional) supplies between-mission lessons to the planner and
	// records deterministic facts derived from finished missions.
	Lessons LessonStore
	// HostPlatform (optional) tells the OS of the target ("windows", "linux"...).
	// When it answers, only injects for that OS (or "any") are offered.
	HostPlatform func(ctx context.Context, host string) (string, error)
	// Frontier (optional) makes the agent close open coverage cells instead of
	// walking the whole catalog: only injects that can close an open cell are
	// offered, best cell first, at most FrontierTop of them. It only narrows
	// and orders the choice; the safety checks never depend on it.
	Frontier    Frontier
	FrontierTop int
	Now         func() time.Time
}

// StartRequest asks for a mission.
type StartRequest struct {
	Goal       string
	TargetHost string
	Mode       string // measure|execute
	DryRun     bool
	Budget     Budget
	Actor      orchestrator.Actor
}

// Manager owns running missions.
type Manager struct {
	st      Store
	run     Runner
	cat     Catalog
	planner Planner
	au      Auditor
	opt     Options

	base context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup

	workerWG sync.WaitGroup

	mu      sync.Mutex
	cancels map[uuid.UUID]context.CancelFunc
	ctxs    map[uuid.UUID]context.Context
	byHost  map[string]uuid.UUID

	// Global intent queue wake-up and one pending result channel per mission
	// (a mission has at most one active intent at a time).
	workCh chan struct{}
	resMu  sync.Mutex
	pend   map[uuid.UUID]chan StepRecord

	// waiters has its own lock: Publish runs on the orchestrator's hot path and
	// must never block behind m.mu, which Start holds across a database insert.
	wmu     sync.Mutex
	waiters map[string][]chan struct{} // campaign id -> missions waiting for it
}

// New builds a Manager. au may be nil.
func New(st Store, run Runner, cat Catalog, p Planner, au Auditor, opt Options) *Manager {
	if opt.PollInterval <= 0 {
		opt.PollInterval = 3 * time.Second
	}
	if opt.CampaignTimeout <= 0 {
		opt.CampaignTimeout = 30 * time.Minute
	}
	if opt.MaxMissions <= 0 {
		opt.MaxMissions = 2
	}
	if opt.Workers <= 0 {
		opt.Workers = opt.MaxMissions
	}
	if opt.PlannerDebounce <= 0 {
		opt.PlannerDebounce = 200 * time.Millisecond
	}
	if opt.FrontierTop <= 0 {
		opt.FrontierTop = DefaultFrontierTop
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	base, stop := context.WithCancel(context.Background())
	m := &Manager{st: st, run: run, cat: cat, planner: p, au: au, opt: opt, base: base, stop: stop,
		cancels: map[uuid.UUID]context.CancelFunc{}, ctxs: map[uuid.UUID]context.Context{}, byHost: map[string]uuid.UUID{},
		waiters: map[string][]chan struct{}{}, workCh: make(chan struct{}, 1), pend: map[uuid.UUID]chan StepRecord{}}
	// The worker pool lives for the Manager's lifetime: each worker claims one
	// queued intent globally, executes it, records the outcome and sends it to
	// the mission's planner. SKIP LOCKED guarantees no intent is run twice.
	for i := 0; i < opt.Workers; i++ {
		m.workerWG.Add(1)
		go func(n int) {
			defer m.workerWG.Done()
			m.worker(n)
		}(i + 1)
	}
	return m
}

// Publish makes the Manager an orchestrator.Publisher: any progress event of a
// campaign a mission waits for wakes that mission at once, so the planner
// reacts to a verdict or an approval decision instead of waiting for the next
// poll. Polling stays as the fallback if an event is ever lost. Publish never
// blocks the orchestrator.
func (m *Manager) Publish(campaignID string, _ orchestrator.Event) {
	// Copy the waiters under the lock: unsubscribe rewrites the slice in place,
	// so ranging over the stored slice after unlocking would race with it.
	m.wmu.Lock()
	src := m.waiters[campaignID]
	chs := make([]chan struct{}, len(src))
	copy(chs, src)
	m.wmu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- struct{}{}:
		default: // a wake-up is already pending
		}
	}
}

// subscribe registers a waiter for a campaign's events; call the returned func to unregister.
func (m *Manager) subscribe(campaignID uuid.UUID) (<-chan struct{}, func()) {
	id := campaignID.String()
	ch := make(chan struct{}, 1)
	m.wmu.Lock()
	m.waiters[id] = append(m.waiters[id], ch)
	m.wmu.Unlock()
	return ch, func() {
		m.wmu.Lock()
		defer m.wmu.Unlock()
		list := m.waiters[id]
		for i, c := range list {
			if c == ch {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m.waiters, id)
		} else {
			m.waiters[id] = list
		}
	}
}

// Wait blocks until every mission goroutine has ended (tests, shutdown).
func (m *Manager) Wait() { m.wg.Wait() }

// Shutdown aborts running missions and waits for them and the workers, or ctx.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.stop()
	done := make(chan struct{})
	go func() { m.wg.Wait(); m.workerWG.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// NormalizeBudget applies defaults and rejects values above the hard limits.
func NormalizeBudget(b Budget) (Budget, error) {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&b.MaxSteps, 5)
	def(&b.MaxDurationSecs, 3600)
	def(&b.MaxPlannerCalls, 20)
	def(&b.MaxRepeats, 1)
	def(&b.MaxFailures, 2)
	def(&b.MaxTokens, DefaultMaxTokens)
	if b.MaxBlast == "" {
		b.MaxBlast = "low"
	}
	switch {
	case b.MaxSteps < 1 || b.MaxSteps > HardMaxSteps:
		return b, fmt.Errorf("%w: max_steps must be 1..%d", ErrInvalid, HardMaxSteps)
	case b.MaxDurationSecs < 60 || time.Duration(b.MaxDurationSecs)*time.Second > HardMaxDuration:
		return b, fmt.Errorf("%w: max_duration_seconds must be 60..%d", ErrInvalid, int(HardMaxDuration/time.Second))
	case b.MaxPlannerCalls < 1 || b.MaxPlannerCalls > HardMaxPlannerCall:
		return b, fmt.Errorf("%w: max_planner_calls must be 1..%d", ErrInvalid, HardMaxPlannerCall)
	case b.MaxRepeats < 1 || b.MaxRepeats > HardMaxRepeats:
		return b, fmt.Errorf("%w: max_repeats_per_inject must be 1..%d", ErrInvalid, HardMaxRepeats)
	case b.MaxFailures < 1 || b.MaxFailures > HardMaxFailures:
		return b, fmt.Errorf("%w: max_consecutive_failures must be 1..%d", ErrInvalid, HardMaxFailures)
	case b.MaxTokens < 1000 || b.MaxTokens > HardMaxTokens:
		return b, fmt.Errorf("%w: max_tokens must be 1000..%d", ErrInvalid, HardMaxTokens)
	case math.IsNaN(b.MaxCostUSD) || math.IsInf(b.MaxCostUSD, 0) || b.MaxCostUSD < 0 || b.MaxCostUSD > HardMaxCostUSD:
		return b, fmt.Errorf("%w: max_cost_usd must be 0..%d", ErrInvalid, HardMaxCostUSD)
	case b.MaxBlast != "low" && b.MaxBlast != "medium":
		return b, fmt.Errorf("%w: max_blast_radius must be low or medium (high is never autonomous)", ErrInvalid)
	}
	return b, nil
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

// Start validates and launches a mission in the background.
func (m *Manager) Start(ctx context.Context, req StartRequest) (*storage.Mission, error) {
	const op = "agent.Start"
	goal := strings.TrimSpace(req.Goal)
	switch {
	case strings.TrimSpace(req.Actor.Username) == "":
		return nil, fmt.Errorf("%s: %w: actor is required", op, ErrInvalid)
	case goal == "" || len(goal) > 500:
		return nil, fmt.Errorf("%s: %w: goal must be 1..500 characters", op, ErrInvalid)
	case req.Mode != orchestrator.ModeMeasure && req.Mode != orchestrator.ModeExecute:
		return nil, fmt.Errorf("%s: %w: mode must be measure or execute", op, ErrInvalid)
	case !inList(m.opt.Scope.CanaryHosts, req.TargetHost):
		return nil, fmt.Errorf("%s: %w: host %q is outside the canary scope", op, ErrInvalid, req.TargetHost)
	}
	b, err := NormalizeBudget(req.Budget)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	host := strings.ToLower(strings.TrimSpace(req.TargetHost))

	m.mu.Lock()
	if _, busy := m.byHost[host]; busy {
		m.mu.Unlock()
		return nil, fmt.Errorf("%s: %w", op, ErrBusy)
	}
	if len(m.cancels) >= m.opt.MaxMissions {
		m.mu.Unlock()
		return nil, fmt.Errorf("%s: %w: too many missions running", op, ErrBusy)
	}
	mis := &storage.Mission{Goal: goal, TargetHost: strings.TrimSpace(req.TargetHost), Mode: req.Mode, DryRun: req.DryRun,
		Planner: m.planner.Name(), Budget: budgetMap(b), InitiatedBy: req.Actor.Username}
	if err := m.st.InsertMission(ctx, mis); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	mctx, cancel := context.WithCancel(m.base)
	m.cancels[mis.ID] = cancel
	m.ctxs[mis.ID] = mctx
	m.byHost[host] = mis.ID
	m.mu.Unlock()

	m.audit(ctx, mis.ID, "mission_started", req.Actor.Username, map[string]any{
		"goal": goal, "target_host": mis.TargetHost, "mode": mis.Mode, "dry_run": mis.DryRun,
		"planner": mis.Planner, "budget": mis.Budget})
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.loop(mctx, mis, b)
		cancel()
		m.mu.Lock()
		delete(m.cancels, mis.ID)
		delete(m.ctxs, mis.ID)
		delete(m.byHost, host)
		m.mu.Unlock()
	}()
	return mis, nil
}

// Abort stops a running mission and its current campaign.
func (m *Manager) Abort(ctx context.Context, id uuid.UUID, actor orchestrator.Actor) error {
	mis, err := m.st.GetMission(ctx, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if mis.Status != StatusRunning {
		return ErrFinished
	}
	m.audit(ctx, id, "mission_abort_requested", actor.Username, nil)
	m.mu.Lock()
	cancel, ok := m.cancels[id]
	m.mu.Unlock()
	if ok {
		cancel() // the loop records "aborted" and aborts its campaign
		return nil
	}
	// Not running in this process (orphan): close it directly.
	if err := m.st.FinishMission(ctx, id, StatusAborted, "aborted by "+actor.Username, mis.Usage); err != nil && !errors.Is(err, storage.ErrNotPending) {
		return err
	}
	m.closeIntents(ctx, id, "mission aborted by "+actor.Username)
	return nil
}

// RecoverOrphans marks missions left "running" by a crashed process as errored.
func (m *Manager) RecoverOrphans(ctx context.Context) (int, error) {
	run, err := m.st.ListRunningMissions(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	m.mu.Lock()
	active := map[uuid.UUID]bool{}
	for id := range m.cancels {
		active[id] = true
	}
	m.mu.Unlock()
	for _, mis := range run {
		if active[mis.ID] {
			continue
		}
		if err := m.st.FinishMission(ctx, mis.ID, StatusError, "process restarted while mission was running", mis.Usage); err == nil {
			n++
			// An intent in flight when the process died is closed, never re-run:
			// whether its campaign fired is unknown, and a fire is never retried.
			m.closeIntents(ctx, mis.ID, "orphaned: process restarted")
		}
	}
	return n, nil
}

// closeIntents cancels the still-active intents of a finished mission.
func (m *Manager) closeIntents(ctx context.Context, id uuid.UUID, reason string) {
	if n, err := m.st.CancelMissionIntents(context.WithoutCancel(ctx), id, reason); err != nil {
		slog.Warn("agent: cancel intents", "mission", id, "err", err)
	} else if n > 0 {
		m.audit(ctx, id, "mission_intents_cancelled", "agent", map[string]any{"count": n, "reason": reason})
	}
}

func budgetMap(b Budget) map[string]any {
	out := map[string]any{"max_steps": b.MaxSteps, "max_duration_seconds": b.MaxDurationSecs,
		"max_planner_calls": b.MaxPlannerCalls, "max_repeats_per_inject": b.MaxRepeats,
		"max_consecutive_failures": b.MaxFailures, "max_blast_radius": b.MaxBlast, "max_tokens": b.MaxTokens}
	if b.MaxCostUSD > 0 {
		out["max_cost_usd"] = b.MaxCostUSD
	}
	return out
}

func (m *Manager) audit(ctx context.Context, id uuid.UUID, action, actor string, payload map[string]any) {
	if m.au == nil {
		return
	}
	if _, err := m.au.Log(ctx, "mission", id.String(), action, actor, payload); err != nil {
		slog.WarnContext(ctx, "agent: audit failed", "mission", id, "action", action, "err", err)
	}
}
