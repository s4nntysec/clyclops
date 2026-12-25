package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// ---- fakes ----

type fakeStore struct {
	mu        sync.Mutex
	missions  map[uuid.UUID]*storage.Mission
	steps     []*storage.MissionStep
	campaigns map[uuid.UUID]*storage.Campaign
	gaps      map[uuid.UUID][]storage.Gap
	intents   []*storage.Intent
	intentErr error // injected failure for InsertIntent
	usage     []storage.LLMUsage
	lessons   []*storage.Lesson

	// insertMissionHook, if set, runs at the start of InsertMission. A test uses
	// it to park Start inside the insert while it still holds m.mu.
	insertMissionHook func()
}

func newStore() *fakeStore {
	return &fakeStore{missions: map[uuid.UUID]*storage.Mission{}, campaigns: map[uuid.UUID]*storage.Campaign{}, gaps: map[uuid.UUID][]storage.Gap{}}
}
func (f *fakeStore) InsertMission(_ context.Context, m *storage.Mission) error {
	if f.insertMissionHook != nil {
		f.insertMissionHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m.ID, m.Status = uuid.New(), "running"
	cp := *m
	f.missions[m.ID] = &cp
	return nil
}
func (f *fakeStore) GetMission(_ context.Context, id uuid.UUID) (*storage.Mission, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.missions[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	cp := *m
	return &cp, nil
}
func (f *fakeStore) ListMissions(context.Context, int) ([]storage.Mission, error) { return nil, nil }
func (f *fakeStore) UpdateMissionUsage(_ context.Context, id uuid.UUID, u map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.missions[id].Usage = u
	return nil
}
func (f *fakeStore) FinishMission(_ context.Context, id uuid.UUID, status, reason string, u map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.missions[id]
	if !ok {
		return storage.ErrNotFound
	}
	if m.Status != "running" {
		return storage.ErrNotPending
	}
	m.Status, m.StopReason, m.Usage = status, &reason, u
	return nil
}
func (f *fakeStore) InsertMissionStep(_ context.Context, st *storage.MissionStep) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	st.ID = uuid.New()
	cp := *st
	f.steps = append(f.steps, &cp)
	return nil
}
func (f *fakeStore) UpdateMissionStepOutcome(_ context.Context, id uuid.UUID, o string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.steps {
		if s.ID == id {
			s.Outcome = &o
		}
	}
	return nil
}
func (f *fakeStore) ListMissionSteps(_ context.Context, id uuid.UUID) ([]storage.MissionStep, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.MissionStep
	for _, s := range f.steps {
		if s.MissionID == id {
			out = append(out, *s)
		}
	}
	return out, nil
}
func (f *fakeStore) ListRunningMissions(context.Context) ([]storage.Mission, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Mission
	for _, m := range f.missions {
		if m.Status == "running" {
			out = append(out, *m)
		}
	}
	return out, nil
}
func (f *fakeStore) GetCampaign(_ context.Context, id uuid.UUID) (*storage.Campaign, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.campaigns[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	cp := *c
	return &cp, nil
}
func (f *fakeStore) GetVerdictByCampaign(context.Context, uuid.UUID) (*storage.Verdict, error) {
	return nil, storage.ErrNotFound
}
func (f *fakeStore) ListGapsByCampaign(_ context.Context, id uuid.UUID) ([]storage.Gap, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gaps[id], nil
}

// fakeRunner finishes campaigns immediately with a scripted verdict per inject.
type fakeRunner struct {
	st        *fakeStore
	mu        sync.Mutex
	verdicts  map[string]string // inject -> verdict; "" => stays planned (waiting approval)
	submits   []orchestrator.SubmitRequest
	aborted   []uuid.UUID
	submitErr error
	gapFor    map[string]string
	// entered/release synchronise concurrent-submit tests: Submit signals
	// entered, then waits for release (or ctx) before completing the campaign.
	entered chan struct{}
	release chan struct{}
}

func (r *fakeRunner) Submit(ctx context.Context, req orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
	r.mu.Lock()
	r.submits = append(r.submits, req)
	if r.submitErr != nil {
		err := r.submitErr
		r.mu.Unlock()
		return nil, err
	}
	entered, release := r.entered, r.release
	r.mu.Unlock()
	if entered != nil {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := &storage.Campaign{ID: uuid.New(), InjectID: req.InjectID, TargetHost: req.TargetHost, Status: "planned", Mode: req.Mode}
	if v, ok := r.verdicts[req.InjectID]; !ok || v != "" {
		if !ok {
			v = "detected"
		}
		c.Status, c.Verdict = "completed", &v
		if req.DryRun {
			c.Metadata = map[string]any{"dry_run": true}
			c.Verdict = nil
		}
	}
	r.st.mu.Lock()
	r.st.campaigns[c.ID] = c
	if g, ok := r.gapFor[req.InjectID]; ok {
		r.st.gaps[c.ID] = []storage.Gap{{GapType: g}}
	}
	r.st.mu.Unlock()
	return &orchestrator.SubmitResult{Campaign: c}, nil
}
func (r *fakeRunner) Abort(_ context.Context, id uuid.UUID, _ orchestrator.Actor) error {
	r.mu.Lock()
	r.aborted = append(r.aborted, id)
	r.mu.Unlock()
	r.st.mu.Lock()
	if c := r.st.campaigns[id]; c != nil && c.Status == "planned" {
		c.Status = "aborted"
	}
	r.st.mu.Unlock()
	return nil
}

type fakeCat []catalog.InjectSpec

func (c fakeCat) ListApproved() []catalog.InjectSpec { return c }

type scripted struct {
	decisions []Decision
	err       error
	calls     int
	seen      []State
	usesLLM   bool
}

func (s *scripted) Name() string  { return "scripted" }
func (s *scripted) UsesLLM() bool { return s.usesLLM }
func (s *scripted) Next(_ context.Context, st State) (Decision, error) {
	s.calls++
	s.seen = append(s.seen, st)
	if s.err != nil {
		return Decision{}, s.err
	}
	if len(s.decisions) == 0 {
		return Decision{Action: ActionStop, Rationale: "done"}, nil
	}
	d := s.decisions[0]
	s.decisions = s.decisions[1:]
	return d, nil
}

type fakeAudit struct {
	mu      sync.Mutex
	actions []string
}

func (a *fakeAudit) Log(_ context.Context, _, _, action, _ string, _ map[string]any) (*auditlog.Entry, error) {
	a.mu.Lock()
	a.actions = append(a.actions, action)
	a.mu.Unlock()
	return nil, nil
}

func spec(id, tech, tactic, blast string) catalog.InjectSpec {
	return catalog.InjectSpec{ID: id, TechniqueID: tech, TechniqueName: id, Tactic: tactic, BlastRadius: blast, Approved: true}
}

type rig struct {
	st  *fakeStore
	run *fakeRunner
	pl  *scripted
	au  *fakeAudit
	m   *Manager
}

func newRig(pl *scripted, cat fakeCat, opt Options) *rig {
	st := newStore()
	r := &rig{st: st, run: &fakeRunner{st: st, verdicts: map[string]string{}, gapFor: map[string]string{}}, pl: pl, au: &fakeAudit{}}
	opt.Scope = config.ScopeConfig{CanaryHosts: []string{"canary-01", "Canary-02"}}
	if opt.PollInterval == 0 {
		opt.PollInterval = time.Millisecond
	}
	r.m = New(st, r.run, cat, pl, r.au, opt)
	return r
}

var defaultCat = fakeCat{
	spec("psh", "T1059.001", "execution", "low"),
	spec("dll", "T1055.001", "defense_evasion", "medium"),
	spec("wipe", "T1485", "impact", "high"),
	spec("whoami", "T1033", "discovery", "low"),
}

func req(mut func(*StartRequest)) StartRequest {
	r := StartRequest{Goal: "cobrir execution", TargetHost: "canary-01", Mode: "execute", Actor: orchestrator.Actor{Username: "alice", Role: "operator"}}
	if mut != nil {
		mut(&r)
	}
	return r
}

func final(t *testing.T, r *rig, id uuid.UUID) *storage.Mission {
	t.Helper()
	r.m.Wait()
	m, err := r.st.GetMission(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// ---- tests ----

func TestMissionRunsPlannerChoicesThenStops(t *testing.T) {
	pl := &scripted{decisions: []Decision{
		{Action: ActionRun, InjectID: "psh", Rationale: "start"},
		{Action: ActionRun, InjectID: "whoami", Rationale: "next"},
		{Action: ActionStop, Rationale: "enough"},
	}}
	r := newRig(pl, defaultCat, Options{})
	r.run.verdicts["psh"] = "miss"
	r.run.gapFor["psh"] = "telemetry_gap"
	mis, err := r.m.Start(context.Background(), req(nil))
	if err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if m.Status != StatusCompleted {
		t.Fatalf("status = %s (%v)", m.Status, m.StopReason)
	}
	steps, _ := r.st.ListMissionSteps(context.Background(), mis.ID)
	if len(steps) != 3 || steps[0].Action != "run" || *steps[0].InjectID != "psh" || *steps[0].Outcome != "miss [telemetry_gap]" || steps[2].Action != "stop" {
		t.Fatalf("steps = %+v", steps)
	}
	// The second planner call saw the first result and only its own list.
	if len(pl.seen[1].History) != 1 || pl.seen[1].History[0].Outcome != "miss" || pl.seen[1].History[0].GapTypes[0] != "telemetry_gap" {
		t.Errorf("history = %+v", pl.seen[1].History)
	}
	for _, s := range r.run.submits {
		if s.Actor.Username == "alice" || !strings.HasPrefix(s.Actor.Username, "agent:") || s.TargetHost != "canary-01" {
			t.Errorf("submit = %+v", s)
		}
	}
	if !strings.Contains(strings.Join(r.au.actions, ","), "mission_started") || !strings.Contains(strings.Join(r.au.actions, ","), "mission_completed") {
		t.Errorf("audit = %v", r.au.actions)
	}
}

func TestPlannerCannotPickOutsideTheComputedList(t *testing.T) {
	pl := &scripted{decisions: []Decision{
		{Action: ActionRun, InjectID: "wipe"},           // high blast: never offered
		{Action: ActionRun, InjectID: "dll"},            // medium but budget ceiling is low
		{Action: ActionRun, InjectID: "rm -rf / ; psh"}, // not an id
	}}
	r := newRig(pl, defaultCat, Options{})
	mis, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxFailures = 4 }))
	if err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if len(r.run.submits) != 0 {
		t.Fatalf("a rejected decision was executed: %+v", r.run.submits)
	}
	for _, c := range pl.seen[0].Candidates {
		if c.ID == "wipe" || c.ID == "dll" {
			t.Errorf("candidate %s must not be offered", c.ID)
		}
	}
	if m.Status != StatusError && m.Status != StatusCompleted {
		t.Errorf("status = %s", m.Status)
	}
	if m.Usage["rejected_decisions"] != 3 {
		t.Errorf("usage = %v", m.Usage)
	}
}

func TestMediumBlastOnlyWhenBudgetAllowsAndHighNever(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "dll"}}}
	r := newRig(pl, defaultCat, Options{})
	mis, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxBlast = "medium" }))
	if err != nil {
		t.Fatal(err)
	}
	final(t, r, mis.ID)
	if len(r.run.submits) != 1 || r.run.submits[0].InjectID != "dll" {
		t.Errorf("submits = %+v", r.run.submits)
	}
	ids := map[string]bool{}
	for _, c := range pl.seen[0].Candidates {
		ids[c.ID] = true
	}
	if ids["wipe"] || !ids["dll"] {
		t.Errorf("candidates = %v", ids)
	}
	if _, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxBlast = "high" })); !errors.Is(err, ErrInvalid) {
		t.Errorf("high accepted: %v", err)
	}
}

func TestStepBudgetExhaustsAndRepeatsAreCapped(t *testing.T) {
	var ds []Decision
	for i := 0; i < 10; i++ {
		ds = append(ds, Decision{Action: ActionRun, InjectID: "psh"})
	}
	r := newRig(&scripted{decisions: ds}, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 2; s.Budget.MaxRepeats = 3 }))
	m := final(t, r, mis.ID)
	if m.Status != StatusExhausted || len(r.run.submits) != 2 {
		t.Errorf("status=%s submits=%d", m.Status, len(r.run.submits))
	}
	// repeat cap: after MaxRepeats runs an inject is no longer offered
	r2 := newRig(&scripted{decisions: ds}, fakeCat{spec("psh", "T1059.001", "execution", "low")}, Options{})
	mis2, _ := r2.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 10; s.Budget.MaxRepeats = 2 }))
	m2 := final(t, r2, mis2.ID)
	if len(r2.run.submits) != 2 || m2.Status != StatusCompleted {
		t.Errorf("submits=%d status=%s", len(r2.run.submits), m2.Status)
	}
}

func TestPlannerErrorsStopTheMission(t *testing.T) {
	pl := &scripted{err: errors.New("llm down")}
	r := newRig(pl, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(nil))
	m := final(t, r, mis.ID)
	if m.Status != StatusError || pl.calls != 2 || len(r.run.submits) != 0 {
		t.Errorf("status=%s calls=%d", m.Status, pl.calls)
	}
}

func TestPlannerCallBudgetAndTimeBudget(t *testing.T) {
	pl := &scripted{err: errors.New("x")}
	r := newRig(pl, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxPlannerCalls = 1; s.Budget.MaxFailures = 5 }))
	if m := final(t, r, mis.ID); m.Status != StatusExhausted || pl.calls != 1 {
		t.Errorf("status=%s calls=%d", m.Status, pl.calls)
	}
	now := time.Now()
	clock := &now
	r2 := newRig(&scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}, {Action: ActionRun, InjectID: "whoami"}}}, defaultCat,
		Options{Now: func() time.Time { n := *clock; *clock = clock.Add(2 * time.Hour); return n }})
	mis2, _ := r2.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxDurationSecs = 3600 }))
	if m := final(t, r2, mis2.ID); m.Status != StatusExhausted || !strings.Contains(*m.StopReason, "time") {
		t.Errorf("status=%s %v", m.Status, m.StopReason)
	}
}

func TestSubmitFailuresCountAndStop(t *testing.T) {
	var ds []Decision
	for _, id := range []string{"psh", "whoami", "dll"} {
		ds = append(ds, Decision{Action: ActionRun, InjectID: id})
	}
	r := newRig(&scripted{decisions: ds}, defaultCat, Options{})
	r.run.submitErr = errors.New("scope violation")
	mis, _ := r.m.Start(context.Background(), req(nil))
	m := final(t, r, mis.ID)
	if m.Status != StatusError || len(r.run.submits) != 2 {
		t.Errorf("status=%s submits=%d", m.Status, len(r.run.submits))
	}
	steps, _ := r.st.ListMissionSteps(context.Background(), mis.ID)
	if len(steps) != 2 || !strings.HasPrefix(*steps[0].Outcome, "error:") {
		t.Errorf("steps=%+v", steps)
	}
}

func TestApprovalTimeoutAbortsTheCampaignAndSkips(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{CampaignTimeout: 20 * time.Millisecond})
	r.run.verdicts["psh"] = "" // stays planned: nobody approves
	mis, _ := r.m.Start(context.Background(), req(nil))
	m := final(t, r, mis.ID)
	if len(r.run.aborted) != 1 {
		t.Errorf("aborted = %v", r.run.aborted)
	}
	steps, _ := r.st.ListMissionSteps(context.Background(), mis.ID)
	if *steps[0].Outcome != "skipped" {
		t.Errorf("outcome = %v", *steps[0].Outcome)
	}
	_ = m
}

func TestHumanAbortStopsMissionAndCampaign(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{})
	r.run.verdicts["psh"] = ""
	mis, _ := r.m.Start(context.Background(), req(nil))
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.run.mu.Lock()
		n := len(r.run.submits)
		r.run.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := r.m.Abort(context.Background(), mis.ID, orchestrator.Actor{Username: "bob"}); err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if m.Status != StatusAborted || len(r.run.aborted) != 1 {
		t.Errorf("status=%s aborted=%v", m.Status, r.run.aborted)
	}
	if err := r.m.Abort(context.Background(), mis.ID, orchestrator.Actor{Username: "bob"}); !errors.Is(err, ErrFinished) {
		t.Errorf("second abort = %v", err)
	}
	if err := r.m.Abort(context.Background(), uuid.New(), orchestrator.Actor{Username: "bob"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown abort = %v", err)
	}
}

func TestStartValidation(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	for name, mut := range map[string]func(*StartRequest){
		"no goal":    func(s *StartRequest) { s.Goal = "  " },
		"long goal":  func(s *StartRequest) { s.Goal = strings.Repeat("a", 501) },
		"bad mode":   func(s *StartRequest) { s.Mode = "yolo" },
		"no actor":   func(s *StartRequest) { s.Actor.Username = "" },
		"off scope":  func(s *StartRequest) { s.TargetHost = "dc01" },
		"empty host": func(s *StartRequest) { s.TargetHost = "" },
		"steps":      func(s *StartRequest) { s.Budget.MaxSteps = 26 },
		"duration":   func(s *StartRequest) { s.Budget.MaxDurationSecs = 5 * 3600 },
		"calls":      func(s *StartRequest) { s.Budget.MaxPlannerCalls = 61 },
		"repeats":    func(s *StartRequest) { s.Budget.MaxRepeats = 4 },
		"failures":   func(s *StartRequest) { s.Budget.MaxFailures = 6 },
		"negative":   func(s *StartRequest) { s.Budget.MaxSteps = -1 },
	} {
		if _, err := r.m.Start(context.Background(), req(mut)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(r.st.missions) != 0 {
		t.Error("invalid request stored a mission")
	}
}

func TestOneMissionPerHostAndGlobalCap(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{MaxMissions: 1})
	r.run.verdicts["psh"] = ""
	mis, err := r.m.Start(context.Background(), req(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.TargetHost = "CANARY-01" })); !errors.Is(err, ErrBusy) {
		t.Errorf("same host = %v", err)
	}
	if _, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.TargetHost = "canary-02" })); !errors.Is(err, ErrBusy) {
		t.Errorf("cap = %v", err)
	}
	_ = r.m.Abort(context.Background(), mis.ID, orchestrator.Actor{Username: "a"})
	final(t, r, mis.ID)
	if _, err := r.m.Start(context.Background(), req(nil)); err != nil {
		t.Errorf("host not released: %v", err)
	}
	_ = r.m.Shutdown(context.Background())
}

func TestDryRunMissionAndNoCandidates(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.DryRun = true }))
	final(t, r, mis.ID)
	if !r.run.submits[0].DryRun {
		t.Error("dry run not propagated")
	}
	steps, _ := r.st.ListMissionSteps(context.Background(), mis.ID)
	if *steps[0].Outcome != "dry_run" {
		t.Errorf("outcome = %v", *steps[0].Outcome)
	}
	r2 := newRig(&scripted{}, fakeCat{spec("wipe", "T1485", "impact", "high")}, Options{})
	mis2, _ := r2.m.Start(context.Background(), req(nil))
	if m := final(t, r2, mis2.ID); m.Status != StatusCompleted || r2.pl.calls != 0 {
		t.Errorf("status=%s calls=%d", m.Status, r2.pl.calls)
	}
}

func TestRecoverOrphansAndShutdown(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	orphan := &storage.Mission{Goal: "g", TargetHost: "canary-01", Mode: "execute", Planner: "p", InitiatedBy: "a"}
	_ = r.st.InsertMission(context.Background(), orphan)
	if n, err := r.m.RecoverOrphans(context.Background()); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if m, _ := r.st.GetMission(context.Background(), orphan.ID); m.Status != StatusError {
		t.Errorf("status = %s", m.Status)
	}
	// aborting an orphan (not running in this process) closes it directly
	o2 := &storage.Mission{Goal: "g", TargetHost: "canary-01", Mode: "execute", Planner: "p", InitiatedBy: "a"}
	_ = r.st.InsertMission(context.Background(), o2)
	if err := r.m.Abort(context.Background(), o2.ID, orchestrator.Actor{Username: "x"}); err != nil {
		t.Fatal(err)
	}
	if m, _ := r.st.GetMission(context.Background(), o2.ID); m.Status != StatusAborted {
		t.Errorf("status = %s", m.Status)
	}
}

func TestHeuristicPlanner(t *testing.T) {
	h := Heuristic{}
	cands := []Candidate{
		{ID: "disc", TechniqueID: "T1033", Tactic: "discovery"},
		{ID: "psh", TechniqueID: "T1059.001", Tactic: "execution"},
		{ID: "ev", TechniqueID: "T1055", Tactic: "defense_evasion", TimesRun: 1, LastVerdict: "miss"},
		{ID: "ok", TechniqueID: "T1003", Tactic: "credential_access", TimesRun: 1, LastVerdict: "detected"},
	}
	d, _ := h.Next(context.Background(), State{Goal: "foco em discovery", Candidates: cands})
	if d.Action != ActionRun || d.InjectID != "disc" {
		t.Errorf("goal match: %+v", d)
	}
	d, _ = h.Next(context.Background(), State{Goal: "geral", Candidates: cands})
	if d.InjectID != "psh" {
		t.Errorf("kill-chain order: %+v", d)
	}
	d, _ = h.Next(context.Background(), State{Goal: "x", Candidates: cands[2:]})
	if d.Action != ActionRun || d.InjectID != "ev" || !strings.Contains(d.Rationale, "retest") {
		t.Errorf("retest: %+v", d)
	}
	d, _ = h.Next(context.Background(), State{Goal: "x", Candidates: cands[3:]})
	if d.Action != ActionStop {
		t.Errorf("stop: %+v", d)
	}
	if h.Name() != "heuristic" {
		t.Error(h.Name())
	}
}

func TestNormalizeBudgetDefaults(t *testing.T) {
	b, err := NormalizeBudget(Budget{})
	if err != nil || b.MaxSteps != 5 || b.MaxBlast != "low" || b.MaxRepeats != 1 {
		t.Errorf("%+v %v", b, err)
	}
}

func TestPlatformFilterOffersOnlyInjectsForTheHostOS(t *testing.T) {
	cat := fakeCat{
		{ID: "w1", TechniqueID: "T1033", Tactic: "discovery", BlastRadius: "low", Approved: true, Platform: "windows"},
		{ID: "l1", TechniqueID: "T1087", Tactic: "discovery", BlastRadius: "low", Approved: true, Platform: "linux"},
		{ID: "a1", TechniqueID: "T1082", Tactic: "discovery", BlastRadius: "low", Approved: true, Platform: "any"},
		{ID: "u1", TechniqueID: "T1057", Tactic: "discovery", BlastRadius: "low", Approved: true},
	}
	ids := func(pl *scripted) map[string]bool {
		out := map[string]bool{}
		for _, c := range pl.seen[0].Candidates {
			out[c.ID] = true
		}
		return out
	}
	pl := &scripted{}
	r := newRig(pl, cat, Options{HostPlatform: func(context.Context, string) (string, error) { return "Linux", nil }})
	mis, _ := r.m.Start(context.Background(), req(nil))
	final(t, r, mis.ID)
	if got := ids(pl); got["w1"] || !got["l1"] || !got["a1"] || !got["u1"] {
		t.Errorf("linux host candidates = %v", got)
	}
	// unknown platform (error) => no filtering, mission still runs
	pl2 := &scripted{}
	r2 := newRig(pl2, cat, Options{HostPlatform: func(context.Context, string) (string, error) { return "", errors.New("down") }})
	mis2, _ := r2.m.Start(context.Background(), req(nil))
	final(t, r2, mis2.ID)
	if got := ids(pl2); len(got) != 4 {
		t.Errorf("unfiltered candidates = %v", got)
	}
}

// ---- intent ledger fake (mirrors the SQL rules) ----

func (f *fakeStore) InsertIntent(_ context.Context, i *storage.Intent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.intentErr != nil {
		return f.intentErr
	}
	for _, x := range f.intents {
		active := x.Status == "queued" || x.Status == "claimed"
		if (active && strings.EqualFold(x.TargetHost, i.TargetHost) && x.InjectID == i.InjectID) ||
			(x.MissionID == i.MissionID && x.Seq == i.Seq) {
			return storage.ErrDuplicate
		}
	}
	i.ID, i.Status = uuid.New(), "queued"
	if i.Priority == 0 {
		i.Priority = 5
	}
	if i.CreatedAt.IsZero() {
		i.CreatedAt = time.Now()
	}
	cp := *i
	f.intents = append(f.intents, &cp)
	return nil
}
func (f *fakeStore) ClaimIntent(_ context.Context, mid uuid.UUID, worker string) (*storage.Intent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.intents {
		if x.MissionID == mid && x.Status == "queued" {
			x.Status, x.ClaimedBy = "claimed", &worker
			cp := *x
			return &cp, nil
		}
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) ClaimNextIntent(_ context.Context, missionIDs []uuid.UUID, worker string) (*storage.Intent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	allowed := map[uuid.UUID]bool{}
	for _, id := range missionIDs {
		allowed[id] = true
	}
	var best *storage.Intent
	for _, x := range f.intents {
		if x.Status != "queued" || !allowed[x.MissionID] {
			continue
		}
		if best == nil || x.Priority > best.Priority ||
			(x.Priority == best.Priority && (x.CreatedAt.Before(best.CreatedAt) ||
				(x.CreatedAt.Equal(best.CreatedAt) && x.Seq < best.Seq))) {
			best = x
		}
	}
	if best == nil {
		return nil, storage.ErrNotFound
	}
	best.Status, best.ClaimedBy = "claimed", &worker
	cp := *best
	return &cp, nil
}
func (f *fakeStore) RecordLLMUsage(_ context.Context, u *storage.LLMUsage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u.ID = uuid.New()
	u.CreatedAt = time.Now()
	f.usage = append(f.usage, *u)
	return nil
}
func (f *fakeStore) SumLLMUsageSince(_ context.Context, since time.Time) (storage.LLMUsageSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s storage.LLMUsageSummary
	for _, u := range f.usage {
		if u.CreatedAt.Before(since) {
			continue
		}
		s.Calls++
		s.TokensIn += u.TokensIn
		s.TokensOut += u.TokensOut
		s.CostUSD += u.CostUSD
	}
	return s, nil
}
func (f *fakeStore) UpsertLesson(_ context.Context, l *storage.Lesson) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.lessons {
		if x.Host == l.Host && x.TechniqueID == l.TechniqueID && x.InjectID == l.InjectID && x.Kind == l.Kind {
			x.Observations++
			x.Text, x.Confidence, x.Evidence, x.SourceID = l.Text, l.Confidence, l.Evidence, l.SourceID
			*l = *x
			return nil
		}
	}
	l.ID, l.Observations, l.CreatedAt, l.UpdatedAt = uuid.New(), 1, time.Now(), time.Now()
	cp := *l
	f.lessons = append(f.lessons, &cp)
	return nil
}
func (f *fakeStore) ListLessons(_ context.Context, host string, limit int) ([]storage.Lesson, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Lesson
	for _, l := range f.lessons {
		if host != "" && !strings.EqualFold(l.Host, host) {
			continue
		}
		out = append(out, *l)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
func (f *fakeStore) AttachIntentCampaign(_ context.Context, id, cid uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.intents {
		if x.ID == id && x.Status == "claimed" {
			x.CampaignID = &cid
			return nil
		}
	}
	return storage.ErrNotPending
}
func (f *fakeStore) FinishIntent(_ context.Context, id uuid.UUID, status, outcome string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.intents {
		if x.ID == id && (x.Status == "queued" || x.Status == "claimed") {
			x.Status, x.Outcome = status, &outcome
			return nil
		}
	}
	return storage.ErrNotPending
}
func (f *fakeStore) CancelMissionIntents(_ context.Context, mid uuid.UUID, reason string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, x := range f.intents {
		if x.MissionID == mid && (x.Status == "queued" || x.Status == "claimed") {
			x.Status, x.Outcome = "cancelled", &reason
			n++
		}
	}
	return n, nil
}

// ---- Publish must not block behind Start's lock (hot-path liveness) ----

// TestPublishNeverBlocksBehindStartDBInsert pins down why the waiters have their
// own lock: Start holds m.mu across the mission insert, and Publish runs on the
// orchestrator's hot path. If they shared a lock, a slow insert would stall
// every progress event.
func TestPublishNeverBlocksBehindStartDBInsert(t *testing.T) {
	r := newRig(&scripted{decisions: []Decision{{Action: ActionStop}}}, defaultCat, Options{})
	entered := make(chan struct{})
	release := make(chan struct{})
	r.st.insertMissionHook = func() { close(entered); <-release }

	started := make(chan struct{})
	go func() {
		_, _ = r.m.Start(context.Background(), req(nil))
		close(started)
	}()
	<-entered // Start is now parked inside InsertMission, holding m.mu

	done := make(chan struct{})
	go func() {
		r.m.Publish(uuid.NewString(), orchestrator.Event{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Publish blocked behind Start's mission insert: waiters must not share the lock Start holds across I/O")
	}
	close(release)
	<-started
	r.m.Wait()
}

// TestPublishIsRaceFreeWithConcurrentSubscribeUnsubscribe exercises Publish
// against churning subscribers. unsubscribe rewrites the waiters slice in place,
// so Publish must iterate over its own copy, not the stored slice. Run with -race.
func TestPublishIsRaceFreeWithConcurrentSubscribeUnsubscribe(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	id := uuid.New()

	stop := make(chan struct{})
	var pub sync.WaitGroup
	pub.Add(1)
	go func() {
		defer pub.Done()
		for {
			select {
			case <-stop:
				return
			default:
				r.m.Publish(id.String(), orchestrator.Event{})
			}
		}
	}()

	var subs sync.WaitGroup
	for i := 0; i < 8; i++ {
		subs.Add(1)
		go func() {
			defer subs.Done()
			for j := 0; j < 1000; j++ {
				_, unsub := r.m.subscribe(id)
				unsub()
			}
		}()
	}
	subs.Wait()
	close(stop)
	pub.Wait()
}

func (f *fakeStore) intentsOf(mid uuid.UUID) []storage.Intent {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Intent
	for _, x := range f.intents {
		if x.MissionID == mid {
			out = append(out, *x)
		}
	}
	return out
}
