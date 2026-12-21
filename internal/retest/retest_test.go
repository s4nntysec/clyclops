package retest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeStore struct {
	mu        sync.Mutex
	cands     []storage.RetestCandidate
	retests   map[uuid.UUID]*storage.Retest
	campaigns map[uuid.UUID]*storage.Campaign
	resolved  map[uuid.UUID]bool
	now       func() time.Time
}

func newStore() *fakeStore {
	return &fakeStore{retests: map[uuid.UUID]*storage.Retest{}, campaigns: map[uuid.UUID]*storage.Campaign{},
		resolved: map[uuid.UUID]bool{}, now: time.Now}
}

func (f *fakeStore) ListRetestCandidates(context.Context, int) ([]storage.RetestCandidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.RetestCandidate
	for _, c := range f.cands {
		dup := false
		for _, t := range f.retests {
			dup = dup || (t.GapID == c.GapID && t.SigmaRuleID == c.RuleID)
		}
		if !dup {
			out = append(out, c)
		}
	}
	return out, nil
}
func (f *fakeStore) InsertRetest(_ context.Context, t *storage.Retest) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.retests {
		if x.GapID == t.GapID && x.SigmaRuleID == t.SigmaRuleID {
			return false, nil
		}
	}
	t.ID, t.Status = uuid.New(), "pending"
	cp := *t
	f.retests[t.ID] = &cp
	return true, nil
}
func (f *fakeStore) ClaimDueRetests(_ context.Context, limit int) ([]storage.Retest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Retest
	for _, t := range f.retests {
		if t.Status == "pending" && !t.NotBefore.After(f.now()) && len(out) < limit {
			t.Status, t.Attempts = "running", t.Attempts+1
			n := f.now()
			t.StartedAt, t.CampaignID = &n, nil
			out = append(out, *t)
		}
	}
	return out, nil
}
func (f *fakeStore) AttachRetestCampaign(_ context.Context, id, cid uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := f.retests[id]; t != nil && t.Status == "running" {
		t.CampaignID = &cid
		return nil
	}
	return storage.ErrNotPending
}
func (f *fakeStore) SettleRetest(_ context.Context, id uuid.UUID, u storage.RetestUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.retests[id]
	if t == nil || t.Status != "running" {
		return storage.ErrNotPending
	}
	t.Status, t.Note = u.Status, u.Note
	if u.LastResult != nil {
		t.LastResult = u.LastResult
	}
	if u.NotBefore != nil {
		t.NotBefore = *u.NotBefore
	}
	if u.Refund {
		t.Attempts--
	}
	return nil
}
func (f *fakeStore) ListRunningRetests(context.Context) ([]storage.Retest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Retest
	for _, t := range f.retests {
		if t.Status == "running" {
			out = append(out, *t)
		}
	}
	return out, nil
}
func (f *fakeStore) GetCampaign(_ context.Context, id uuid.UUID) (*storage.Campaign, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.campaigns[id]; c != nil {
		cp := *c
		return &cp, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) ResolveGap(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolved[id] = true
	return nil
}

type fakeRunner struct {
	st      *fakeStore
	submits []orchestrator.SubmitRequest
	aborts  []uuid.UUID
	err     error
}

func (f *fakeRunner) Submit(_ context.Context, r orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.submits = append(f.submits, r)
	c := &storage.Campaign{ID: uuid.New(), InjectID: r.InjectID, TargetHost: r.TargetHost, Status: "running", Mode: r.Mode}
	f.st.mu.Lock()
	f.st.campaigns[c.ID] = c
	f.st.mu.Unlock()
	return &orchestrator.SubmitResult{Campaign: c}, nil
}
func (f *fakeRunner) Abort(_ context.Context, id uuid.UUID, _ orchestrator.Actor) error {
	f.aborts = append(f.aborts, id)
	f.st.mu.Lock()
	f.st.campaigns[id].Status = "aborted"
	f.st.mu.Unlock()
	return nil
}

type fakeCat map[string]catalog.InjectSpec

func (c fakeCat) Get(id string) (*catalog.InjectSpec, error) {
	if s, ok := c[id]; ok {
		return &s, nil
	}
	return nil, errors.New("unknown")
}

type fakeAudit struct{ actions []string }

func (a *fakeAudit) Log(_ context.Context, _, _, action, _ string, _ map[string]any) (*auditlog.Entry, error) {
	a.actions = append(a.actions, action)
	return nil, nil
}
func (a *fakeAudit) has(x string) bool {
	for _, y := range a.actions {
		if y == x {
			return true
		}
	}
	return false
}

type rig struct {
	st  *fakeStore
	run *fakeRunner
	au  *fakeAudit
	r   *Retester
	t   time.Time
}

func newRig(opt Options) *rig {
	st := newStore()
	rg := &rig{st: st, run: &fakeRunner{st: st}, au: &fakeAudit{}, t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cat := fakeCat{"psh": {ID: "psh", Approved: true, BlastRadius: "low", TechniqueID: "T1059.001"},
		"dump": {ID: "dump", Approved: true, BlastRadius: "high", TechniqueID: "T1003"},
		"old":  {ID: "old", Approved: false, BlastRadius: "low", TechniqueID: "T1"}}
	rg.r = New(st, rg.run, cat, rg.au, opt)
	rg.r.now = func() time.Time { return rg.t }
	st.now = func() time.Time { return rg.t }
	return rg
}

func (g *rig) cand(inject string) storage.RetestCandidate {
	c := storage.RetestCandidate{GapID: uuid.New(), RuleID: uuid.New(), BaselineCampaignID: uuid.New(), InjectID: inject,
		TechniqueID: "T1", Host: "canary-01", Mode: "execute", PromotedAt: g.t}
	g.st.cands = append(g.st.cands, c)
	return c
}

func (g *rig) only(t *testing.T) *storage.Retest {
	t.Helper()
	if len(g.st.retests) != 1 {
		t.Fatalf("retests = %d", len(g.st.retests))
	}
	for _, x := range g.st.retests {
		return x
	}
	return nil
}

func (g *rig) finish(c *storage.Campaign, status, verdict string, dry bool) {
	c.Status = status
	if verdict != "" {
		c.Verdict = &verdict
	}
	if dry {
		c.Metadata = map[string]any{"dry_run": true}
	}
}

func TestClassify(t *testing.T) {
	v := func(s string) *string { return &s }
	for _, c := range []struct {
		name string
		c    *storage.Campaign
		want string
	}{
		{"detected", &storage.Campaign{Status: "completed", Verdict: v("detected")}, Fixed},
		{"miss", &storage.Campaign{Status: "completed", Verdict: v("miss")}, StillGap},
		{"partial", &storage.Campaign{Status: "completed", Verdict: v("partial")}, StillGap},
		{"inconclusive", &storage.Campaign{Status: "completed", Verdict: v("inconclusive")}, Inconclusive},
		{"dry run detected proves nothing", &storage.Campaign{Status: "completed", Verdict: v("detected"), Metadata: map[string]any{"dry_run": true}}, Inconclusive},
		{"aborted", &storage.Campaign{Status: "aborted", Verdict: v("detected")}, Inconclusive},
		{"error", &storage.Campaign{Status: "error"}, Inconclusive},
		{"no verdict", &storage.Campaign{Status: "completed"}, Inconclusive},
		{"nil", nil, Inconclusive},
	} {
		if got := Classify(c.c); got != c.want {
			t.Errorf("%s: %s want %s", c.name, got, c.want)
		}
	}
}

func TestSyncIsIdempotentAndWaitsForDeployDelay(t *testing.T) {
	g := newRig(Options{DeployDelay: 4 * time.Hour})
	c := g.cand("psh")
	for i := 0; i < 3; i++ {
		if _, err := g.r.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	x := g.only(t)
	if x.GapID != c.GapID || x.Mode != "execute" || !x.NotBefore.Equal(g.t.Add(4*time.Hour)) || !g.au.has("retest_scheduled") {
		t.Errorf("%+v", x)
	}
	if n, _ := g.r.Launch(context.Background()); n != 0 || len(g.run.submits) != 0 {
		t.Fatal("launched before the rule could be deployed")
	}
	g.t = g.t.Add(4*time.Hour + time.Minute)
	if n, _ := g.r.Launch(context.Background()); n != 1 || len(g.run.submits) != 1 {
		t.Fatalf("launch: %d %+v", n, g.run.submits)
	}
	s := g.run.submits[0]
	if s.Actor.Username != "retester" || s.InjectID != "psh" || s.TargetHost != "canary-01" || s.Mode != "execute" || s.DryRun {
		t.Errorf("submit = %+v", s)
	}
}

func TestDetectedAfterPromotionClosesTheGap(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute})
	c := g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	g.r.Launch(ctx)
	x := g.only(t)
	if x.Status != "running" || x.CampaignID == nil {
		t.Fatalf("%+v", x)
	}
	g.r.Reconcile(ctx) // campaign still running: nothing happens
	if x.Status != "running" || g.st.resolved[c.GapID] {
		t.Fatal("settled before the campaign ended")
	}
	g.finish(g.st.campaigns[*x.CampaignID], "completed", "detected", false)
	g.r.Reconcile(ctx)
	if x.Status != Fixed || !g.st.resolved[c.GapID] || *x.LastResult != Fixed || !g.au.has("retest_fixed") {
		t.Errorf("%+v resolved=%v", x, g.st.resolved)
	}
	g.r.Reconcile(ctx) // settling is applied once
	g.r.Tick(ctx)
	if len(g.run.submits) != 1 {
		t.Errorf("a closed retest was run again: %d", len(g.run.submits))
	}
}

func TestStillGapRetriesThenClosesAfterMaxAttempts(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, StillGapRetry: 24 * time.Hour, MaxAttempts: 2})
	c := g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	for attempt := 1; attempt <= 2; attempt++ {
		g.t = g.t.Add(25 * time.Hour)
		if n, _ := g.r.Launch(ctx); n != 1 {
			t.Fatalf("attempt %d not launched", attempt)
		}
		x := g.only(t)
		g.finish(g.st.campaigns[*x.CampaignID], "completed", "miss", false)
		g.r.Reconcile(ctx)
		if attempt == 1 && (x.Status != "pending" || *x.LastResult != StillGap) {
			t.Fatalf("after attempt 1: %+v", x)
		}
		if attempt == 2 && (x.Status != StillGap || !strings.Contains(x.Note, "attempt 2 of 2")) {
			t.Fatalf("after attempt 2: %+v", x)
		}
	}
	if g.st.resolved[c.GapID] {
		t.Error("a gap that is still open was resolved")
	}
	g.t = g.t.Add(100 * time.Hour)
	if n, _ := g.r.Launch(ctx); n != 0 {
		t.Error("closed retest launched again")
	}
}

func TestInconclusiveRunsAreRetriedNotCounted(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, InconclusiveWait: time.Hour})
	c := g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	g.r.Launch(ctx)
	x := g.only(t)
	g.finish(g.st.campaigns[*x.CampaignID], "completed", "detected", true) // dry run
	g.r.Reconcile(ctx)
	if x.Status != "pending" || *x.LastResult != Inconclusive || g.st.resolved[c.GapID] {
		t.Fatalf("%+v", x)
	}
	if !x.NotBefore.Equal(g.t.Add(time.Hour)) {
		t.Errorf("not_before = %v", x.NotBefore)
	}
}

func TestHighBlastUnapprovedAndUnknownInjectsAreNeverSubmitted(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute})
	g.cand("dump")
	g.cand("old")
	g.cand("gone")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	g.r.Launch(ctx)
	g.r.Launch(ctx)
	if len(g.run.submits) != 0 {
		t.Fatalf("submitted %+v", g.run.submits)
	}
	notes := ""
	for _, x := range g.st.retests {
		if x.Status != "cancelled" {
			t.Errorf("%s = %s", x.InjectID, x.Status)
		}
		notes += x.Note + "|"
	}
	if !strings.Contains(notes, "above the unattended ceiling") || !strings.Contains(notes, "no longer in the approved catalog") {
		t.Errorf("notes = %s", notes)
	}
}

func TestMaxBlastLowRefusesMedium(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, MaxBlast: "low"})
	g.r.cat.(fakeCat)["med"] = catalog.InjectSpec{ID: "med", Approved: true, BlastRadius: "medium"}
	g.cand("med")
	g.r.Sync(context.Background())
	g.t = g.t.Add(time.Hour)
	g.r.Launch(context.Background())
	if len(g.run.submits) != 0 {
		t.Error("medium blast ran with a low ceiling")
	}
}

func TestBusyHostDoesNotConsumeAnAttempt(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, BusyWait: 10 * time.Minute, MaxAttempts: 1})
	g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	g.run.err = fmt.Errorf("x: %w", orchestrator.ErrHostBusy)
	g.r.Launch(ctx)
	x := g.only(t)
	if x.Status != "pending" || x.Attempts != 0 || !x.NotBefore.Equal(g.t.Add(10*time.Minute)) {
		t.Fatalf("%+v", x)
	}
	g.run.err = nil
	g.t = g.t.Add(11 * time.Minute)
	g.r.Launch(ctx)
	if x.Status != "running" || len(g.run.submits) != 1 {
		t.Errorf("%+v", x)
	}
}

func TestSubmitFailureRetriesThenErrors(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, MaxAttempts: 2})
	g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.run.err = errors.New("openaev down")
	for i := 0; i < 2; i++ {
		g.t = g.t.Add(2 * time.Hour)
		g.r.Launch(ctx)
	}
	if x := g.only(t); x.Status != "error" || !strings.Contains(x.Note, "openaev down") {
		t.Errorf("%+v", x)
	}
}

func TestTimedOutCampaignIsAbortedAndRetriedLater(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute, RunTimeout: 24 * time.Hour})
	g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	g.r.Launch(ctx)
	x := g.only(t)
	g.t = g.t.Add(23 * time.Hour)
	g.r.Reconcile(ctx)
	if len(g.run.aborts) != 0 {
		t.Fatal("aborted too early")
	}
	g.t = g.t.Add(2 * time.Hour)
	g.r.Reconcile(ctx)
	if len(g.run.aborts) != 1 || x.Status != "pending" || *x.LastResult != Inconclusive {
		t.Errorf("aborts=%d %+v", len(g.run.aborts), x)
	}
}

func TestRetestOrphanedBeforeLinkIsNeverRerun(t *testing.T) {
	g := newRig(Options{DeployDelay: time.Minute})
	g.cand("psh")
	ctx := context.Background()
	g.r.Sync(ctx)
	g.t = g.t.Add(time.Hour)
	claimed, _ := g.st.ClaimDueRetests(ctx, 1) // process died right after the claim
	if len(claimed) != 1 {
		t.Fatal("setup")
	}
	g.t = g.t.Add(time.Hour)
	g.r.Reconcile(ctx)
	g.r.Tick(ctx)
	if x := g.only(t); x.Status != "error" || len(g.run.submits) != 0 {
		t.Errorf("%+v submits=%d", x, len(g.run.submits))
	}
}

func TestGovernorRefusalPostponesWithoutConsumingAnAttempt(t *testing.T) {
	for _, gerr := range []error{governor.ErrRateLimited, governor.ErrOutsideWindow} {
		g := newRig(Options{DeployDelay: time.Minute, BusyWait: 10 * time.Minute, MaxAttempts: 1})
		g.cand("psh")
		ctx := context.Background()
		g.r.Sync(ctx)
		g.t = g.t.Add(time.Hour)
		g.run.err = fmt.Errorf("orchestrator.Submit: %w (now Sat 03:00)", gerr)
		g.r.Launch(ctx)
		x := g.only(t)
		if x.Status != "pending" || x.Attempts != 0 || !x.NotBefore.Equal(g.t.Add(30*time.Minute)) {
			t.Errorf("%v: %+v", gerr, x)
		}
	}
}
