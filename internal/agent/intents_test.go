package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

func TestEveryRunDecisionLeavesAClosedIntentLinkedToItsCampaign(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh", Rationale: "first"}, {Action: ActionRun, InjectID: "whoami", Rationale: "second"}}}
	r := newRig(pl, defaultCat, Options{})
	r.run.verdicts["whoami"] = "miss"
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 2 }))
	final(t, r, mis.ID)
	in := r.st.intentsOf(mis.ID)
	if len(in) != 2 {
		t.Fatalf("intents = %+v", in)
	}
	for i, want := range []struct{ inject, status, outcome string }{{"psh", "done", "detected"}, {"whoami", "done", "miss"}} {
		x := in[i]
		if x.InjectID != want.inject || x.Status != want.status || x.Outcome == nil || *x.Outcome != want.outcome ||
			x.CampaignID == nil || x.ClaimedBy == nil || !strings.HasPrefix(*x.ClaimedBy, "agent:") || x.Seq != i+1 {
			t.Errorf("intent %d = %+v", i, x)
		}
	}
}

func TestFailedAndSkippedRunsCloseTheIntentAsFailed(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{})
	r.run.submitErr = errors.New("openaev down")
	mis, _ := r.m.Start(context.Background(), req(nil))
	final(t, r, mis.ID)
	in := r.st.intentsOf(mis.ID)
	if len(in) != 1 || in[0].Status != "failed" || in[0].CampaignID != nil {
		t.Errorf("intent = %+v", in)
	}
}

// A second mission (or any other writer) holding an active intent for the same
// host+inject makes the decision a duplicate: nothing is submitted.
func TestDuplicateActiveIntentIsRejectedAndNeverRuns(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}, {Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{})
	stale := &storage.Intent{MissionID: uuid.New(), Seq: 1, InjectID: "psh", TargetHost: "CANARY-01"}
	_ = r.st.InsertIntent(context.Background(), stale) // e.g. left by another mission
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxFailures = 2 }))
	m := final(t, r, mis.ID)
	if len(r.run.submits) != 0 {
		t.Fatalf("a duplicate intent was run: %+v", r.run.submits)
	}
	if m.Status != StatusError || !r.au.has("mission_intent_duplicate") {
		t.Errorf("status=%s actions=%v", m.Status, r.au.actions)
	}
	if got := m.Usage["rejected_decisions"]; got == nil || got.(int) < 1 {
		t.Errorf("usage = %v", m.Usage)
	}
}

// If the ledger cannot be written the step does not run: the audit trail is not optional.
func TestLedgerFailureBlocksTheRun(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}
	r := newRig(pl, defaultCat, Options{})
	r.st.intentErr = errors.New("db down")
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxFailures = 1 }))
	final(t, r, mis.ID)
	if len(r.run.submits) != 0 || !r.au.has("mission_intent_failed") {
		t.Errorf("submits=%d actions=%v", len(r.run.submits), r.au.actions)
	}
}

func TestEndingAMissionCancelsLeftoverIntents(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(nil))
	final(t, r, mis.ID) // planner stops immediately
	// A queued leftover (as if a worker died between admission and claim) must be closed at finish.
	m2 := &storage.Mission{Goal: "g", TargetHost: "canary-02", Mode: "execute", Planner: "p", InitiatedBy: "a"}
	_ = r.st.InsertMission(context.Background(), m2)
	_ = r.st.InsertIntent(context.Background(), &storage.Intent{MissionID: m2.ID, Seq: 1, InjectID: "psh", TargetHost: "canary-02"})
	if err := r.m.Abort(context.Background(), m2.ID, orchestrator.Actor{Username: "x"}); err != nil { // orphan abort path
		t.Fatal(err)
	}
	in := r.st.intentsOf(m2.ID)
	if len(in) != 1 || in[0].Status != "cancelled" {
		t.Errorf("intent = %+v", in)
	}
}

// Restart: an intent that was in flight is closed, never re-run, and the
// freed (host, inject) pair does not block a new mission.
func TestRecoverOrphansClosesInFlightIntentsWithoutRerunning(t *testing.T) {
	r := newRig(&scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}, defaultCat, Options{})
	ctx := context.Background()
	dead := &storage.Mission{Goal: "g", TargetHost: "canary-01", Mode: "execute", Planner: "p", InitiatedBy: "a"}
	_ = r.st.InsertMission(ctx, dead)
	_ = r.st.InsertIntent(ctx, &storage.Intent{MissionID: dead.ID, Seq: 1, InjectID: "psh", TargetHost: "canary-01"})
	_, _ = r.st.ClaimIntent(ctx, dead.ID, "agent:dead") // was claimed when the process died
	_ = r.st.InsertIntent(ctx, &storage.Intent{MissionID: dead.ID, Seq: 2, InjectID: "dll", TargetHost: "canary-01"})

	if n, err := r.m.RecoverOrphans(ctx); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, x := range r.st.intentsOf(dead.ID) {
		if x.Status != "cancelled" || x.Outcome == nil || !strings.Contains(*x.Outcome, "orphaned") {
			t.Errorf("intent not closed: %+v", x)
		}
	}
	if len(r.run.submits) != 0 {
		t.Fatalf("recovery fired a campaign: %+v", r.run.submits)
	}
	// A new mission on the same host may now run the same inject exactly once.
	mis, err := r.m.Start(ctx, req(nil))
	if err != nil {
		t.Fatal(err)
	}
	final(t, r, mis.ID)
	if len(r.run.submits) != 1 || r.run.submits[0].InjectID != "psh" {
		t.Errorf("submits = %+v", r.run.submits)
	}
}

// Two hosts run in parallel with the stateless heuristic planner. Both walk the
// same injects, which is legal because dedup is per (host, inject): each ledger
// is complete and neither mission sees the other's intents.
func TestTwoHostsRunInParallelWithIsolatedLedgers(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	r.m = New(r.st, r.run, defaultCat, Heuristic{}, r.au, Options{Scope: r.m.opt.Scope, PollInterval: r.m.opt.PollInterval, MaxMissions: 2})
	ctx := context.Background()
	m1, err := r.m.Start(ctx, req(func(s *StartRequest) { s.TargetHost = "canary-01"; s.Budget.MaxSteps = 2 }))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := r.m.Start(ctx, req(func(s *StartRequest) { s.TargetHost = "canary-02"; s.Budget.MaxSteps = 2 }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.Start(ctx, req(func(s *StartRequest) { s.TargetHost = "canary-01" })); !errors.Is(err, ErrBusy) {
		t.Errorf("a second mission on a busy host must be refused: %v", err)
	}
	r.m.Wait()
	for _, mis := range []*storage.Mission{m1, m2} {
		got, _ := r.st.GetMission(ctx, mis.ID)
		if got.Status != StatusExhausted {
			t.Errorf("%s status = %s (%v)", mis.TargetHost, got.Status, got.StopReason)
		}
		in := r.st.intentsOf(mis.ID)
		if len(in) != 2 {
			t.Fatalf("%s ledger = %+v", mis.TargetHost, in)
		}
		for _, x := range in {
			if !strings.EqualFold(x.TargetHost, mis.TargetHost) || x.Status != "done" || x.CampaignID == nil {
				t.Errorf("%s ledger = %+v", mis.TargetHost, x)
			}
		}
	}
	if len(r.run.submits) != 4 {
		t.Errorf("submits = %d, want 2 per host", len(r.run.submits))
	}
}

func (a *fakeAudit) has(action string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.actions {
		if x == action {
			return true
		}
	}
	return false
}
