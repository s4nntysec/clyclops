package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// completedCampaign inserts a finished campaign with a verdict (and a gap for it).
func completedCampaign(t *testing.T, s *Store, host, verdict, gapType string) (*Campaign, *Gap) {
	t.Helper()
	ctx := context.Background()
	c := &Campaign{TechniqueID: "T1059.001", InjectID: "psh", TargetHost: host, Status: "planned", Mode: "execute", InitiatedBy: "alice"}
	if err := s.InsertCampaign(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateCampaignStatus(ctx, c.ID, "completed", CampaignUpdate{Verdict: &verdict}); err != nil {
		t.Fatal(err)
	}
	v := &Verdict{CampaignID: c.ID, TechniqueID: c.TechniqueID, InjectID: c.InjectID, TargetHost: host,
		T0: time.Now().UTC(), TQueried: time.Now().UTC(), Verdict: verdict, SIEMQuery: "q"}
	if err := s.InsertVerdict(ctx, v); err != nil {
		t.Fatal(err)
	}
	g := &Gap{CampaignID: c.ID, VerdictID: v.ID, TechniqueID: c.TechniqueID, GapType: gapType, Description: "d"}
	if err := s.InsertGap(ctx, g); err != nil {
		t.Fatal(err)
	}
	return c, g
}

func rule(t *testing.T, s *Store, gap *Gap, status string) *SigmaRule {
	t.Helper()
	ctx := context.Background()
	r := &SigmaRule{TechniqueID: "T1059.001", Title: "r", SigmaYAML: "title: x"}
	if err := s.InsertSigmaRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkGapToSigmaRule(ctx, gap.ID, r.ID); err != nil {
		t.Fatal(err)
	}
	if status != "draft" {
		if err := s.UpdateSigmaRuleStatus(ctx, r.ID, status, SigmaRuleUpdate{}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestRetestCandidatesNeedAPromotedRuleAndARealBaseline(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	_, promoted := completedCampaign(t, s, "canary-01", "miss", "rule_gap")
	_, draft := completedCampaign(t, s, "canary-01", "miss", "rule_gap")
	_, telemetry := completedCampaign(t, s, "canary-01", "miss", "telemetry_gap")
	_, detected := completedCampaign(t, s, "canary-01", "detected", "tuning_gap") // baseline was not a gap
	_, resolved := completedCampaign(t, s, "canary-01", "partial", "rule_silent")
	rule(t, s, promoted, "promoted")
	rule(t, s, draft, "approved")
	rule(t, s, telemetry, "promoted")
	rule(t, s, detected, "promoted")
	rule(t, s, resolved, "promoted")
	if err := s.ResolveGap(ctx, resolved.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListRetestCandidates(ctx, 100)
	if err != nil || len(got) != 1 || got[0].GapID != promoted.ID || got[0].Mode != "execute" || got[0].InjectID != "psh" ||
		got[0].Host != "canary-01" || got[0].PromotedAt.IsZero() {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRetestLifecycleOverPostgres(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	base, gap := completedCampaign(t, s, "canary-01", "miss", "rule_gap")
	r := rule(t, s, gap, "promoted")
	cand, _ := s.ListRetestCandidates(ctx, 10)
	c := cand[0]
	rt := &Retest{SigmaRuleID: c.RuleID, GapID: c.GapID, BaselineCampaignID: base.ID, InjectID: c.InjectID, TechniqueID: c.TechniqueID,
		TargetHost: c.Host, Mode: c.Mode, NotBefore: time.Now().Add(time.Hour)}
	if ok, err := s.InsertRetest(ctx, rt); !ok || err != nil || rt.Status != "pending" {
		t.Fatalf("insert: %v %v %+v", ok, err, rt)
	}
	dup := *rt
	if ok, err := s.InsertRetest(ctx, &dup); ok || err != nil {
		t.Fatalf("a second retest for the same (gap, rule) must be a quiet no-op: %v %v", ok, err)
	}
	if left, _ := s.ListRetestCandidates(ctx, 10); len(left) != 0 {
		t.Error("candidate still offered after scheduling")
	}
	if due, _ := s.ClaimDueRetests(ctx, 5); len(due) != 0 {
		t.Fatal("claimed before not_before")
	}
	if err := s.RetestNow(ctx, rt.ID); err != nil {
		t.Fatal(err)
	}
	due, err := s.ClaimDueRetests(ctx, 5)
	if err != nil || len(due) != 1 || due[0].Status != "running" || due[0].Attempts != 1 || due[0].StartedAt == nil {
		t.Fatalf("%+v %v", due, err)
	}
	if err := s.RetestNow(ctx, rt.ID); !errors.Is(err, ErrNotPending) {
		t.Errorf("RetestNow on a running retest: %v", err)
	}
	if again, _ := s.ClaimDueRetests(ctx, 5); len(again) != 0 {
		t.Fatal("a running retest was claimed again")
	}
	rc := completedCampaignOnly(t, s)
	if err := s.AttachRetestCampaign(ctx, rt.ID, rc.ID); err != nil {
		t.Fatal(err)
	}
	// busy host: refund the attempt and retry later
	later := time.Now().Add(-time.Second)
	if err := s.SettleRetest(ctx, rt.ID, RetestUpdate{Status: "pending", NotBefore: &later, Note: "busy", Refund: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetRetest(ctx, rt.ID); got.Status != "pending" || got.Attempts != 0 || got.FinishedAt != nil {
		t.Fatalf("after refund %+v", got)
	}
	if due, _ = s.ClaimDueRetests(ctx, 5); len(due) != 1 || due[0].Attempts != 1 || due[0].CampaignID != nil {
		t.Fatalf("second claim %+v", due)
	}
	fixed := "fixed"
	if err := s.SettleRetest(ctx, rt.ID, RetestUpdate{Status: "fixed", LastResult: &fixed, Note: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SettleRetest(ctx, rt.ID, RetestUpdate{Status: "still_gap"}); !errors.Is(err, ErrNotPending) {
		t.Errorf("a settled retest must not change: %v", err)
	}
	if err := s.SettleRetest(ctx, rt.ID, RetestUpdate{Status: "bogus"}); err == nil {
		t.Error("invalid status accepted")
	}
	if got, _ := s.GetRetest(ctx, rt.ID); got.Status != "fixed" || got.LastResult == nil || *got.LastResult != "fixed" || got.FinishedAt == nil || got.SigmaRuleID != r.ID {
		t.Fatalf("%+v", got)
	}

	m, err := s.RetestMetrics(ctx)
	if err != nil || m.Fixed != 1 || m.Pending != 0 || m.MeanSecondsToClose == nil || *m.MeanSecondsToClose < 0 || m.Regressions != 0 {
		t.Fatalf("%+v %v", m, err)
	}
	// regression: the same inject on the same host is a real miss AFTER the fix
	time.Sleep(20 * time.Millisecond)
	completedCampaign(t, s, "CANARY-01", "miss", "rule_gap")
	if m, _ = s.RetestMetrics(ctx); m.Regressions != 1 {
		t.Errorf("regressions = %d", m.Regressions)
	}
	if list, _ := s.ListRetests(ctx, 10); len(list) != 1 {
		t.Errorf("list = %d", len(list))
	}
	if err := s.ResolveGap(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown gap: %v", err)
	}
}

func completedCampaignOnly(t *testing.T, s *Store) *Campaign {
	t.Helper()
	c, _ := completedCampaign(t, s, "canary-02", "detected", "tuning_gap")
	return c
}

func TestConcurrentClaimsNeverShareARetest(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	const n = 8
	for i := 0; i < n; i++ {
		base, gap := completedCampaign(t, s, "canary-01", "miss", "rule_gap")
		r := rule(t, s, gap, "promoted")
		rt := &Retest{SigmaRuleID: r.ID, GapID: gap.ID, BaselineCampaignID: base.ID, InjectID: "psh", TechniqueID: "T1",
			TargetHost: "canary-01", Mode: "execute", NotBefore: time.Now().Add(-time.Minute)}
		if _, err := s.InsertRetest(ctx, rt); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	got := map[uuid.UUID]int{}
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows, err := s.ClaimDueRetests(ctx, 2)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			for _, r := range rows {
				got[r.ID]++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(got) != n {
		t.Fatalf("claimed %d of %d", len(got), n)
	}
	for id, c := range got {
		if c != 1 {
			t.Errorf("%s claimed %d times", id, c)
		}
	}
}

func TestCountExecutionsOnlyCountsNoisyRuns(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	mk := func(host, mode string, dry bool, status string, started bool) {
		c := &Campaign{TechniqueID: "T1", InjectID: "psh", TargetHost: host, Status: "planned", Mode: mode, InitiatedBy: "a", Metadata: map[string]any{"dry_run": dry}}
		if err := s.InsertCampaign(ctx, c); err != nil {
			t.Fatal(err)
		}
		if started {
			now := time.Now()
			_ = s.UpdateCampaignStatus(ctx, c.ID, "running", CampaignUpdate{T0: &now})
		}
		if status != "planned" {
			_ = s.UpdateCampaignStatus(ctx, c.ID, status, CampaignUpdate{})
		}
	}
	mk("canary-01", "execute", false, "planned", false)  // waiting for approval: counts (it will make noise)
	mk("Canary-01", "execute", false, "completed", true) // counts, host match is case-insensitive
	mk("canary-02", "execute", false, "error", true)     // started then failed: may have fired, counts
	mk("canary-01", "execute", true, "completed", true)  // dry run
	mk("canary-01", "measure", false, "completed", true) // measure mode
	mk("canary-01", "execute", false, "aborted", false)  // aborted before it started: no noise
	since := time.Now().Add(-time.Hour)
	if n, err := s.CountExecutions(ctx, since, ""); err != nil || n != 3 {
		t.Errorf("all hosts = %d, %v", n, err)
	}
	if n, _ := s.CountExecutions(ctx, since, "CANARY-01"); n != 2 {
		t.Errorf("canary-01 = %d", n)
	}
	if n, _ := s.CountExecutions(ctx, time.Now().Add(time.Minute), ""); n != 0 {
		t.Errorf("future window = %d", n)
	}
}
