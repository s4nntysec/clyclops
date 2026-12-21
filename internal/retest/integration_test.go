package retest

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

func realStore(t *testing.T) (*storage.Store, *pgxpool.Pool) {
	t.Helper()
	dbURL := os.Getenv("CYCLOPS_TEST_DB_URL")
	if dbURL == "" {
		t.Skip("CYCLOPS_TEST_DB_URL not set; skipping PostgreSQL integration test")
	}
	u, err := url.Parse(dbURL)
	if err != nil || !strings.Contains(strings.TrimPrefix(u.Path, "/"), "test") {
		t.Fatalf("refusing to wipe database %q: name must contain \"test\"", u.Path)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if err := storage.Migrate(dbURL); err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(ctx, dbURL, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	p2, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p2.Close)
	return s, p2
}

// storeRunner stands in for the orchestrator: it creates a real campaign row.
type storeRunner struct {
	st  *storage.Store
	ids []uuid.UUID
}

func (r *storeRunner) Submit(ctx context.Context, q orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
	c := &storage.Campaign{TechniqueID: "T1059.001", InjectID: q.InjectID, TargetHost: q.TargetHost, Status: "planned",
		Mode: q.Mode, InitiatedBy: q.Actor.Username, Metadata: map[string]any{"dry_run": false}}
	if err := r.st.InsertCampaign(ctx, c); err != nil {
		return nil, err
	}
	_ = r.st.UpdateCampaignStatus(ctx, c.ID, "running", storage.CampaignUpdate{})
	r.ids = append(r.ids, c.ID)
	return &orchestrator.SubmitResult{Campaign: c}, nil
}
func (r *storeRunner) Abort(context.Context, uuid.UUID, orchestrator.Actor) error { return nil }

// The acceptance path of Phase 5: rule_gap -> Sigma -> promoted -> retest -> fixed, against real SQL.
func TestGapToPromotedRuleToFixedOverPostgres(t *testing.T) {
	st, _ := realStore(t)
	ctx := context.Background()

	// 1. a real miss produced a rule_gap with a drafted Sigma rule
	base := &storage.Campaign{TechniqueID: "T1059.001", InjectID: "psh", TargetHost: "canary-01", Status: "planned", Mode: "execute", InitiatedBy: "alice"}
	_ = st.InsertCampaign(ctx, base)
	miss := "miss"
	_ = st.UpdateCampaignStatus(ctx, base.ID, "completed", storage.CampaignUpdate{Verdict: &miss})
	v := &storage.Verdict{CampaignID: base.ID, TechniqueID: base.TechniqueID, InjectID: "psh", TargetHost: "canary-01",
		T0: time.Now().UTC(), TQueried: time.Now().UTC(), Verdict: "miss", SIEMQuery: "q"}
	_ = st.InsertVerdict(ctx, v)
	gap := &storage.Gap{CampaignID: base.ID, VerdictID: v.ID, TechniqueID: base.TechniqueID, GapType: "rule_gap", Description: "no rule"}
	_ = st.InsertGap(ctx, gap)
	rule := &storage.SigmaRule{TechniqueID: base.TechniqueID, Title: "r", SigmaYAML: "title: x"}
	_ = st.InsertSigmaRule(ctx, rule)
	_ = st.LinkGapToSigmaRule(ctx, gap.ID, rule.ID)

	run := &storeRunner{st: st}
	cat := fakeCat{"psh": catalog.InjectSpec{ID: "psh", Approved: true, BlastRadius: "low"}}
	au := &fakeAudit{}
	rt := New(st, run, cat, au, Options{DeployDelay: time.Millisecond, StillGapRetry: time.Millisecond, InconclusiveWait: time.Millisecond})

	// 2. nothing happens while the rule is only approved
	_ = st.UpdateSigmaRuleStatus(ctx, rule.ID, "approved", storage.SigmaRuleUpdate{})
	rt.Tick(ctx)
	if len(run.ids) != 0 {
		t.Fatal("retest ran before the rule was promoted")
	}

	// 3. promotion schedules, launches
	by, pr := "bob", "https://git.example/pr/1"
	if err := st.TransitionSigmaRuleStatus(ctx, rule.ID, []string{"approved"}, "promoted", storage.SigmaRuleUpdate{PromotedBy: &by, PRURL: &pr}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	rt.Tick(ctx)
	if len(run.ids) != 1 {
		t.Fatalf("launches = %d", len(run.ids))
	}
	list, _ := st.ListRetests(ctx, 10)
	if len(list) != 1 || list[0].Status != "running" || list[0].CampaignID == nil || list[0].BaselineCampaignID != base.ID {
		t.Fatalf("%+v", list)
	}

	// 4. first re-measurement: still a miss -> still open, retried
	_ = st.UpdateCampaignStatus(ctx, run.ids[0], "completed", storage.CampaignUpdate{Verdict: &miss})
	rt.Tick(ctx)
	list, _ = st.ListRetests(ctx, 10)
	if list[0].Status != "running" && list[0].Status != "pending" || list[0].Attempts < 1 {
		t.Fatalf("after miss: %+v", list[0])
	}
	if gaps, _ := st.ListGapsByCampaign(ctx, base.ID); gaps[0].Resolved {
		t.Fatal("a gap that is still open was resolved")
	}

	// 5. the rule now works: detected -> fixed, gap resolved
	time.Sleep(10 * time.Millisecond)
	rt.Tick(ctx) // relaunch (second attempt)
	if len(run.ids) != 2 {
		t.Fatalf("launches = %d", len(run.ids))
	}
	det := "detected"
	_ = st.UpdateCampaignStatus(ctx, run.ids[1], "completed", storage.CampaignUpdate{Verdict: &det})
	rt.Tick(ctx)
	got, _ := st.GetRetest(ctx, list[0].ID)
	if got.Status != "fixed" || got.LastResult == nil || *got.LastResult != "fixed" || got.Attempts != 2 {
		t.Fatalf("%+v", got)
	}
	if gaps, _ := st.ListGapsByCampaign(ctx, base.ID); !gaps[0].Resolved {
		t.Fatal("gap not resolved after a detected re-measurement")
	}
	m, _ := st.RetestMetrics(ctx)
	if m.Fixed != 1 || m.MeanSecondsToClose == nil {
		t.Errorf("%+v", m)
	}
	for _, a := range []string{"retest_scheduled", "retest_launched", "retest_pending", "retest_fixed"} {
		if !au.has(a) {
			t.Errorf("audit trail lacks %s: %v", a, au.actions)
		}
	}
	// 6. closed for good
	rt.Tick(ctx)
	if len(run.ids) != 2 {
		t.Error("a fixed retest was run again")
	}
}
