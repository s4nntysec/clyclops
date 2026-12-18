package storage

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/soow-sigma/cyclops/internal/auditlog"
)

// newStore connects to the database named by CYCLOPS_TEST_DB_URL, wipes the
// public schema and applies migrations. It skips when the variable is unset and
// refuses any database whose name does not contain "test" (the schema is
// dropped on every call). Tests in this package must not run in parallel.
func newStore(t *testing.T) *Store {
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
	if err := Migrate(dbURL); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	s, err := Open(ctx, dbURL, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func str(s string) *string { return &s }

func newCampaign(t *testing.T, s *Store) *Campaign {
	t.Helper()
	c := &Campaign{TechniqueID: "T1059.001", InjectID: "psh-encodedcmd", TargetHost: "canary-01",
		Status: "planned", Mode: "execute", InitiatedBy: "alice"}
	if err := s.InsertCampaign(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMigrateIsIdempotent(t *testing.T) {
	s := newStore(t)
	if err := Migrate(os.Getenv("CYCLOPS_TEST_DB_URL")); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if n, err := s.CountUsers(context.Background()); err != nil || n != 0 {
		t.Errorf("CountUsers = %d, %v", n, err)
	}
}

func TestCampaignLifecycle(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	c := newCampaign(t, s)
	if c.ID == uuid.Nil || c.CreatedAt.IsZero() {
		t.Fatalf("ID/CreatedAt not filled: %+v", c)
	}
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	mttd := 87
	err := s.UpdateCampaignStatus(ctx, c.ID, "completed", CampaignUpdate{T0: &t0, Verdict: str("detected"), MTTDSeconds: &mttd})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "completed" || *got.Verdict != "detected" || *got.MTTDSeconds != 87 || !got.T0.Equal(t0) {
		t.Errorf("unexpected campaign: %+v", got)
	}
	// COALESCE: a later update without fields must keep verdict/t0.
	if err := s.UpdateCampaignStatus(ctx, c.ID, "completed", CampaignUpdate{}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetCampaign(ctx, c.ID)
	if got.Verdict == nil || *got.Verdict != "detected" {
		t.Error("nil update field overwrote stored verdict")
	}
	if err := s.UpdateCampaignStatus(ctx, uuid.New(), "running", CampaignUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update unknown = %v, want ErrNotFound", err)
	}
	if _, err := s.GetCampaign(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("get unknown = %v, want ErrNotFound", err)
	}
}

func TestTransitionCampaignStatusIsAtomic(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	c := newCampaign(t, s)
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	end := t0.Add(5 * time.Minute)
	if err := s.TransitionCampaignStatus(ctx, c.ID, "planned", "running", CampaignUpdate{T0: &t0, TExpectedEnd: &end}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetCampaign(ctx, c.ID)
	if got.Status != "running" || got.T0 == nil || !got.T0.Equal(t0) || !got.TExpectedEnd.Equal(end) {
		t.Errorf("got %+v", got)
	}
	if err := s.TransitionCampaignStatus(ctx, c.ID, "planned", "running", CampaignUpdate{}); !errors.Is(err, ErrNotPending) {
		t.Errorf("second claim = %v, want ErrNotPending", err)
	}
	if err := s.TransitionCampaignStatus(ctx, uuid.New(), "planned", "running", CampaignUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v, want ErrNotFound", err)
	}

	// Many concurrent claimers: exactly one wins.
	c2 := newCampaign(t, s)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.TransitionCampaignStatus(ctx, c2.ID, "planned", "running", CampaignUpdate{}); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("%d claimers won, want exactly 1", wins)
	}
	v := "detected"
	m := 42
	if err := s.TransitionCampaignStatus(ctx, c.ID, "running", "completed", CampaignUpdate{Verdict: &v, MTTDSeconds: &m}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetCampaign(ctx, c.ID)
	if got.Status != "completed" || *got.Verdict != "detected" || *got.MTTDSeconds != 42 || got.T0 == nil {
		t.Errorf("t0 must survive later transitions: %+v", got)
	}
}

func TestCampaignCheckConstraints(t *testing.T) {
	s := newStore(t)
	c := &Campaign{TechniqueID: "T1", InjectID: "i", TargetHost: "h", Status: "bogus", Mode: "execute", InitiatedBy: "a"}
	if err := s.InsertCampaign(context.Background(), c); err == nil {
		t.Fatal("expected CHECK violation for invalid status")
	}
}

func TestListCampaignsFilterAndPaging(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	for i := 0; i < 3; i++ {
		newCampaign(t, s)
	}
	other := &Campaign{TechniqueID: "T1055.001", InjectID: "x", TargetHost: "canary-02", Status: "running", Mode: "measure", InitiatedBy: "bob"}
	if err := s.InsertCampaign(ctx, other); err != nil {
		t.Fatal(err)
	}
	items, total, err := s.ListCampaigns(ctx, "", "", 2, 0)
	if err != nil || total != 4 || len(items) != 2 {
		t.Fatalf("page1 = %d items, total %d, err %v", len(items), total, err)
	}
	items, total, _ = s.ListCampaigns(ctx, "running", "", 20, 0)
	if total != 1 || len(items) != 1 || items[0].ID != other.ID {
		t.Errorf("status filter wrong: %v total %d", items, total)
	}
	_, total, _ = s.ListCampaigns(ctx, "", "T1059.001", 20, 0)
	if total != 3 {
		t.Errorf("technique filter total = %d, want 3", total)
	}
}

func TestVerdictGapSigmaFlow(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	c := newCampaign(t, s)
	mttd := 12
	v := &Verdict{CampaignID: c.ID, TechniqueID: c.TechniqueID, InjectID: c.InjectID, TargetHost: c.TargetHost,
		T0: time.Now().UTC(), TQueried: time.Now().UTC(), Verdict: "miss", MTTDSeconds: &mttd,
		SIEMQuery: "q", EventsFound: []any{map[string]any{"id": "4688"}}}
	if err := s.InsertVerdict(ctx, v); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetVerdictByCampaign(ctx, c.ID)
	if err != nil || got.Verdict != "miss" || len(got.EventsFound) != 1 {
		t.Fatalf("verdict = %+v, %v", got, err)
	}
	if _, err := s.GetVerdictByCampaign(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}

	r := &SigmaRule{TechniqueID: c.TechniqueID, Title: "Detect PS", SigmaYAML: "title: x"}
	if err := s.InsertSigmaRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	if r.Status != "draft" || r.GeneratedBy != "cyclops" {
		t.Errorf("defaults not applied: %+v", r)
	}
	g := &Gap{CampaignID: c.ID, VerdictID: v.ID, TechniqueID: c.TechniqueID, GapType: "rule_gap",
		Description: "no rule", SigmaRuleID: &r.ID}
	if err := s.InsertGap(ctx, g); err != nil {
		t.Fatal(err)
	}
	gaps, err := s.ListGapsByCampaign(ctx, c.ID)
	if err != nil || len(gaps) != 1 || gaps[0].SigmaRuleID == nil || *gaps[0].SigmaRuleID != r.ID {
		t.Fatalf("gaps = %+v, %v", gaps, err)
	}
	bad := &Gap{CampaignID: c.ID, VerdictID: v.ID, TechniqueID: "T1", GapType: "nonsense", Description: "d"}
	if err := s.InsertGap(ctx, bad); err == nil {
		t.Error("expected CHECK violation for gap_type")
	}

	if err := s.UpdateSigmaRuleStatus(ctx, r.ID, "promoted", SigmaRuleUpdate{PromotedBy: str("admin"), PRURL: str("https://git/pr/1")}); err != nil {
		t.Fatal(err)
	}
	gr, err := s.GetSigmaRule(ctx, r.ID)
	if err != nil || gr.Status != "promoted" || *gr.PRURL != "https://git/pr/1" || gr.ReviewedBy != nil {
		t.Errorf("rule = %+v, %v", gr, err)
	}
	list, _ := s.ListSigmaRules(ctx, "promoted")
	none, _ := s.ListSigmaRules(ctx, "draft")
	if len(list) != 1 || len(none) != 0 {
		t.Errorf("filter: promoted=%d draft=%d", len(list), len(none))
	}
	if err := s.UpdateSigmaRuleStatus(ctx, uuid.New(), "approved", SigmaRuleUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
	if _, err := s.GetSigmaRule(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestFindOpenSigmaRuleAndLinkGap(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	if _, err := s.FindOpenSigmaRule(ctx, "T1059.001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty = %v, want ErrNotFound", err)
	}
	rejected := &SigmaRule{TechniqueID: "T1059.001", Title: "old", SigmaYAML: "x", Status: "rejected"}
	_ = s.InsertSigmaRule(ctx, rejected)
	if _, err := s.FindOpenSigmaRule(ctx, "T1059.001"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rejected rule must not count as open: %v", err)
	}
	open := &SigmaRule{TechniqueID: "T1059.001", Title: "new", SigmaYAML: "y"}
	_ = s.InsertSigmaRule(ctx, open)
	got, err := s.FindOpenSigmaRule(ctx, "T1059.001")
	if err != nil || got.ID != open.ID {
		t.Errorf("got %+v, %v", got, err)
	}
	if _, err := s.FindOpenSigmaRule(ctx, "T9999"); !errors.Is(err, ErrNotFound) {
		t.Errorf("other technique matched: %v", err)
	}

	c := newCampaign(t, s)
	v := &Verdict{CampaignID: c.ID, TechniqueID: c.TechniqueID, InjectID: c.InjectID, TargetHost: c.TargetHost,
		T0: time.Now(), TQueried: time.Now(), Verdict: "miss", SIEMQuery: "q"}
	_ = s.InsertVerdict(ctx, v)
	g := &Gap{CampaignID: c.ID, VerdictID: v.ID, TechniqueID: c.TechniqueID, GapType: "rule_gap", Description: "d"}
	_ = s.InsertGap(ctx, g)
	if err := s.LinkGapToSigmaRule(ctx, g.ID, open.ID); err != nil {
		t.Fatal(err)
	}
	gaps, _ := s.ListGapsByCampaign(ctx, c.ID)
	if gaps[0].SigmaRuleID == nil || *gaps[0].SigmaRuleID != open.ID {
		t.Errorf("gap not linked: %+v", gaps[0])
	}
	if err := s.LinkGapToSigmaRule(ctx, uuid.New(), open.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown gap = %v, want ErrNotFound", err)
	}
}

func TestInjectStats(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	mk := func(inject, status string, verdict *string, t0 time.Time) *Campaign {
		c := &Campaign{TechniqueID: "T1059.001", InjectID: inject, TargetHost: "canary-01",
			Status: "planned", Mode: "execute", InitiatedBy: "a", T0: &t0}
		if err := s.InsertCampaign(ctx, c); err != nil {
			t.Fatal(err)
		}
		// Like the real flow: the verdict arrives with a later status update.
		if err := s.UpdateCampaignStatus(ctx, c.ID, status, CampaignUpdate{Verdict: verdict}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	old, recent := now.Add(-48*time.Hour), now.Add(-time.Hour)
	mk("a", "completed", str("detected"), old)
	latest := mk("a", "completed", str("miss"), recent)
	mk("a", "completed", nil, now)       // dry-run style: no verdict, must not count as a run
	mk("a", "running", nil, now)         // active
	mk("a", "aborted", str("miss"), now) // aborted: must not count
	mk("b", "planned", nil, now)         // never actually run

	v := &Verdict{CampaignID: latest.ID, TechniqueID: "T1059.001", InjectID: "a", TargetHost: "h",
		T0: recent, TQueried: now, Verdict: "miss", SIEMQuery: "q"}
	_ = s.InsertVerdict(ctx, v)
	g1 := &Gap{CampaignID: latest.ID, VerdictID: v.ID, TechniqueID: "T1059.001", GapType: "rule_gap", Description: "d"}
	g2 := &Gap{CampaignID: latest.ID, VerdictID: v.ID, TechniqueID: "T1059.001", GapType: "telemetry_gap", Description: "d", Resolved: true}
	_ = s.InsertGap(ctx, g1)
	_ = s.InsertGap(ctx, g2)

	stats, err := s.InjectStats(ctx)
	if err != nil || len(stats) != 2 {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
	a, b := stats[0], stats[1]
	if a.InjectID != "a" || a.Active != 1 || a.OpenGaps != 1 || a.LastVerdict == nil || *a.LastVerdict != "miss" ||
		a.LastRun == nil || !a.LastRun.Equal(recent) {
		t.Errorf("a = %+v", a)
	}
	if b.InjectID != "b" || b.Active != 1 || b.LastRun != nil || b.LastVerdict != nil || b.OpenGaps != 0 {
		t.Errorf("b = %+v", b)
	}
}

func TestPlanQueue(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	lo := &PlanItem{InjectID: "a", Priority: 3, Reason: "r", RequestedBy: "alice"}
	hi := &PlanItem{InjectID: "b", Priority: 9, Reason: "r", RequestedBy: "alice"}
	for _, p := range []*PlanItem{lo, hi} {
		if err := s.InsertPlanItem(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if hi.Status != "pending" || hi.ID == uuid.Nil {
		t.Errorf("hi = %+v", hi)
	}
	if err := s.InsertPlanItem(ctx, &PlanItem{InjectID: "c", Priority: 11, Reason: "r", RequestedBy: "a"}); err == nil {
		t.Error("priority 11 accepted; CHECK must reject")
	}
	list, err := s.ListPendingPlanItems(ctx)
	if err != nil || len(list) != 2 || list[0].InjectID != "b" {
		t.Fatalf("list = %+v, %v (want highest priority first)", list, err)
	}
	if err := s.UpdatePlanItemStatus(ctx, hi.ID, "consumed"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePlanItemStatus(ctx, hi.ID, "cancelled"); !errors.Is(err, ErrNotPending) {
		t.Errorf("second transition = %v, want ErrNotPending", err)
	}
	if err := s.UpdatePlanItemStatus(ctx, uuid.New(), "consumed"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v, want ErrNotFound", err)
	}
	if list, _ := s.ListPendingPlanItems(ctx); len(list) != 1 || list[0].InjectID != "a" {
		t.Errorf("consumed item still pending: %+v", list)
	}
}

func TestScoreRowsAndOpenGaps(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(inject, status string, verdict *string, mttd *int, at time.Time) *Campaign {
		c := &Campaign{TechniqueID: "T1059.001", InjectID: inject, TargetHost: "h", Status: "planned",
			Mode: "execute", InitiatedBy: "a", T0: &at}
		if err := s.InsertCampaign(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateCampaignStatus(ctx, c.ID, status, CampaignUpdate{Verdict: verdict, MTTDSeconds: mttd}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	m1, m2 := 40, 90
	mk("a", "completed", str("detected"), &m1, now.Add(-48*time.Hour))
	last := mk("a", "completed", str("miss"), nil, now.Add(-24*time.Hour))
	mk("b", "completed", str("detected"), &m2, now.Add(-time.Hour))
	mk("b", "completed", nil, nil, now)                                   // no verdict: excluded
	mk("b", "aborted", str("detected"), &m1, now)                         // aborted: excluded
	mk("c", "completed", str("detected"), &m1, now.Add(-90*24*time.Hour)) // outside window

	rows, err := s.ListScoreRows(ctx, now.Add(-7*24*time.Hour))
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if rows[0].InjectID != "a" || rows[0].Verdict != "detected" || *rows[0].MTTDSeconds != 40 ||
		rows[1].Verdict != "miss" || rows[1].MTTDSeconds != nil || rows[2].InjectID != "b" {
		t.Errorf("rows not oldest-first / wrong: %+v", rows)
	}

	v := &Verdict{CampaignID: last.ID, TechniqueID: "T1059.001", InjectID: "a", TargetHost: "h",
		T0: now, TQueried: now, Verdict: "miss", SIEMQuery: "q"}
	_ = s.InsertVerdict(ctx, v)
	for _, g := range []*Gap{
		{GapType: "rule_gap"}, {GapType: "rule_gap"}, {GapType: "telemetry_gap"}, {GapType: "tuning_gap", Resolved: true},
	} {
		g.CampaignID, g.VerdictID, g.TechniqueID, g.Description = last.ID, v.ID, "T1059.001", "d"
		if err := s.InsertGap(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.CountOpenGapsByType(ctx)
	if err != nil || counts["rule_gap"] != 2 || counts["telemetry_gap"] != 1 {
		t.Errorf("counts = %v, %v", counts, err)
	}
	if _, present := counts["tuning_gap"]; present {
		t.Errorf("resolved gap counted: %v", counts)
	}
}

func TestUsers(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	u := &User{Username: "admin", PasswordHash: "$2a$hash", Role: "admin"}
	if err := s.InsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertUser(ctx, &User{Username: "admin", PasswordHash: "x"}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate username = %v, want ErrDuplicate", err)
	}
	got, err := s.GetUserByUsername(ctx, "admin")
	if err != nil || got.ID != u.ID || got.Role != "admin" {
		t.Errorf("got %+v, %v", got, err)
	}
	def := &User{Username: "op", PasswordHash: "h"}
	_ = s.InsertUser(ctx, def)
	if def.Role != "operator" {
		t.Errorf("default role = %q", def.Role)
	}
	if _, err := s.GetUserByUsername(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
	if n, _ := s.CountUsers(ctx); n != 2 {
		t.Errorf("CountUsers = %d", n)
	}
}

func TestApprovals(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	live := &Approval{EntityType: "campaign", EntityID: uuid.New(), RequestedBy: "alice", ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.InsertApproval(ctx, live); err != nil {
		t.Fatal(err)
	}
	if live.Status != "pending" {
		t.Errorf("status = %q", live.Status)
	}
	expired := &Approval{EntityType: "campaign", EntityID: uuid.New(), RequestedBy: "alice", ExpiresAt: time.Now().Add(-time.Minute)}
	_ = s.InsertApproval(ctx, expired)

	pending, err := s.ListPendingApprovals(ctx)
	if err != nil || len(pending) != 1 || pending[0].ID != live.ID {
		t.Fatalf("pending = %+v, %v (expired must be hidden)", pending, err)
	}
	// Cannot approve after expiry.
	if err := s.UpdateApprovalStatus(ctx, expired.ID, "approved", "bob", nil); !errors.Is(err, ErrNotPending) {
		t.Errorf("approve expired = %v, want ErrNotPending", err)
	}
	// Approve once; a second decision must not overwrite the first.
	if err := s.UpdateApprovalStatus(ctx, live.ID, "approved", "bob", str("ok")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateApprovalStatus(ctx, live.ID, "rejected", "eve", str("nope")); !errors.Is(err, ErrNotPending) {
		t.Errorf("re-decide = %v, want ErrNotPending", err)
	}
	got, _ := s.GetApproval(ctx, live.ID)
	if got.Status != "approved" || *got.DecidedBy != "bob" || got.DecidedAt == nil {
		t.Errorf("decision overwritten: %+v", got)
	}
	// Janitor path: mark an expired one as expired.
	if err := s.UpdateApprovalStatus(ctx, expired.ID, "expired", "system", nil); err != nil {
		t.Errorf("mark expired = %v", err)
	}
	if err := s.UpdateApprovalStatus(ctx, uuid.New(), "approved", "bob", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v, want ErrNotFound", err)
	}
}

func TestLatestApprovalAndExpiredPending(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	ent := uuid.New()
	if _, err := s.LatestApprovalForEntity(ctx, "campaign", ent); !errors.Is(err, ErrNotFound) {
		t.Fatalf("none = %v, want ErrNotFound", err)
	}
	first := &Approval{EntityType: "campaign", EntityID: ent, RequestedBy: "a", ExpiresAt: time.Now().Add(-time.Hour)}
	_ = s.InsertApproval(ctx, first)
	time.Sleep(5 * time.Millisecond)
	second := &Approval{EntityType: "campaign", EntityID: ent, RequestedBy: "a", ExpiresAt: time.Now().Add(time.Hour)}
	_ = s.InsertApproval(ctx, second)
	got, err := s.LatestApprovalForEntity(ctx, "campaign", ent)
	if err != nil || got.ID != second.ID {
		t.Errorf("latest = %+v, %v; want the newest request", got, err)
	}
	if _, err := s.LatestApprovalForEntity(ctx, "sigma_rule", ent); !errors.Is(err, ErrNotFound) {
		t.Errorf("entity type ignored: %v", err)
	}
	exp, err := s.ListExpiredPendingApprovals(ctx)
	if err != nil || len(exp) != 1 || exp[0].ID != first.ID {
		t.Fatalf("expired pending = %+v, %v", exp, err)
	}
	if err := s.UpdateApprovalStatus(ctx, first.ID, "expired", "system", nil); err != nil {
		t.Fatal(err)
	}
	if exp, _ := s.ListExpiredPendingApprovals(ctx); len(exp) != 0 {
		t.Errorf("expired item still listed: %+v", exp)
	}
}

func TestAuditChainOverPostgres(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	l := auditlog.New(s)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := l.Log(ctx, "campaign", "c1", "step", "w", map[string]any{"i": i, "n": 1.5, "s": "<a&b>"}); err != nil {
				t.Errorf("Log: %v", err)
			}
		}(i)
	}
	wg.Wait()
	last, _ := s.GetLastAuditEntry(ctx)
	res, err := l.Verify(ctx, 1, last.Seq)
	if err != nil || !res.Valid || res.EntriesChecked != 20 {
		t.Fatalf("Verify = %+v, %v", res, err)
	}
	entries, _ := s.ListAuditEntries(ctx, "campaign", "c1", 5)
	if len(entries) != 5 || entries[0].Seq != 20 {
		t.Errorf("ListAuditEntries newest-first broken: %d entries, first seq %d", len(entries), entries[0].Seq)
	}
	if e, _ := s.ListAuditEntries(ctx, "campaign", "other", 5); len(e) != 0 {
		t.Error("entity filter ignored")
	}
}

func TestAuditAppendRejectsForkedChain(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	l := auditlog.New(s)
	if _, err := l.Log(ctx, "x", "1", "a", "u", nil); err != nil {
		t.Fatal(err)
	}
	stale := &auditlog.Entry{EventID: uuid.New(), PrevHash: auditlog.GenesisHash, EventHash: "h",
		EntityType: "x", EntityID: "1", Action: "a", Actor: "u", CreatedAt: time.Now()}
	if _, err := s.InsertAuditEntry(ctx, stale); !errors.Is(err, ErrChainConflict) {
		t.Errorf("forked append = %v, want ErrChainConflict", err)
	}
}

func TestAuditLogIsImmutableInDatabase(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	if _, err := auditlog.New(s).Log(ctx, "x", "1", "a", "u", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE audit_log SET actor='mallory'`); err == nil {
		t.Error("UPDATE on audit_log succeeded; must be blocked")
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Error("DELETE on audit_log succeeded; must be blocked")
	}
}

func TestEmptyAuditLog(t *testing.T) {
	s := newStore(t)
	if e, err := s.GetLastAuditEntry(context.Background()); e != nil || err != nil {
		t.Errorf("empty log = %v, %v; want nil, nil", e, err)
	}
}

// Pure unit tests (no database required).

func TestMigrateURL(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://u:p@h/db":   "pgx5://u:p@h/db",
		"postgresql://u:p@h/db": "pgx5://u:p@h/db",
		"pgx5://u:p@h/db":       "pgx5://u:p@h/db",
	} {
		if got := migrateURL(in); got != want {
			t.Errorf("migrateURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmbeddedMigrationsPresent(t *testing.T) {
	for _, f := range []string{"migrations/000001_init.up.sql", "migrations/000001_init.down.sql"} {
		if b, err := migrationsFS.ReadFile(f); err != nil || len(b) == 0 {
			t.Errorf("%s missing from embed: %v", f, err)
		}
	}
}

func TestOpenBadURL(t *testing.T) {
	if _, err := Open(context.Background(), "://bad", 1); err == nil {
		t.Error("expected error for malformed url")
	}
}

func TestTransitionSigmaRuleStatusIsConditional(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	r := &SigmaRule{TechniqueID: "T1059.001", Title: "x", SigmaYAML: "y"}
	if err := s.InsertSigmaRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	by := "rev"
	if err := s.TransitionSigmaRuleStatus(ctx, r.ID, []string{"draft", "pending_review"}, "approved", SigmaRuleUpdate{ReviewedBy: &by}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetSigmaRule(ctx, r.ID)
	if got.Status != "approved" || got.ReviewedBy == nil || *got.ReviewedBy != "rev" {
		t.Errorf("rule = %+v", got)
	}
	// Second transition from the same source state must fail: decisions never overwrite.
	if err := s.TransitionSigmaRuleStatus(ctx, r.ID, []string{"draft"}, "rejected", SigmaRuleUpdate{}); !errors.Is(err, ErrNotPending) {
		t.Errorf("err = %v, want ErrNotPending", err)
	}
	if err := s.TransitionSigmaRuleStatus(ctx, uuid.New(), []string{"draft"}, "rejected", SigmaRuleUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Errorf("ping: %v", err)
	}
}

func TestMissions(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	m := &Mission{Goal: "cobrir execution", TargetHost: "canary-01", Mode: "execute", Planner: "heuristic",
		Budget: map[string]any{"max_steps": 3}, InitiatedBy: "alice"}
	if err := s.InsertMission(ctx, m); err != nil || m.ID == uuid.Nil || m.Status != "running" {
		t.Fatalf("insert: %v %+v", err, m)
	}
	if err := s.InsertMission(ctx, &Mission{Goal: "x", TargetHost: "h", Mode: "bogus", Planner: "p", Budget: map[string]any{}, InitiatedBy: "a"}); err == nil {
		t.Error("bad mode accepted")
	}
	c := newCampaign(t, s)
	inj := "psh-encodedcmd"
	st := &MissionStep{MissionID: m.ID, Seq: 1, Action: "run", InjectID: &inj, Rationale: "r", CampaignID: &c.ID}
	if err := s.InsertMissionStep(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMissionStep(ctx, &MissionStep{MissionID: m.ID, Seq: 1, Action: "stop"}); err == nil {
		t.Error("duplicate seq accepted")
	}
	if err := s.UpdateMissionStepOutcome(ctx, st.ID, "miss"); err != nil {
		t.Fatal(err)
	}
	steps, err := s.ListMissionSteps(ctx, m.ID)
	if err != nil || len(steps) != 1 || steps[0].Outcome == nil || *steps[0].Outcome != "miss" || *steps[0].CampaignID != c.ID {
		t.Fatalf("steps = %+v, %v", steps, err)
	}
	if err := s.UpdateMissionUsage(ctx, m.ID, map[string]any{"steps": 1}); err != nil {
		t.Fatal(err)
	}
	if run, err := s.ListRunningMissions(ctx); err != nil || len(run) != 1 {
		t.Fatalf("running = %v, %v", run, err)
	}
	if err := s.FinishMission(ctx, m.ID, "exhausted", "budget", map[string]any{"steps": 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishMission(ctx, m.ID, "aborted", "late", nil); !errors.Is(err, ErrNotPending) {
		t.Errorf("second finish = %v", err)
	}
	if err := s.FinishMission(ctx, uuid.New(), "aborted", "x", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown finish = %v", err)
	}
	got, err := s.GetMission(ctx, m.ID)
	if err != nil || got.Status != "exhausted" || got.StopReason == nil || *got.StopReason != "budget" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if _, err := s.GetMission(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown get = %v", err)
	}
	if l, err := s.ListMissions(ctx, 10); err != nil || len(l) != 1 {
		t.Fatalf("list = %v, %v", l, err)
	}
}

func TestCatalogInjects(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	c := &CatalogInject{ID: "x-one", Spec: map[string]any{"ID": "x-one"}, CreatedBy: "alice"}
	if err := s.InsertCatalogInject(ctx, c); err != nil || c.Approved {
		t.Fatalf("insert: %v %+v", err, c)
	}
	if err := s.InsertCatalogInject(ctx, &CatalogInject{ID: "x-one", Spec: map[string]any{}, CreatedBy: "alice"}); err == nil {
		t.Error("duplicate accepted")
	}
	if err := s.SetCatalogInjectApproval(ctx, "x-one", true, "alice"); err == nil {
		t.Error("self approval accepted by the database")
	}
	if err := s.SetCatalogInjectApproval(ctx, "x-one", true, "bob"); err != nil {
		t.Fatal(err)
	}
	l, err := s.ListCatalogInjects(ctx)
	if err != nil || len(l) != 1 || !l[0].Approved || *l[0].ApprovedBy != "bob" || l[0].Spec["ID"] != "x-one" {
		t.Fatalf("list = %+v %v", l, err)
	}
	if err := s.SetCatalogInjectApproval(ctx, "x-one", false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCatalogInjectApproval(ctx, "nope", true, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if err := s.DeleteCatalogInject(ctx, "x-one"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCatalogInject(ctx, "x-one"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice = %v", err)
	}
}
