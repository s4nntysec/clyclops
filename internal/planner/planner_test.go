package planner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const catYAML = `
injects:
  - {id: low-never,   technique_id: T1059.001, technique_name: PowerShell, tactic: execution, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low,    approved: true,  cost_estimate: low}
  - {id: med-never,   technique_id: T1055.001, technique_name: DLL Injection, tactic: defense_evasion, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: medium, approved: true,  cost_estimate: medium}
  - {id: weak,        technique_id: T1003.001, technique_name: LSASS, tactic: credential_access, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
  - {id: inconc,      technique_id: T1047,     technique_name: WMI, tactic: execution, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
  - {id: fresh-ok,    technique_id: T1021.001, technique_name: RDP, tactic: lateral_movement, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
  - {id: stale-ok,    technique_id: T1053.005, technique_name: Sched Task, tactic: persistence, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
  - {id: high-risk,   technique_id: T1486,     technique_name: Encrypt, tactic: impact, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: high, approved: true, cost_estimate: low}
  - {id: unapproved,  technique_id: T1490,     technique_name: Inhibit Recovery, tactic: impact, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: false, cost_estimate: low}
`

func loadCat(t *testing.T) *catalog.Catalog {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := catalog.Load(p)
	if err != nil || len(c.Validate()) != 0 {
		t.Fatalf("catalog: %v %v", err, c.Validate())
	}
	return c
}

type fakeStore struct {
	stats                         []storage.InjectStat
	queue                         []storage.PlanItem
	statsErr, queueErr, insertErr error
	inserted                      []*storage.PlanItem
}

func (f *fakeStore) InjectStats(context.Context) ([]storage.InjectStat, error) {
	return f.stats, f.statsErr
}
func (f *fakeStore) ListPendingPlanItems(context.Context) ([]storage.PlanItem, error) {
	return f.queue, f.queueErr
}
func (f *fakeStore) InsertPlanItem(_ context.Context, p *storage.PlanItem) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	p.ID, p.Status = uuid.New(), "pending"
	f.inserted = append(f.inserted, p)
	return nil
}

type fakeAudit struct {
	entries []map[string]any
	err     error
}

func (f *fakeAudit) Log(_ context.Context, et, eid, action, actor string, p map[string]any) (*auditlog.Entry, error) {
	if f.err != nil {
		return nil, f.err
	}
	p["_et"], p["_action"], p["_actor"] = et, action, actor
	f.entries = append(f.entries, p)
	return &auditlog.Entry{}, nil
}

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }
func sp(s string) *string            { return &s }
func days(n int) time.Duration       { return time.Duration(n) * 24 * time.Hour }

func baseStats() []storage.InjectStat {
	return []storage.InjectStat{
		{InjectID: "weak", LastRun: ago(days(3)), LastVerdict: sp("miss"), OpenGaps: 2},
		{InjectID: "inconc", LastRun: ago(days(2)), LastVerdict: sp("inconclusive")},
		{InjectID: "fresh-ok", LastRun: ago(days(5)), LastVerdict: sp("detected")},
		{InjectID: "stale-ok", LastRun: ago(days(45)), LastVerdict: sp("detected")},
	}
}

type rig struct {
	p  *Planner
	st *fakeStore
	au *fakeAudit
}

func newRig(t *testing.T, stats []storage.InjectStat) *rig {
	t.Helper()
	r := &rig{st: &fakeStore{stats: stats}, au: &fakeAudit{}}
	r.p = New(loadCat(t), r.st, r.au, Options{Now: func() time.Time { return now }})
	return r
}

func ids(s []Suggestion) []string {
	var o []string
	for _, x := range s {
		o = append(o, x.InjectID)
	}
	return o
}

func eq(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// ---- Plan ----

func TestPlanOrderingAndExclusions(t *testing.T) {
	r := newRig(t, baseStats())
	got, err := r.p.Plan(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	// weak(80) > inconc(60) > low-never(50, cheaper) > med-never(50) > stale-ok(40+15)
	// fresh-ok, high-risk and unapproved must not appear.
	// stale-ok: 45d - 30d = 15 days over => 55, which outranks never-tested (50).
	want := []string{"weak", "inconc", "stale-ok", "low-never", "med-never"}
	if !eq(ids(got), want) {
		t.Fatalf("order = %v, want %v", ids(got), want)
	}
	byID := map[string]Suggestion{}
	for _, s := range got {
		byID[s.InjectID] = s
	}
	if byID["weak"].Source != SourceKnownWeak || !strings.Contains(byID["weak"].Reason, "2 open gap") ||
		byID["stale-ok"].Score != 55 || byID["stale-ok"].Source != SourceStale ||
		byID["low-never"].Source != SourceNeverTested {
		t.Errorf("suggestions = %+v", byID)
	}
	for _, s := range got {
		if s.BlastRadius == "high" {
			t.Errorf("high blast radius auto-suggested: %+v", s)
		}
	}
}

func TestStaleScoreIsCapped(t *testing.T) {
	r := newRig(t, []storage.InjectStat{{InjectID: "stale-ok", LastRun: ago(days(400)), LastVerdict: sp("detected")}})
	got, _ := r.p.Plan(context.Background(), 50)
	for _, s := range got {
		if s.InjectID == "stale-ok" && s.Score != 70 {
			t.Errorf("score = %d, want capped 70", s.Score)
		}
	}
}

func TestActiveAndCooldownAreSkipped(t *testing.T) {
	stats := []storage.InjectStat{
		{InjectID: "weak", LastRun: ago(days(3)), LastVerdict: sp("miss"), Active: 1},
		{InjectID: "inconc", LastRun: ago(2 * time.Hour), LastVerdict: sp("inconclusive")},
		{InjectID: "low-never", Active: 1}, // planned only; never actually ran
	}
	r := newRig(t, stats)
	got, _ := r.p.Plan(context.Background(), 50)
	for _, s := range got {
		if s.InjectID == "weak" || s.InjectID == "inconc" || s.InjectID == "low-never" {
			t.Errorf("%s suggested despite active campaign / cooldown", s.InjectID)
		}
	}
}

func TestCompletedRunWithoutVerdictCountsAsNeverTested(t *testing.T) {
	r := newRig(t, []storage.InjectStat{{InjectID: "weak"}}) // LastRun nil: dry run / aborted only
	got, _ := r.p.Plan(context.Background(), 50)
	for _, s := range got {
		if s.InjectID == "weak" && s.Source != SourceNeverTested {
			t.Errorf("source = %s", s.Source)
		}
	}
	// Unrecognised verdict string is not trusted either.
	r = newRig(t, []storage.InjectStat{{InjectID: "weak", LastRun: ago(days(3)), LastVerdict: sp("???")}})
	got, _ = r.p.Plan(context.Background(), 50)
	for _, s := range got {
		if s.InjectID == "weak" && s.Source != SourceNeverTested {
			t.Errorf("unknown verdict source = %s", s.Source)
		}
	}
}

func TestEnqueuedOutranksEverythingAndOverridesCooldown(t *testing.T) {
	stats := baseStats()
	stats = append(stats, storage.InjectStat{InjectID: "fresh-ok", LastRun: ago(time.Hour), LastVerdict: sp("detected")})
	r := newRig(t, stats[:3])
	r.st.queue = []storage.PlanItem{
		{ID: uuid.New(), InjectID: "fresh-ok", Priority: 2, Reason: "after rule change", RequestedBy: "alice"},
	}
	got, _ := r.p.Plan(context.Background(), 50)
	if got[0].InjectID != "fresh-ok" || got[0].Source != SourceEnqueued || got[0].Score != 1020 ||
		got[0].QueueItemID == "" || !strings.Contains(got[0].Reason, "alice") {
		t.Errorf("first = %+v", got[0])
	}
	n := 0
	for _, s := range got {
		if s.InjectID == "fresh-ok" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("inject listed %d times", n)
	}
}

func TestEnqueuedHighPriorityFirstAndDuplicatesCollapse(t *testing.T) {
	r := newRig(t, nil)
	r.st.queue = []storage.PlanItem{ // storage returns highest priority first
		{ID: uuid.New(), InjectID: "weak", Priority: 9, Reason: "a", RequestedBy: "x"},
		{ID: uuid.New(), InjectID: "weak", Priority: 3, Reason: "dup", RequestedBy: "y"},
		{ID: uuid.New(), InjectID: "inconc", Priority: 4, Reason: "b", RequestedBy: "x"},
	}
	got, _ := r.p.Plan(context.Background(), 2)
	if !eq(ids(got), []string{"weak", "inconc"}) || got[0].Score != 1090 {
		t.Errorf("got %+v", got)
	}
}

func TestStaleQueueItemsAreDropped(t *testing.T) {
	r := newRig(t, nil)
	r.st.queue = []storage.PlanItem{
		{ID: uuid.New(), InjectID: "gone", Priority: 9, Reason: "x", RequestedBy: "a"},       // removed from catalog
		{ID: uuid.New(), InjectID: "unapproved", Priority: 9, Reason: "x", RequestedBy: "a"}, // approval revoked
	}
	got, _ := r.p.Plan(context.Background(), 50)
	for _, s := range got {
		if s.Source == SourceEnqueued {
			t.Errorf("stale queue item suggested: %+v", s)
		}
	}
}

func TestEnqueuedHighBlastRadiusIsListedButFlagged(t *testing.T) {
	r := newRig(t, nil)
	r.st.queue = []storage.PlanItem{{ID: uuid.New(), InjectID: "high-risk", Priority: 5, Reason: "table-top", RequestedBy: "a"}}
	got, _ := r.p.Plan(context.Background(), 50)
	if got[0].InjectID != "high-risk" || got[0].BlastRadius != "high" {
		t.Errorf("first = %+v; explicit human request for high must surface with its blast radius", got[0])
	}
}

func TestPlanLimitAndDefaults(t *testing.T) {
	r := newRig(t, baseStats())
	if got, _ := r.p.Plan(context.Background(), 2); len(got) != 2 {
		t.Errorf("limit 2 -> %d", len(got))
	}
	if got, _ := r.p.Plan(context.Background(), 0); len(got) != 5 {
		t.Errorf("default limit -> %d, want all 5", len(got))
	}
}

func TestPlanIsDeterministic(t *testing.T) {
	first := ""
	for i := 0; i < 20; i++ {
		got, _ := newRig(t, nil).p.Plan(context.Background(), 50)
		s := strings.Join(ids(got), ",")
		if first == "" {
			first = s
		} else if s != first {
			t.Fatalf("non-deterministic: %s vs %s", s, first)
		}
	}
}

func TestPlanErrors(t *testing.T) {
	r := newRig(t, nil)
	r.st.statsErr = errors.New("db")
	if _, err := r.p.Plan(context.Background(), 5); err == nil {
		t.Error("stats error swallowed")
	}
	r = newRig(t, nil)
	r.st.queueErr = errors.New("db")
	if _, err := r.p.Plan(context.Background(), 5); err == nil {
		t.Error("queue error swallowed")
	}
}

// ---- Gaps ----

func TestGaps(t *testing.T) {
	r := newRig(t, baseStats())
	got, err := r.p.Gaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, g := range got {
		reasons[g.TechniqueID] = g.Reason
	}
	want := map[string]string{
		"T1059.001": ReasonNeverTested, "T1055.001": ReasonNeverTested,
		"T1003.001": ReasonLastMiss, "T1047": ReasonLastInconclusive,
		"T1053.005": ReasonStale, "T1486": ReasonNeverTested, "T1490": ReasonNoApprovedInject,
	}
	if len(reasons) != len(want) {
		t.Fatalf("reasons = %v", reasons)
	}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("%s = %q, want %q", k, reasons[k], v)
		}
	}
	if _, covered := reasons["T1021.001"]; covered {
		t.Error("freshly detected technique listed as a gap")
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].TechniqueID > got[i].TechniqueID {
			t.Error("gaps not sorted")
		}
	}
	for _, g := range got {
		if g.TechniqueID == "T1003.001" && (g.LastTested == nil || g.Tactic != "credential_access" || g.TechniqueName != "LSASS") {
			t.Errorf("metadata = %+v", g)
		}
	}
}

func TestGapsPartialAndAnyDetectedInjectCovers(t *testing.T) {
	r := newRig(t, []storage.InjectStat{{InjectID: "weak", LastRun: ago(days(1)), LastVerdict: sp("partial")}})
	got, _ := r.p.Gaps(context.Background())
	for _, g := range got {
		if g.TechniqueID == "T1003.001" && g.Reason != ReasonLastPartial {
			t.Errorf("reason = %s", g.Reason)
		}
	}
	// A technique with two approved injects is covered if either was detected recently.
	yaml := `
injects:
  - {id: a, technique_id: T1059.001, technique_name: P, tactic: execution, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
  - {id: b, technique_id: T1059.001, technique_name: P, tactic: execution, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true, cost_estimate: low}
`
	p := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(p, []byte(yaml), 0o600)
	cat, _ := catalog.Load(p)
	st := &fakeStore{stats: []storage.InjectStat{
		{InjectID: "a", LastRun: ago(days(2)), LastVerdict: sp("miss")},
		{InjectID: "b", LastRun: ago(days(3)), LastVerdict: sp("detected")},
	}}
	pl := New(cat, st, &fakeAudit{}, Options{Now: func() time.Time { return now }})
	if got, _ := pl.Gaps(context.Background()); len(got) != 0 {
		t.Errorf("covered technique listed: %+v", got)
	}
}

func TestGapsStatsError(t *testing.T) {
	r := newRig(t, nil)
	r.st.statsErr = errors.New("db")
	if _, err := r.p.Gaps(context.Background()); err == nil {
		t.Error("error swallowed")
	}
}

// ---- Enqueue ----

func TestEnqueueHappyPath(t *testing.T) {
	r := newRig(t, nil)
	item, err := r.p.Enqueue(context.Background(), EnqueueRequest{InjectID: "weak", Priority: 8,
		Reason: "new rule\npromoted:\tverify", RequestedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if item.Priority != 8 || item.Reason != "new rule promoted: verify" || item.RequestedBy != "alice" || len(r.st.inserted) != 1 {
		t.Errorf("item = %+v", item)
	}
	e := r.au.entries[0]
	if e["_et"] != "plan_item" || e["_action"] != "plan_enqueued" || e["_actor"] != "alice" || e["priority"] != 8 || e["inject_id"] != "weak" {
		t.Errorf("audit = %v", e)
	}
}

func TestEnqueueDefaultPriority(t *testing.T) {
	r := newRig(t, nil)
	item, err := r.p.Enqueue(context.Background(), EnqueueRequest{InjectID: "weak", Reason: "r", RequestedBy: "a"})
	if err != nil || item.Priority != 5 {
		t.Errorf("item=%+v err=%v", item, err)
	}
}

func TestEnqueueValidation(t *testing.T) {
	long := strings.Repeat("x", 900)
	cases := []struct {
		name string
		req  EnqueueRequest
		want error
	}{
		{"unknown", EnqueueRequest{InjectID: "nope", Reason: "r", RequestedBy: "a"}, ErrUnknownInject},
		{"unapproved", EnqueueRequest{InjectID: "unapproved", Reason: "r", RequestedBy: "a"}, ErrNotApproved},
		{"no requester", EnqueueRequest{InjectID: "weak", Reason: "r"}, nil},
		{"no reason", EnqueueRequest{InjectID: "weak", Reason: " \n ", RequestedBy: "a"}, nil},
		{"prio low", EnqueueRequest{InjectID: "weak", Priority: -1, Reason: "r", RequestedBy: "a"}, nil},
		{"prio high", EnqueueRequest{InjectID: "weak", Priority: 11, Reason: "r", RequestedBy: "a"}, nil},
	}
	for _, c := range cases {
		r := newRig(t, nil)
		_, err := r.p.Enqueue(context.Background(), c.req)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: err = %v", c.name, err)
		}
		if len(r.st.inserted) != 0 {
			t.Errorf("%s: inserted", c.name)
		}
	}
	r := newRig(t, nil)
	item, err := r.p.Enqueue(context.Background(), EnqueueRequest{InjectID: "weak", Reason: long, RequestedBy: "a"})
	if err != nil || len([]rune(item.Reason)) != maxReasonRunes {
		t.Errorf("long reason: len=%d err=%v", len([]rune(item.Reason)), err)
	}
}

func TestEnqueueRejectsDuplicatePending(t *testing.T) {
	r := newRig(t, nil)
	r.st.queue = []storage.PlanItem{{InjectID: "weak"}}
	if _, err := r.p.Enqueue(context.Background(), EnqueueRequest{InjectID: "weak", Reason: "r", RequestedBy: "a"}); !errors.Is(err, ErrAlreadyQueued) {
		t.Errorf("err = %v, want ErrAlreadyQueued", err)
	}
}

func TestEnqueueStoreAndAuditErrors(t *testing.T) {
	req := EnqueueRequest{InjectID: "weak", Reason: "r", RequestedBy: "a"}
	r := newRig(t, nil)
	r.st.queueErr = errors.New("db")
	if _, err := r.p.Enqueue(context.Background(), req); err == nil {
		t.Error("queue error swallowed")
	}
	r = newRig(t, nil)
	r.st.insertErr = errors.New("db")
	if _, err := r.p.Enqueue(context.Background(), req); err == nil {
		t.Error("insert error swallowed")
	}
	r = newRig(t, nil)
	r.au.err = errors.New("audit")
	item, err := r.p.Enqueue(context.Background(), req)
	if err == nil || item == nil || len(r.st.inserted) != 1 {
		t.Errorf("audit failure must return stored item with error: %v %v", item, err)
	}
}

func TestDefaultsAndHelpers(t *testing.T) {
	p := New(loadCat(t), &fakeStore{}, &fakeAudit{}, Options{})
	if p.opt.Freshness != defaultFresh || p.opt.MinInterval != defaultMinInt || time.Since(p.opt.Now()) > time.Second {
		t.Errorf("defaults = %+v", p.opt)
	}
	for d, want := range map[time.Duration]string{30 * time.Minute: "30m", 5 * time.Hour: "5h", 72 * time.Hour: "3d"} {
		if got := humanAge(d); got != want {
			t.Errorf("humanAge(%v) = %s, want %s", d, got, want)
		}
	}
	if deref(nil) != "" || deref(sp("x")) != "x" {
		t.Error("deref")
	}
}
