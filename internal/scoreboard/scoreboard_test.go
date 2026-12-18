package scoreboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Friday 2026-12-18 12:00 UTC.
var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const catYAML = `
injects:
  - {id: a, technique_id: T1059.001, technique_name: PS,  tactic: execution,       description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true,  cost_estimate: low}
  - {id: b, technique_id: T1047,     technique_name: WMI, tactic: execution,       description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true,  cost_estimate: low}
  - {id: c, technique_id: T1055.001, technique_name: DLL, tactic: defense_evasion, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true,  cost_estimate: low}
  - {id: d, technique_id: T1021.001, technique_name: RDP, tactic: lateral_movement, description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: true,  cost_estimate: low}
  - {id: e, technique_id: T1490,     technique_name: IR,  tactic: impact,          description: d, expected_event_ids: ["1"], detection_window_seconds: 60, blast_radius: low, approved: false, cost_estimate: low}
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
	rows     []storage.ScoreRow
	gaps     map[string]int
	rowsErr  error
	gapsErr  error
	gotSince time.Time
}

func (f *fakeStore) ListScoreRows(_ context.Context, since time.Time) ([]storage.ScoreRow, error) {
	f.gotSince = since
	return f.rows, f.rowsErr
}
func (f *fakeStore) CountOpenGapsByType(context.Context) (map[string]int, error) {
	return f.gaps, f.gapsErr
}

func newSB(t *testing.T, rows []storage.ScoreRow) (*Scoreboard, *fakeStore) {
	t.Helper()
	st := &fakeStore{rows: rows}
	return New(loadCat(t), st, Options{Now: func() time.Time { return now }}), st
}

func row(inject, tech, verdict string, mttd *int, ago time.Duration) storage.ScoreRow {
	return storage.ScoreRow{InjectID: inject, TechniqueID: tech, Verdict: verdict, MTTDSeconds: mttd, At: now.Add(-ago)}
}
func iv(n int) *int { return &n }

const day = 24 * time.Hour

func fv(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}
func iv0(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// ---- Summary ----

func TestSummaryCountsRatesAndPercentiles(t *testing.T) {
	sb, st := newSB(t, []storage.ScoreRow{
		row("a", "T1059.001", "detected", iv(10), 1*day),
		row("a", "T1059.001", "detected", iv(20), 2*day),
		row("a", "T1059.001", "detected", iv(30), 10*day),
		row("b", "T1047", "miss", iv(999), 3*day), // MTTD of a non-detected row must be ignored
		row("b", "T1047", "partial", nil, 4*day),
		row("c", "T1055.001", "inconclusive", nil, 5*day),
	})
	st.gaps = map[string]int{"rule_gap": 2}
	s, err := sb.Summary(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	if s.Campaigns != 6 || s.Detected != 3 || s.Partial != 1 || s.Miss != 1 || s.Inconclusive != 1 || s.Conclusive != 5 {
		t.Errorf("counts = %+v", s)
	}
	if fv(s.DetectionRate) != 0.6 || fv(s.PartialRate) != 0.2 {
		t.Errorf("rates = %v / %v, want 0.6 / 0.2 (inconclusive excluded)", fv(s.DetectionRate), fv(s.PartialRate))
	}
	if iv0(s.MTTDP50Seconds) != 20 || iv0(s.MTTDP95Seconds) != 30 {
		t.Errorf("mttd = %d / %d", iv0(s.MTTDP50Seconds), iv0(s.MTTDP95Seconds))
	}
	if s.CampaignsLast7d != 5 { // the 10-day-old one is outside
		t.Errorf("last7d = %d", s.CampaignsLast7d)
	}
	if s.OpenGaps["rule_gap"] != 2 || len(s.OpenGaps) != 4 || s.OpenGaps["tuning_gap"] != 0 {
		t.Errorf("gaps = %v", s.OpenGaps)
	}
	if !st.gotSince.Equal(now.Add(-30*day)) || s.Days != 30 || !s.Until.Equal(now) {
		t.Errorf("window = since %v days %d", st.gotSince, s.Days)
	}
}

func TestInconclusiveNeverMovesTheRate(t *testing.T) {
	base := []storage.ScoreRow{row("a", "T1059.001", "detected", iv(5), day), row("b", "T1047", "miss", nil, day)}
	sb, _ := newSB(t, base)
	s1, _ := sb.Summary(context.Background(), 30)
	many := append([]storage.ScoreRow{}, base...)
	for i := 0; i < 50; i++ {
		many = append(many, row("c", "T1055.001", "inconclusive", nil, day))
	}
	sb, _ = newSB(t, many)
	s2, _ := sb.Summary(context.Background(), 30)
	if fv(s1.DetectionRate) != 0.5 || fv(s2.DetectionRate) != 0.5 || s2.Inconclusive != 50 || s2.Campaigns != 52 {
		t.Errorf("rates %v vs %v, inconclusive %d", fv(s1.DetectionRate), fv(s2.DetectionRate), s2.Inconclusive)
	}
}

func TestNoConclusiveDataIsNilNotZero(t *testing.T) {
	for name, rows := range map[string][]storage.ScoreRow{
		"empty":             nil,
		"only inconclusive": {row("a", "T1059.001", "inconclusive", nil, day)},
	} {
		sb, _ := newSB(t, rows)
		s, err := sb.Summary(context.Background(), 30)
		if err != nil {
			t.Fatal(err)
		}
		if s.DetectionRate != nil || s.PartialRate != nil || s.MTTDP50Seconds != nil || s.MTTDP95Seconds != nil {
			t.Errorf("%s: rate/mttd must be nil, got %v %v %v", name, s.DetectionRate, s.MTTDP50Seconds, s.MTTDP95Seconds)
		}
		if len(s.OpenGaps) != 4 {
			t.Errorf("%s: OpenGaps keys = %v", name, s.OpenGaps)
		}
	}
}

func TestZeroDetectedIsZeroPercentNotNil(t *testing.T) {
	sb, _ := newSB(t, []storage.ScoreRow{row("a", "T1059.001", "miss", nil, day)})
	s, _ := sb.Summary(context.Background(), 30)
	if s.DetectionRate == nil || *s.DetectionRate != 0 {
		t.Errorf("rate = %v, want 0", s.DetectionRate)
	}
}

func TestDetectedWithoutMTTDIsIgnoredForPercentiles(t *testing.T) {
	sb, _ := newSB(t, []storage.ScoreRow{row("a", "T1059.001", "detected", nil, day)})
	s, _ := sb.Summary(context.Background(), 30)
	if s.MTTDP50Seconds != nil || fv(s.DetectionRate) != 1 {
		t.Errorf("mttd=%v rate=%v", s.MTTDP50Seconds, fv(s.DetectionRate))
	}
}

func TestDaysValidationAndDefault(t *testing.T) {
	sb, st := newSB(t, nil)
	for _, d := range []int{-1, 366} {
		if _, err := sb.Summary(context.Background(), d); !errors.Is(err, ErrInvalid) {
			t.Errorf("days %d: err = %v", d, err)
		}
		if _, err := sb.Tactics(context.Background(), d); !errors.Is(err, ErrInvalid) {
			t.Errorf("tactics days %d: err = %v", d, err)
		}
		if _, err := sb.Trend(context.Background(), "", d, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("trend days %d: err = %v", d, err)
		}
	}
	s, err := sb.Summary(context.Background(), 0)
	if err != nil || s.Days != 30 || !st.gotSince.Equal(now.Add(-30*day)) {
		t.Errorf("default days: %+v %v", s, err)
	}
	if s, err := sb.Summary(context.Background(), 365); err != nil || s.Days != 365 {
		t.Errorf("365 rejected: %v", err)
	}
}

func TestStoreErrorsPropagate(t *testing.T) {
	sb, st := newSB(t, nil)
	st.rowsErr = errors.New("db")
	if _, err := sb.Summary(context.Background(), 7); err == nil {
		t.Error("summary rows error swallowed")
	}
	if _, err := sb.Tactics(context.Background(), 7); err == nil {
		t.Error("tactics error swallowed")
	}
	if _, err := sb.Trend(context.Background(), "", 7, ""); err == nil {
		t.Error("trend error swallowed")
	}
	st.rowsErr, st.gapsErr = nil, errors.New("db")
	if _, err := sb.Summary(context.Background(), 7); err == nil {
		t.Error("gaps error swallowed")
	}
}

// ---- percentile ----

func TestPercentileNearestRank(t *testing.T) {
	ten := []int{10, 9, 8, 7, 6, 5, 4, 3, 2, 1} // unsorted on purpose
	cases := []struct {
		vals []int
		p    float64
		want int
	}{
		{ten, 50, 5}, {ten, 90, 9}, {ten, 95, 10}, {ten, 100, 10}, {ten, 1, 1}, {ten, 0, 1},
		{[]int{42}, 50, 42}, {[]int{42}, 95, 42}, {[]int{1, 2}, 50, 1}, {[]int{1, 2}, 51, 2},
	}
	for _, c := range cases {
		if got := percentile(c.vals, c.p); got == nil || *got != c.want {
			t.Errorf("percentile(%v,%v) = %v, want %d", c.vals, c.p, got, c.want)
		}
	}
	if percentile(nil, 50) != nil || percentile([]int{}, 95) != nil {
		t.Error("empty must be nil")
	}
	if ten[0] != 10 {
		t.Error("input slice was mutated")
	}
}

// ---- Tactics ----

func TestTacticsCoverage(t *testing.T) {
	sb, _ := newSB(t, []storage.ScoreRow{
		row("a", "T1059.001", "detected", iv(5), 10*day), // older detected...
		row("a", "T1059.001", "miss", nil, 2*day),        // ...superseded by a newer miss
		row("a", "T1059.001", "inconclusive", nil, day),  // newest, inconclusive: ignored for "latest"
		row("b", "T1047", "detected", iv(7), 3*day),
		row("c", "T1055.001", "partial", nil, 4*day),
		row("ghost", "T1000", "detected", iv(1), day), // inject no longer in catalog
	})
	got, err := sb.Tactics(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]TacticCoverage{}
	for _, tc := range got {
		m[tc.Tactic] = tc
	}
	if _, ok := m["impact"]; ok {
		t.Error("tactic of an unapproved inject listed")
	}
	ex := m["execution"]
	if ex.TechniquesTotal != 2 || ex.TechniquesTested != 2 || ex.TechniquesDetected != 1 ||
		ex.Detected != 2 || ex.Miss != 1 || ex.Inconclusive != 1 || fv(ex.DetectionRate) != 0.6667 {
		t.Errorf("execution = %+v rate=%v", ex, fv(ex.DetectionRate))
	}
	de := m["defense_evasion"]
	if de.TechniquesDetected != 0 || de.Partial != 1 || fv(de.DetectionRate) != 0 {
		t.Errorf("defense_evasion = %+v", de)
	}
	lm := m["lateral_movement"] // approved but never tested: must be visible
	if lm.TechniquesTotal != 1 || lm.TechniquesTested != 0 || lm.DetectionRate != nil || lm.Detected+lm.Miss+lm.Partial != 0 {
		t.Errorf("lateral_movement = %+v", lm)
	}
	un := m["unknown"]
	if un.Detected != 1 || un.TechniquesTotal != 0 {
		t.Errorf("unknown = %+v", un)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Tactic > got[i].Tactic {
			t.Error("not sorted")
		}
	}
}

// ---- Trend ----

func TestTrendWeeklyDetectionRateWithGaps(t *testing.T) {
	// now = Fri 2026-12-18; weeks start Monday: 11-30, 12-07, 12-14.
	sb, _ := newSB(t, []storage.ScoreRow{
		row("a", "T1059.001", "detected", iv(10), 1*day),  // 12-17 -> week 12-14
		row("a", "T1059.001", "miss", nil, 2*day),         // 12-16 -> week 12-14
		row("a", "T1059.001", "detected", iv(30), 11*day), // 12-07 (Mon) -> week 12-07
		row("b", "T1047", "inconclusive", nil, 5*day),     // 12-13 (Sun) -> week 12-07, no conclusive data
	})
	pts, err := sb.Trend(context.Background(), MetricDetectionRate, 21, GranularityWeekly)
	if err != nil {
		t.Fatal(err)
	}
	// since = 11-27 (Fri) -> first bucket 11-23.
	wantStarts := []string{"2026-11-23", "2026-11-30", "2026-12-07", "2026-12-14"}
	if len(pts) != len(wantStarts) {
		t.Fatalf("points = %d: %+v", len(pts), pts)
	}
	for i, p := range pts {
		if p.Start.Format("2006-01-02") != wantStarts[i] || p.Start.Weekday() != time.Monday {
			t.Errorf("bucket %d start = %v", i, p.Start)
		}
	}
	if pts[0].Value != nil || pts[1].Value != nil || pts[0].Samples != 0 {
		t.Errorf("empty buckets must be nil: %+v %+v", pts[0], pts[1])
	}
	if fv(pts[2].Value) != 1 || pts[2].Samples != 2 {
		t.Errorf("week 12-07 = %+v (inconclusive must not count; Sunday belongs to the week before Monday)", pts[2])
	}
	if fv(pts[3].Value) != 0.5 || pts[3].Samples != 2 {
		t.Errorf("week 12-14 = %+v", pts[3])
	}
}

func TestTrendOtherMetricsAndGranularities(t *testing.T) {
	rows := []storage.ScoreRow{
		row("a", "T1059.001", "detected", iv(10), 1*day),
		row("a", "T1059.001", "detected", iv(50), 1*day),
		row("a", "T1059.001", "detected", iv(90), 1*day),
		row("b", "T1047", "miss", nil, 3*day),
	}
	sb, _ := newSB(t, rows)
	p50, _ := sb.Trend(context.Background(), MetricMTTDP50, 3, GranularityDaily)
	p95, _ := sb.Trend(context.Background(), MetricMTTDP95, 3, GranularityDaily)
	cnt, _ := sb.Trend(context.Background(), MetricCampaigns, 3, GranularityDaily)
	// days 3 -> since 12-15 12:00 -> buckets 12-15, 16, 17, 18
	if len(p50) != 4 || len(cnt) != 4 {
		t.Fatalf("daily points = %d / %d", len(p50), len(cnt))
	}
	if fv(p50[2].Value) != 50 || fv(p95[2].Value) != 90 || p50[0].Value != nil {
		t.Errorf("p50=%v p95=%v first=%v", fv(p50[2].Value), fv(p95[2].Value), p50[0].Value)
	}
	if fv(cnt[2].Value) != 3 || fv(cnt[0].Value) != 1 || fv(cnt[1].Value) != 0 || fv(cnt[3].Value) != 0 {
		t.Errorf("campaign counts = %v %v %v %v (empty buckets must be a real 0)", fv(cnt[0].Value), fv(cnt[1].Value), fv(cnt[2].Value), fv(cnt[3].Value))
	}

	mo, err := sb.Trend(context.Background(), MetricCampaigns, 60, GranularityMonthly)
	if err != nil || len(mo) != 3 || mo[0].Start.Format("2006-01-02") != "2026-10-01" || fv(mo[2].Value) != 4 {
		t.Errorf("monthly = %+v err=%v", mo, err)
	}
}

func TestTrendDefaultsAndValidation(t *testing.T) {
	sb, _ := newSB(t, nil)
	pts, err := sb.Trend(context.Background(), "", 0, "")
	if err != nil || len(pts) < 4 || pts[0].Start.Weekday() != time.Monday {
		t.Errorf("defaults: %d points err=%v", len(pts), err)
	}
	if _, err := sb.Trend(context.Background(), "revenue", 30, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad metric: %v", err)
	}
	if _, err := sb.Trend(context.Background(), "", 30, "hourly"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad granularity: %v", err)
	}
}

func TestBucketHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"2026-12-13": "2026-12-07", // Sunday -> previous Monday
		"2026-12-14": "2026-12-14", // Monday
		"2026-12-20": "2026-12-14",
		"2026-01-01": "2025-12-29", // crosses the year
	} {
		tm, _ := time.Parse("2006-01-02", in)
		if got := bucketStart(tm.Add(15*time.Hour), GranularityWeekly).Format("2006-01-02"); got != want {
			t.Errorf("week(%s) = %s, want %s", in, got, want)
		}
	}
	d := time.Date(2026, 12, 18, 23, 59, 0, 0, time.FixedZone("x", -3*3600)) // 02:59 UTC next day
	if got := bucketStart(d, GranularityDaily); got.Format("2006-01-02") != "2026-12-19" {
		t.Errorf("tz not normalised to UTC: %v", got)
	}
	if got := bucketStart(d, GranularityMonthly); got.Format("2006-01-02") != "2026-12-01" {
		t.Errorf("month = %v", got)
	}
}

func TestDefaultClock(t *testing.T) {
	sb := New(loadCat(t), &fakeStore{}, Options{})
	if time.Since(sb.now()) > time.Second {
		t.Error("default clock wrong")
	}
}
