// Package scoreboard computes the detection-coverage metrics shown on the
// dashboard: detection rate, MTTD percentiles, coverage per ATT&CK tactic and
// trend over time.
//
// Counting rules (these decide whether the numbers are honest):
//
//   - Only measured campaigns count: completed with a verdict. Dry runs,
//     aborted and errored campaigns never do.
//   - detection_rate = detected / (detected + partial + miss). "partial"
//     counts as NOT detected (a strict rate); it is reported separately.
//   - "inconclusive" is neither a success nor a failure: it is excluded from
//     the denominator and reported on its own, so an unreliable measurement
//     can neither inflate nor deflate the rate.
//   - A rate with no conclusive results is null, never 0%: "no data" and "0%
//     detected" are different statements.
//   - MTTD percentiles use the nearest-rank method over DETECTED campaigns
//     that recorded an MTTD, and are null when there are none.
//
// Everything is computed in Go from raw rows so the rules above are in one
// place and unit-testable; volume is small (bounded by storage.ListScoreRows).
package scoreboard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Metric names accepted by Trend.
const (
	MetricDetectionRate = "detection_rate"
	MetricMTTDP50       = "mttd_p50"
	MetricMTTDP95       = "mttd_p95"
	MetricCampaigns     = "campaigns"
)

// Trend granularities.
const (
	GranularityDaily   = "daily"
	GranularityWeekly  = "weekly"
	GranularityMonthly = "monthly"
)

const (
	defaultDays   = 30
	maxDays       = 365
	unknownTactic = "unknown"
)

// ErrInvalid means a request parameter was rejected.
var ErrInvalid = errors.New("scoreboard: invalid parameter")

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	ListScoreRows(ctx context.Context, since time.Time) ([]storage.ScoreRow, error)
	CountOpenGapsByType(ctx context.Context) (map[string]int, error)
}

// Options tunes the Scoreboard.
type Options struct {
	Now func() time.Time
}

// Scoreboard computes metrics.
type Scoreboard struct {
	cat   *catalog.Catalog
	store Store
	now   func() time.Time
}

// Summary is the headline metrics for a window.
type Summary struct {
	Days            int
	Since, Until    time.Time
	Campaigns       int // measured campaigns (all verdicts)
	Detected        int
	Partial         int
	Miss            int
	Inconclusive    int
	Conclusive      int      // detected + partial + miss
	DetectionRate   *float64 // detected / conclusive; nil when conclusive == 0
	PartialRate     *float64 // partial / conclusive
	MTTDP50Seconds  *int
	MTTDP95Seconds  *int
	CampaignsLast7d int
	OpenGaps        map[string]int // always has all four gap types
}

// TacticCoverage is the coverage of one ATT&CK tactic in a window.
type TacticCoverage struct {
	Tactic             string
	TechniquesTotal    int // distinct techniques with an approved inject
	TechniquesTested   int // of those, tested at least once in the window
	TechniquesDetected int // of those, whose latest conclusive result is detected
	Detected           int
	Partial            int
	Miss               int
	Inconclusive       int
	DetectionRate      *float64
}

// TrendPoint is one time bucket.
type TrendPoint struct {
	Start   time.Time
	Value   *float64 // nil when the bucket has no data for the metric
	Samples int      // campaigns in the bucket (all verdicts)
}

// New builds a Scoreboard.
func New(cat *catalog.Catalog, store Store, opt Options) *Scoreboard {
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Scoreboard{cat: cat, store: store, now: opt.Now}
}

// Summary returns headline metrics for the last days days (default 30, max 365).
func (s *Scoreboard) Summary(ctx context.Context, days int) (*Summary, error) {
	const op = "scoreboard.Summary"
	days, err := normDays(days)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	now := s.now()
	rows, err := s.store.ListScoreRows(ctx, now.Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	gaps, err := s.store.CountOpenGapsByType(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	sum := &Summary{Days: days, Since: now.Add(-time.Duration(days) * 24 * time.Hour), Until: now,
		OpenGaps: map[string]int{"telemetry_gap": 0, "rule_gap": 0, "rule_silent": 0, "tuning_gap": 0}}
	for k, v := range gaps {
		sum.OpenGaps[k] = v
	}
	var mttd []int
	week := now.Add(-7 * 24 * time.Hour)
	var c counts
	for _, r := range rows {
		c.add(r.Verdict)
		if !r.At.Before(week) {
			sum.CampaignsLast7d++
		}
		if r.Verdict == "detected" && r.MTTDSeconds != nil {
			mttd = append(mttd, *r.MTTDSeconds)
		}
	}
	sum.Campaigns, sum.Detected, sum.Partial, sum.Miss, sum.Inconclusive = c.total(), c.detected, c.partial, c.miss, c.inconclusive
	sum.Conclusive = c.conclusive()
	sum.DetectionRate = c.rate(c.detected)
	sum.PartialRate = c.rate(c.partial)
	sum.MTTDP50Seconds = percentile(mttd, 50)
	sum.MTTDP95Seconds = percentile(mttd, 95)
	return sum, nil
}

// Tactics returns coverage per tactic, including tactics of approved catalog
// injects that were never tested in the window (so gaps in testing are visible).
func (s *Scoreboard) Tactics(ctx context.Context, days int) ([]TacticCoverage, error) {
	const op = "scoreboard.Tactics"
	days, err := normDays(days)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	now := s.now()
	rows, err := s.store.ListScoreRows(ctx, now.Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	type acc struct {
		c        counts
		total    map[string]bool // approved techniques
		tested   map[string]bool
		latest   map[string]string // technique -> latest conclusive verdict
		latestAt map[string]time.Time
	}
	byTactic := map[string]*acc{}
	get := func(t string) *acc {
		a := byTactic[t]
		if a == nil {
			a = &acc{total: map[string]bool{}, tested: map[string]bool{}, latest: map[string]string{}, latestAt: map[string]time.Time{}}
			byTactic[t] = a
		}
		return a
	}
	for _, spec := range s.cat.ListApproved() {
		get(spec.Tactic).total[spec.TechniqueID] = true
	}
	for _, r := range rows {
		tactic := unknownTactic
		if spec, err := s.cat.Get(r.InjectID); err == nil {
			tactic = spec.Tactic
		}
		a := get(tactic)
		a.c.add(r.Verdict)
		a.tested[r.TechniqueID] = true
		if r.Verdict != "inconclusive" && !r.At.Before(a.latestAt[r.TechniqueID]) {
			a.latest[r.TechniqueID], a.latestAt[r.TechniqueID] = r.Verdict, r.At
		}
	}

	out := make([]TacticCoverage, 0, len(byTactic))
	for tactic, a := range byTactic {
		tc := TacticCoverage{Tactic: tactic, TechniquesTotal: len(a.total),
			Detected: a.c.detected, Partial: a.c.partial, Miss: a.c.miss, Inconclusive: a.c.inconclusive,
			DetectionRate: a.c.rate(a.c.detected)}
		for tech := range a.total {
			if a.tested[tech] {
				tc.TechniquesTested++
			}
			if a.latest[tech] == "detected" {
				tc.TechniquesDetected++
			}
		}
		out = append(out, tc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tactic < out[j].Tactic })
	return out, nil
}

// Trend returns one point per bucket from the start of the window to now.
// Empty buckets are present with a nil Value (except "campaigns", where 0 is a
// real count), so charts show gaps instead of inventing data.
func (s *Scoreboard) Trend(ctx context.Context, metric string, days int, granularity string) ([]TrendPoint, error) {
	const op = "scoreboard.Trend"
	switch metric {
	case "":
		metric = MetricDetectionRate
	case MetricDetectionRate, MetricMTTDP50, MetricMTTDP95, MetricCampaigns:
	default:
		return nil, fmt.Errorf("%s: %w: unknown metric %q", op, ErrInvalid, metric)
	}
	switch granularity {
	case "":
		granularity = GranularityWeekly
	case GranularityDaily, GranularityWeekly, GranularityMonthly:
	default:
		return nil, fmt.Errorf("%s: %w: unknown granularity %q", op, ErrInvalid, granularity)
	}
	days, err := normDays(days)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	now := s.now()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)
	rows, err := s.store.ListScoreRows(ctx, since)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	type bucket struct {
		c    counts
		mttd []int
	}
	buckets := map[time.Time]*bucket{}
	for _, r := range rows {
		k := bucketStart(r.At, granularity)
		b := buckets[k]
		if b == nil {
			b = &bucket{}
			buckets[k] = b
		}
		b.c.add(r.Verdict)
		if r.Verdict == "detected" && r.MTTDSeconds != nil {
			b.mttd = append(b.mttd, *r.MTTDSeconds)
		}
	}

	var out []TrendPoint
	for k := bucketStart(since, granularity); !k.After(now); k = nextBucket(k, granularity) {
		p := TrendPoint{Start: k}
		if b := buckets[k]; b != nil {
			p.Samples = b.c.total()
			switch metric {
			case MetricDetectionRate:
				p.Value = b.c.rate(b.c.detected)
			case MetricMTTDP50:
				p.Value = intToFloat(percentile(b.mttd, 50))
			case MetricMTTDP95:
				p.Value = intToFloat(percentile(b.mttd, 95))
			case MetricCampaigns:
				v := float64(b.c.total())
				p.Value = &v
			}
		} else if metric == MetricCampaigns {
			zero := 0.0
			p.Value = &zero
		}
		out = append(out, p)
	}
	return out, nil
}

// ---- helpers ----

type counts struct{ detected, partial, miss, inconclusive int }

func (c *counts) add(verdict string) {
	switch verdict {
	case "detected":
		c.detected++
	case "partial":
		c.partial++
	case "miss":
		c.miss++
	case "inconclusive":
		c.inconclusive++
	}
}
func (c *counts) conclusive() int { return c.detected + c.partial + c.miss }
func (c *counts) total() int      { return c.conclusive() + c.inconclusive }

// rate returns n / conclusive rounded to 4 decimals, or nil with no conclusive data.
func (c *counts) rate(n int) *float64 {
	if c.conclusive() == 0 {
		return nil
	}
	v := math.Round(float64(n)/float64(c.conclusive())*10000) / 10000
	return &v
}

// percentile is the nearest-rank percentile; nil for an empty sample.
func percentile(vals []int, p float64) *int {
	if len(vals) == 0 {
		return nil
	}
	s := append([]int(nil), vals...)
	sort.Ints(s)
	rank := int(math.Ceil(p / 100 * float64(len(s))))
	if rank < 1 {
		rank = 1
	}
	v := s[rank-1]
	return &v
}

func intToFloat(v *int) *float64 {
	if v == nil {
		return nil
	}
	f := float64(*v)
	return &f
}

func normDays(days int) (int, error) {
	if days == 0 {
		return defaultDays, nil
	}
	if days < 1 || days > maxDays {
		return 0, fmt.Errorf("%w: days must be 1..%d, got %d", ErrInvalid, maxDays, days)
	}
	return days, nil
}

// bucketStart truncates t (UTC) to the start of its day, ISO week (Monday) or month.
func bucketStart(t time.Time, g string) time.Time {
	t = t.UTC()
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	switch g {
	case GranularityWeekly:
		return day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7))
	case GranularityMonthly:
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	return day
}

func nextBucket(t time.Time, g string) time.Time {
	switch g {
	case GranularityWeekly:
		return t.AddDate(0, 0, 7)
	case GranularityMonthly:
		return t.AddDate(0, 1, 0)
	}
	return t.AddDate(0, 0, 1)
}

var _ Store = (*storage.Store)(nil)
