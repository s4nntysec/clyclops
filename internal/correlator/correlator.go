// Package correlator turns "what the SIEM saw" into a detection verdict.
//
// For one finished campaign it queries the SIEM for the inject's expected
// events on the target host inside the detection window, and classifies:
//
//	detected      every expected event ID was seen in the window
//	partial       some, but not all, were seen
//	miss          none were seen
//	inconclusive  absence cannot be proven (see below)
//
// The central rule is that a "miss" or "partial" is only reported when absence
// is actually proven, because a false miss manufactures a fake gap and a bogus
// Sigma rule. A verdict is therefore inconclusive when:
//
//   - the execution failed (nothing ran, so nothing can be missing);
//   - the detection window (plus ingestion grace) has not closed yet;
//   - the SIEM result was truncated before all expected events were found.
//
// Evidence is strict: only events for the target host, with an expected event
// ID, timestamped inside [T0 - skew, T0 + window] count. Events before T0 are
// pre-existing noise (event 4688 fires constantly on any host) and never count
// as detection. A SIEM failure returns an error and records no verdict.
//
// TODO(clarify): the typical event -> queryable latency in FortiSIEM; it
// drives the default IngestionGrace.
package correlator

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/siem"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Evidence attribution levels.
const (
	AttributionMarker = "marker" // an event carries the implant marker of this run
	AttributionWindow = "window" // matched by host and time window only
)

// HasMarker reports whether any text attribute of the event contains marker
// (case-insensitive). An empty marker never matches.
func HasMarker(e siem.Event, marker string) bool {
	marker = strings.ToLower(strings.TrimSpace(marker))
	if marker == "" {
		return false
	}
	for _, v := range e.Raw {
		if s, ok := v.(string); ok && strings.Contains(strings.ToLower(s), marker) {
			return true
		}
	}
	return false
}

// Verdict values (match the campaigns/verdicts CHECK constraints).
const (
	VerdictDetected     = "detected"
	VerdictPartial      = "partial"
	VerdictMiss         = "miss"
	VerdictInconclusive = "inconclusive"
)

const (
	auditActor        = "cyclops-correlator"
	defaultGrace      = 30 * time.Second
	defaultMaxResults = 1000
)

// VerdictStore persists verdicts (satisfied by *storage.Store).
type VerdictStore interface {
	InsertVerdict(ctx context.Context, v *storage.Verdict) error
}

// Auditor records audit entries (satisfied by *auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// Request describes one campaign to evaluate.
type Request struct {
	CampaignID uuid.UUID
	Inject     catalog.InjectSpec
	TargetHost string
	T0         time.Time // when the inject started
	// ExecutionFailed marks a campaign whose inject did not run to completion;
	// the verdict is then inconclusive and the SIEM is not queried.
	ExecutionFailed bool
	// Marker (optional) is the OpenAEV implant process-name prefix of this run
	// (openaev.ImplantMarker). It only labels evidence: an event whose raw text
	// contains it is attributed to this run with certainty. It never changes a
	// verdict, because not every telemetry source records process lineage.
	Marker string
}

// Outcome is the pure classification result.
type Outcome struct {
	Verdict     string
	MTTDSeconds *int
	FoundIDs    []string
	MissingIDs  []string
	Matched     []siem.Event // events that counted as evidence
	Reason      string
	// MarkerEvents is how many matched events carry the run's marker.
	MarkerEvents int
	// Attribution is "marker" when at least one matched event carries the
	// marker (the SIEM provably sees this run), else "window" (host + time only).
	Attribution string
}

// Options tunes the Correlator.
type Options struct {
	// IngestionGrace is how long after the window closes the SIEM is still
	// allowed to be catching up. Default 30s.
	IngestionGrace time.Duration
	// SkewTolerance widens the start of the window to absorb host/SIEM clock
	// skew. Default 0 (strict: nothing before T0 counts).
	SkewTolerance time.Duration
	// MarkerRequiredIDs lists expected event ids whose telemetry carries process
	// lineage (Sysmon "1", Windows "4688"). For a run that has an implant marker,
	// an event with one of these ids counts only if it carries the marker: process
	// creation fires constantly on any host, so without it ambient activity
	// inside the window would pass as detection. Empty (default) keeps
	// host + window attribution for every id. Enable it only where the SIEM
	// really keeps parent-process text in the raw message, or runs will read as
	// false misses.
	MarkerRequiredIDs []string
	// MaxResults caps events fetched per query (scope.max_events_per_campaign).
	MaxResults int
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Correlator evaluates campaigns against the SIEM.
type Correlator struct {
	siem  siem.ClientIface
	store VerdictStore
	audit Auditor
	opt   Options
}

// New builds a Correlator.
func New(s siem.ClientIface, store VerdictStore, audit Auditor, opt Options) *Correlator {
	if opt.IngestionGrace <= 0 {
		opt.IngestionGrace = defaultGrace
	}
	if opt.MaxResults <= 0 {
		opt.MaxResults = defaultMaxResults
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Correlator{siem: s, store: store, audit: audit, opt: opt}
}

// Correlate queries the SIEM, classifies, persists the verdict and audits it.
// If only the audit write fails, the stored verdict and a non-nil result are
// returned together with the error.
func (c *Correlator) Correlate(ctx context.Context, req Request) (*storage.Verdict, error) {
	const op = "correlator.Correlate"
	now := c.opt.Now()
	if err := validate(req, now); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	expected := dedupe(req.Inject.ExpectedEventIDs)
	windowEnd := req.T0.Add(time.Duration(req.Inject.DetectionWindowSeconds) * time.Second)

	var out Outcome
	var query string
	if req.ExecutionFailed {
		out = Outcome{Verdict: VerdictInconclusive, MissingIDs: expected, Attribution: AttributionWindow,
			Reason: "execution failed; nothing to measure"}
	} else {
		res, err := c.siem.QueryEvents(ctx, req.TargetHost, expected,
			req.T0.Add(-c.opt.SkewTolerance), windowEnd, c.opt.MaxResults)
		if err != nil {
			return nil, fmt.Errorf("%s: siem query: %w", op, err)
		}
		query = res.Query
		out = Evaluate(req, expected, windowEnd, now, c.opt, res)
	}

	v := &storage.Verdict{
		CampaignID: req.CampaignID, TechniqueID: req.Inject.TechniqueID, InjectID: req.Inject.ID,
		TargetHost: req.TargetHost, T0: req.T0, TQueried: now, Verdict: out.Verdict,
		MTTDSeconds: out.MTTDSeconds, SIEMQuery: query,
		EventsFound: eventsJSON(out.Matched, req.Marker),
		EventsExpected: map[string]any{
			"event_ids": expected, "window_seconds": req.Inject.DetectionWindowSeconds,
			"found_ids": nonNil(out.FoundIDs), "missing_ids": nonNil(out.MissingIDs), "reason": out.Reason,
			"attribution": out.Attribution, "marker_events": out.MarkerEvents,
		},
	}
	if req.Marker != "" {
		v.EventsExpected["marker"] = req.Marker
	}
	if err := c.store.InsertVerdict(ctx, v); err != nil {
		return nil, fmt.Errorf("%s: store verdict: %w", op, err)
	}
	if _, err := c.audit.Log(ctx, "campaign", req.CampaignID.String(), "verdict_recorded", auditActor,
		map[string]any{"verdict": out.Verdict, "technique_id": req.Inject.TechniqueID,
			"inject_id": req.Inject.ID, "target_host": req.TargetHost, "reason": out.Reason}); err != nil {
		return v, fmt.Errorf("%s: audit: %w", op, err)
	}
	return v, nil
}

// Evaluate is the pure classification step (no I/O), exported for reuse and
// direct testing. expected must be deduplicated; windowEnd = T0 + window.
func Evaluate(req Request, expected []string, windowEnd, now time.Time, opt Options, res *siem.QueryResult) Outcome {
	want := make(map[string]bool, len(expected))
	for _, id := range expected {
		want[id] = true
	}
	lo := req.T0.Add(-opt.SkewTolerance)
	strict := map[string]bool{}
	if strings.TrimSpace(req.Marker) != "" {
		for _, id := range opt.MarkerRequiredIDs {
			strict[strings.TrimSpace(id)] = true
		}
	}
	earliest := map[string]time.Time{}
	var matched []siem.Event
	for _, e := range res.Events {
		if !want[e.EventID] || e.Timestamp.Before(lo) || e.Timestamp.After(windowEnd) ||
			!sameHost(e.Host, req.TargetHost) {
			continue
		}
		if strict[e.EventID] && !HasMarker(e, req.Marker) {
			continue // lineage-bearing event of some other process: ambient, not this run
		}
		matched = append(matched, e)
		if t, ok := earliest[e.EventID]; !ok || e.Timestamp.Before(t) {
			earliest[e.EventID] = e.Timestamp
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Timestamp.Before(matched[j].Timestamp) })

	out := Outcome{Matched: matched, Attribution: AttributionWindow}
	for _, e := range matched {
		if HasMarker(e, req.Marker) {
			out.MarkerEvents++
		}
	}
	if out.MarkerEvents > 0 {
		out.Attribution = AttributionMarker
	}
	var first *time.Time
	for _, id := range expected {
		if t, ok := earliest[id]; ok {
			out.FoundIDs = append(out.FoundIDs, id)
			if first == nil || t.Before(*first) {
				tt := t
				first = &tt
			}
		} else {
			out.MissingIDs = append(out.MissingIDs, id)
		}
	}
	if first != nil {
		s := int(first.Sub(req.T0) / time.Second)
		if s < 0 {
			s = 0 // within skew tolerance
		}
		out.MTTDSeconds = &s
	}

	switch {
	case len(out.MissingIDs) == 0:
		out.Verdict, out.Reason = VerdictDetected, "all expected events observed"
	case res.Truncated:
		out.Verdict, out.Reason = VerdictInconclusive, "SIEM result truncated before all expected events were found"
	case now.Before(windowEnd.Add(opt.IngestionGrace)):
		out.Verdict, out.Reason = VerdictInconclusive, "detection window (plus ingestion grace) still open"
	case len(out.FoundIDs) > 0:
		out.Verdict, out.Reason = VerdictPartial, "some expected events missing after window closed"
	default:
		out.Verdict, out.Reason = VerdictMiss, "no expected events observed after window closed"
	}
	return out
}

func validate(req Request, now time.Time) error {
	switch {
	case req.CampaignID == uuid.Nil:
		return fmt.Errorf("campaign id is required")
	case req.T0.IsZero():
		return fmt.Errorf("T0 is required")
	case req.T0.After(now):
		return fmt.Errorf("T0 %s is in the future", req.T0.Format(time.RFC3339))
	case req.Inject.DetectionWindowSeconds <= 0:
		return fmt.Errorf("inject %q has no detection window", req.Inject.ID)
	case len(req.Inject.ExpectedEventIDs) == 0:
		return fmt.Errorf("inject %q has no expected event ids", req.Inject.ID)
	case strings.TrimSpace(req.TargetHost) == "":
		return fmt.Errorf("target host is required")
	}
	return nil
}

// sameHost compares hosts tolerantly: case-insensitive, and an FQDN matches its
// short name ("canary-01.corp.local" == "canary-01"). IP literals must match
// exactly. An event with no host field is accepted: the SIEM query is already
// filtered by host server-side, so dropping it would create a false miss. Only
// an explicit mismatch is rejected.
func sameHost(eventHost, target string) bool {
	a, b := strings.ToLower(strings.TrimSpace(eventHost)), strings.ToLower(strings.TrimSpace(target))
	if a == "" {
		return true
	}
	if b == "" {
		return false
	}
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	short := func(s string) string { return strings.SplitN(s, ".", 2)[0] }
	return short(a) == short(b)
}

func dedupe(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func eventsJSON(evs []siem.Event, marker string) []any {
	out := make([]any, 0, len(evs))
	for _, e := range evs {
		m := map[string]any{"event_id": e.EventID, "event_type": e.EventType, "host": e.Host,
			"timestamp": e.Timestamp.UTC().Format(time.RFC3339), "raw": e.Raw}
		if e.User != nil {
			m["user"] = *e.User
		}
		if HasMarker(e, marker) {
			m["marker"] = true
		}
		out = append(out, m)
	}
	return out
}

// Compile-time checks that the production types satisfy the ports.
var (
	_ VerdictStore = (*storage.Store)(nil)
	_ Auditor      = (*auditlog.Logger)(nil)
)
