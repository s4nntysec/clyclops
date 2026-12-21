// Package expectations writes CyclOps verdicts back to OpenAEV, so the result
// of a measured campaign also shows up inside the simulation that ran it.
//
// CyclOps registers as a security-platform collector and answers the
// expectations of the atomic testing it launched. What it asserts is narrow and
// stated in the metadata: the expected telemetry was (or was not) found in the
// SIEM for this host and window. That is evidence a log was produced, so by
// default only LOGGING expectations are answered; DETECTION is opt-in for
// teams that accept "expected events seen" as detection.
//
// Only conclusive verdicts are written: detected -> success; partial and miss
// -> failure. Inconclusive says nothing and is never sent. Metadata carries
// ids and counts only, never raw events.
package expectations

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Client is the OpenAEV surface the reporter needs (*openaev.Client).
type Client interface {
	PendingExpectations(ctx context.Context, s openaev.CollectorSpec, injectID string) ([]openaev.Expectation, error)
	AnswerExpectation(ctx context.Context, s openaev.CollectorSpec, expectationID string, success bool, metadata map[string]string) error
}

// Reporter answers OpenAEV expectations from verdicts.
type Reporter struct {
	c    Client
	spec openaev.CollectorSpec
}

// New builds a Reporter; spec must be valid.
func New(c Client, spec openaev.CollectorSpec) (*Reporter, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &Reporter{c: c, spec: spec}, nil
}

// Success maps a verdict to the collector answer. ok is false for verdicts that
// must not be sent.
func Success(verdict string) (success, ok bool) {
	switch verdict {
	case "detected":
		return true, true
	case "partial", "miss":
		return false, true
	}
	return false, false
}

// Report answers every pending expectation of the atomic testing that this
// collector may answer, and returns how many were answered. A failure on one
// expectation does not stop the others; the errors are joined.
func (r *Reporter) Report(ctx context.Context, atomicTestingID string, v *storage.Verdict) (int, error) {
	const op = "expectations.Report"
	if v == nil || strings.TrimSpace(atomicTestingID) == "" {
		return 0, nil
	}
	success, ok := Success(v.Verdict)
	if !ok {
		return 0, nil
	}
	pending, err := r.c.PendingExpectations(ctx, r.spec, atomicTestingID)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	meta := metadata(v)
	answered := 0
	var errs []error
	for _, e := range pending {
		if err := r.c.AnswerExpectation(ctx, r.spec, e.ID, success, meta); err != nil {
			errs = append(errs, fmt.Errorf("%s: expectation %s: %w", op, e.ID, err))
			continue
		}
		answered++
	}
	return answered, errors.Join(errs...)
}

const maxMeta = 300

func metadata(v *storage.Verdict) map[string]string {
	m := map[string]string{
		"cyclops_campaign":  v.CampaignID.String(),
		"cyclops_verdict":   v.Verdict,
		"cyclops_host":      v.TargetHost,
		"cyclops_inject":    v.InjectID,
		"cyclops_technique": v.TechniqueID,
	}
	if v.MTTDSeconds != nil {
		m["cyclops_mttd_seconds"] = strconv.Itoa(*v.MTTDSeconds)
	}
	for _, k := range []string{"attribution", "marker_events"} {
		if x, ok := v.EventsExpected[k]; ok {
			m["cyclops_"+k] = fmt.Sprint(x)
		}
	}
	for _, k := range []string{"found_ids", "missing_ids"} {
		if ids := strs(v.EventsExpected[k]); len(ids) > 0 {
			m["cyclops_"+k] = clip(strings.Join(ids, ","), maxMeta)
		}
	}
	return m
}

func strs(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
