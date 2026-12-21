package handlers

import (
	"strings"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/coverage"
	"github.com/soow-sigma/cyclops/internal/scoreboard"
	"github.com/soow-sigma/cyclops/internal/storage"
)

func TestReportEndpointIsReadableByEveryRoleAndIsMarkdown(t *testing.T) {
	r := newRig(t)
	want(t, r.do("", "GET", "/api/v1/report", ""), 401)
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/report?days=7", "")
		want(t, rec, 200)
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
			t.Errorf("content-type = %s", ct)
		}
		body := rec.Body.String()
		for _, s := range []string{"# CyclOps security coverage report", "last 7 days", "## Coverage by tactic", "| execution |", "## Coverage frontier by host", "| canary-01 |", "## Gap retests"} {
			if !strings.Contains(body, s) {
				t.Errorf("%s: report lacks %q:\n%s", who, s, body)
			}
		}
	}
	want(t, r.do("rev", "GET", "/api/v1/report?days=abc", ""), 400)
	want(t, r.do("rev", "POST", "/api/v1/report", ""), 405)
}

func TestRenderReportFactsAndEscaping(t *testing.T) {
	dr, mean := 0.75, 7200.0
	p50 := 42
	out := renderReport(reportInput{
		Now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC), Days: 30,
		Summary: &scoreboard.Summary{Campaigns: 9, Conclusive: 8, Detected: 6, Partial: 1, Miss: 1, Inconclusive: 1, DetectionRate: &dr, MTTDP50Seconds: &p50,
			OpenGaps: map[string]int{"rule_gap": 2, "telemetry_gap": 1}},
		Hosts: []coverage.HostCoverage{{Host: "evil|host\nname", Summary: coverage.Summary{Total: 4, Detected: 2, Gap: 1, Untested: 1, CoveragePct: 50},
			Cells: []coverage.Cell{{TechniqueID: "T1059.001", DataSource: "process_creation", State: coverage.TestedGap}, {TechniqueID: "T1", DataSource: "x", State: coverage.TestedDetected}}}},
		Retests: &storage.RetestMetrics{Fixed: 2, StillGap: 1, MeanSecondsToClose: &mean, Regressions: 1},
	})
	for _, s := range []string{"2026-12-21 12:00 UTC", "Detection rate: 75%", "partial rate: n/a", "p50 42s · p95 n/a", "Open gaps: rule_gap 2 · telemetry_gap 1",
		"| evil\\|host name | 4 | 50% | 2 | 0 | 1 | 0 | 1 |", "Known gaps on evil\\|host name: T1059.001 (process_creation)", "Mean time to close a gap: 2.0 h", "Regressions (fixed, then missed again): 1",
		"does not by itself prove that an alert fired"} {
		if !strings.Contains(out, s) {
			t.Errorf("report lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "T1,") || strings.Contains(out, "Known gaps on evil\\|host name: T1059.001 (process_creation), T1") {
		t.Error("a detected cell was listed as a gap")
	}
	// minimal input must not panic and keeps the caveat
	if o := renderReport(reportInput{Now: time.Now(), Days: 1}); !strings.Contains(o, "# CyclOps") || strings.Contains(o, "## Gap retests") {
		t.Errorf("minimal = %s", o)
	}
}
