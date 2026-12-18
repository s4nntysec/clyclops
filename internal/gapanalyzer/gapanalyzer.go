// Package gapanalyzer explains WHY a campaign was not cleanly detected by
// classifying the weakness into one of four gap types:
//
//	telemetry_gap  expected events never reached the SIEM (data not collected)
//	rule_gap       no detection rule in the SIEM covers the technique
//	rule_silent    an enabled rule exists and telemetry was present, but no
//	               alert fired
//	tuning_gap     rules exist but are all disabled or suppressed
//
// The analyzer only asserts what the data proves, and prefers saying nothing
// to saying something false (a wrong gap becomes a wrong Sigma rule):
//
//   - inconclusive verdicts produce no gaps;
//   - rule_gap / tuning_gap / rule_silent need the SIEM rule inventory; if it
//     cannot be fetched the call fails (so it is retried, not silently
//     incomplete), and an EMPTY inventory is treated as "unavailable" (it more
//     likely means a permissions problem than a SIEM with zero rules);
//   - rule_silent additionally needs an explicit alert check (AlertCheck): the
//     correlator measures telemetry, not alerts, so without that evidence the
//     analyzer never claims a rule was silent;
//   - tuning_gap is only claimed from explicit disabled/suppressed flags.
//
// TODO(clarify): FortiSIEM rule-inventory shape, and whether suppressed alerts
// are exposed (open points 4 and 8 of the plan). Field names parsed in
// parseRule are assumptions.
package gapanalyzer

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/siem"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Gap types (match the gaps CHECK constraint).
const (
	GapTelemetry  = "telemetry_gap"
	GapRule       = "rule_gap"
	GapRuleSilent = "rule_silent"
	GapTuning     = "tuning_gap"
)

const auditActor = "cyclops-gapanalyzer"

// GapStore persists gaps (satisfied by *storage.Store).
type GapStore interface {
	InsertGap(ctx context.Context, g *storage.Gap) error
}

// Auditor records audit entries (satisfied by *auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// AlertCheck is optional evidence about whether the SIEM raised an alert for
// the simulated activity. Leave Input.Alerts nil when alerts were not checked.
type AlertCheck struct {
	Observed bool
}

// Input is one verdict to analyze.
type Input struct {
	Verdict *storage.Verdict // must be persisted (non-nil ID)
	Inject  catalog.InjectSpec
	Alerts  *AlertCheck
}

// Finding is a classified weakness before persistence.
type Finding struct {
	GapType     string
	Description string
}

// Result is the outcome of Analyze.
type Result struct {
	Gaps  []*storage.Gap
	Notes []string // why some gaps could not be assessed
}

// Rule is a normalized SIEM detection rule.
type Rule struct {
	Name       string
	Enabled    bool
	Suppressed bool
	Techniques []string
}

// Analyzer classifies gaps for verdicts.
type Analyzer struct {
	siem  siem.ClientIface
	store GapStore
	audit Auditor
}

// New builds an Analyzer.
func New(s siem.ClientIface, store GapStore, audit Auditor) *Analyzer {
	return &Analyzer{siem: s, store: store, audit: audit}
}

// Analyze classifies the verdict, persists the gaps and audits them. If only
// the audit write fails, the stored gaps are returned together with the error.
func (a *Analyzer) Analyze(ctx context.Context, in Input) (*Result, error) {
	const op = "gapanalyzer.Analyze"
	if err := validate(in); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	res := &Result{}
	if in.Verdict.Verdict == "inconclusive" {
		res.Notes = append(res.Notes, "verdict inconclusive: no gaps asserted")
		return res, nil
	}

	raw, err := a.siem.GetRuleInventory(ctx)
	if err != nil && !errors.Is(err, siem.ErrNotSupported) {
		return nil, fmt.Errorf("%s: rule inventory: %w", op, err)
	}
	// An SIEM without an inventory API behaves like an empty inventory: telemetry
	// gaps are still assessed, rule-based claims are not made.
	rules := parseRules(raw)
	if len(rules) == 0 {
		res.Notes = append(res.Notes, "rule inventory empty or unreadable: rule-based gaps not assessed")
	}

	findings, notes := Classify(in, rules)
	res.Notes = append(res.Notes, notes...)

	for _, f := range findings {
		g := &storage.Gap{CampaignID: in.Verdict.CampaignID, VerdictID: in.Verdict.ID,
			TechniqueID: in.Inject.TechniqueID, GapType: f.GapType, Description: f.Description}
		if err := a.store.InsertGap(ctx, g); err != nil {
			return nil, fmt.Errorf("%s: store gap %s: %w", op, f.GapType, err)
		}
		res.Gaps = append(res.Gaps, g)
	}
	if len(res.Gaps) == 0 {
		return res, nil
	}
	types := make([]string, len(res.Gaps))
	for i, g := range res.Gaps {
		types[i] = g.GapType
	}
	if _, err := a.audit.Log(ctx, "campaign", in.Verdict.CampaignID.String(), "gaps_recorded", auditActor,
		map[string]any{"gap_types": types, "technique_id": in.Inject.TechniqueID,
			"verdict_id": in.Verdict.ID.String()}); err != nil {
		return res, fmt.Errorf("%s: audit: %w", op, err)
	}
	return res, nil
}

// Classify is the pure classification step (no I/O). rules may be empty, which
// means "inventory unavailable".
func Classify(in Input, rules []Rule) (findings []Finding, notes []string) {
	v := in.Verdict
	if v.Verdict == "inconclusive" {
		return nil, nil
	}
	found, missing := idsFrom(v.EventsExpected["found_ids"]), idsFrom(v.EventsExpected["missing_ids"])
	telemetryComplete := len(missing) == 0

	if !telemetryComplete {
		d := fmt.Sprintf("Expected telemetry not observed on %s within %ds of T0: missing event IDs [%s]",
			v.TargetHost, in.Inject.DetectionWindowSeconds, strings.Join(missing, ", "))
		if len(found) > 0 {
			d += fmt.Sprintf("; observed [%s]", strings.Join(found, ", "))
		}
		if len(in.Inject.DataSources) > 0 {
			d += fmt.Sprintf(". Check collection of data sources: %s", strings.Join(in.Inject.DataSources, ", "))
		}
		findings = append(findings, Finding{GapTelemetry, d})
	}

	if len(rules) == 0 {
		return findings, notes
	}

	covering := rulesFor(in.Inject.TechniqueID, rules)
	if len(covering) == 0 {
		findings = append(findings, Finding{GapRule, fmt.Sprintf(
			"No SIEM detection rule covers %s (%s)", in.Inject.TechniqueID, in.Inject.TechniqueName)})
		return findings, notes
	}

	var active []Rule
	for _, r := range covering {
		if r.Enabled && !r.Suppressed {
			active = append(active, r)
		}
	}
	switch {
	case len(active) == 0:
		names := make([]string, len(covering))
		for i, r := range covering {
			state := "disabled"
			if r.Suppressed {
				state = "suppressed"
			}
			names[i] = fmt.Sprintf("%s (%s)", r.Name, state)
		}
		findings = append(findings, Finding{GapTuning, fmt.Sprintf(
			"Rules cover %s but none is active: %s", in.Inject.TechniqueID, strings.Join(names, "; "))})
	case in.Alerts != nil && !in.Alerts.Observed && telemetryComplete:
		names := make([]string, len(active))
		for i, r := range active {
			names[i] = r.Name
		}
		findings = append(findings, Finding{GapRuleSilent, fmt.Sprintf(
			"Active rule(s) cover %s and telemetry was complete, but no alert fired: %s",
			in.Inject.TechniqueID, strings.Join(names, "; "))})
	case in.Alerts == nil:
		notes = append(notes, "alerts not checked: rule_silent cannot be assessed")
	}
	return findings, notes
}

// rulesFor returns rules whose technique covers techniqueID: an exact match, a
// parent rule (T1059 covers T1059.001) or a sub-technique rule under the
// inject's parent technique (T1055.001 vs inject T1055).
func rulesFor(techniqueID string, rules []Rule) []Rule {
	t := strings.ToUpper(strings.TrimSpace(techniqueID))
	var out []Rule
	for _, r := range rules {
		for _, rt := range r.Techniques {
			if techniquesRelated(t, rt) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

func techniquesRelated(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}

// parseRules normalizes raw inventory entries. Unknown "enabled" defaults to
// true and "suppressed" to false, so tuning_gap is only claimed on explicit
// evidence. Entries with no name and no technique are ignored.
func parseRules(raw []map[string]any) []Rule {
	var out []Rule
	for _, m := range raw {
		r := Rule{Enabled: true}
		for _, k := range []string{"name", "title"} {
			if s, ok := m[k].(string); ok && s != "" {
				r.Name = s
				break
			}
		}
		if b, ok := m["enabled"].(bool); ok {
			r.Enabled = b
		}
		if b, ok := m["suppressed"].(bool); ok {
			r.Suppressed = b
		}
		for _, k := range []string{"technique_ids", "techniques", "mitre"} {
			if v, ok := m[k]; ok {
				r.Techniques = normalizeTechniques(v)
				break
			}
		}
		if r.Name == "" && len(r.Techniques) == 0 {
			continue
		}
		if r.Name == "" {
			r.Name = "(unnamed rule)"
		}
		out = append(out, r)
	}
	return out
}

func normalizeTechniques(v any) []string {
	var parts []string
	switch x := v.(type) {
	case string:
		parts = strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	case []string:
		parts = x
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.ToUpper(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// idsFrom reads a list of IDs that is []string in memory but []any after a
// round trip through JSONB.
func idsFrom(v any) []string {
	var out []string
	switch x := v.(type) {
	case []string:
		out = append(out, x...)
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func validate(in Input) error {
	switch {
	case in.Verdict == nil:
		return fmt.Errorf("verdict is required")
	case in.Verdict.ID == uuid.Nil:
		return fmt.Errorf("verdict must be persisted (nil id)")
	case in.Verdict.CampaignID == uuid.Nil:
		return fmt.Errorf("verdict has no campaign id")
	case in.Inject.TechniqueID == "":
		return fmt.Errorf("inject %q has no technique id", in.Inject.ID)
	}
	return nil
}

// Compile-time checks that the production types satisfy the ports.
var (
	_ GapStore = (*storage.Store)(nil)
	_ Auditor  = (*auditlog.Logger)(nil)
)
