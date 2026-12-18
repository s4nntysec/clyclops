package gapanalyzer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/siem"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// ---- fakes ----

type fakeSIEM struct {
	rules []map[string]any
	err   error
	calls int
}

func (f *fakeSIEM) QueryEvents(context.Context, string, []string, time.Time, time.Time, int) (*siem.QueryResult, error) {
	return nil, errors.New("analyzer must not query events")
}
func (f *fakeSIEM) CheckConnectivity(context.Context) error { return nil }
func (f *fakeSIEM) GetRuleInventory(context.Context) ([]map[string]any, error) {
	f.calls++
	return f.rules, f.err
}

type fakeStore struct {
	got []*storage.Gap
	err error
}

func (f *fakeStore) InsertGap(_ context.Context, g *storage.Gap) error {
	if f.err != nil {
		return f.err
	}
	g.ID = uuid.New()
	f.got = append(f.got, g)
	return nil
}

type fakeAudit struct {
	payloads []map[string]any
	err      error
}

func (f *fakeAudit) Log(_ context.Context, et, eid, action, actor string, p map[string]any) (*auditlog.Entry, error) {
	if f.err != nil {
		return nil, f.err
	}
	if et != "campaign" || action != "gaps_recorded" || actor != auditActor {
		return nil, errors.New("unexpected audit call")
	}
	f.payloads = append(f.payloads, p)
	return &auditlog.Entry{}, nil
}

// ---- helpers ----

func inject() catalog.InjectSpec {
	return catalog.InjectSpec{ID: "psh-encodedcmd", TechniqueID: "T1059.001", TechniqueName: "PowerShell",
		DataSources: []string{"process_creation", "script_block_logging"}, DetectionWindowSeconds: 300}
}

func verdict(v string, found, missing []string) *storage.Verdict {
	return &storage.Verdict{ID: uuid.New(), CampaignID: uuid.New(), TargetHost: "canary-01", Verdict: v,
		EventsExpected: map[string]any{"found_ids": found, "missing_ids": missing}}
}

func rule(name string, techs any, extra map[string]any) map[string]any {
	m := map[string]any{"name": name, "technique_ids": techs}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func types(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.GapType)
	}
	return out
}

func eq(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// ---- classification ----

func TestTelemetryGapWhenExpectedEventsMissing(t *testing.T) {
	in := Input{Verdict: verdict("miss", nil, []string{"4104", "4688"}), Inject: inject()}
	fs, _ := Classify(in, nil)
	if !eq(types(fs), []string{GapTelemetry}) {
		t.Fatalf("types = %v", types(fs))
	}
	d := fs[0].Description
	for _, want := range []string{"4104", "4688", "canary-01", "script_block_logging", "300s"} {
		if !strings.Contains(d, want) {
			t.Errorf("description %q missing %q", d, want)
		}
	}
}

func TestPartialMentionsObservedIDs(t *testing.T) {
	in := Input{Verdict: verdict("partial", []string{"4104"}, []string{"4688"}), Inject: inject()}
	fs, _ := Classify(in, nil)
	if len(fs) != 1 || !strings.Contains(fs[0].Description, "observed [4104]") {
		t.Errorf("findings = %+v", fs)
	}
}

func TestRuleGapWhenNoRuleCoversTechnique(t *testing.T) {
	rules := parseRules([]map[string]any{rule("Mimikatz", []any{"T1003.001"}, nil)})
	in := Input{Verdict: verdict("detected", []string{"4104", "4688"}, nil), Inject: inject()}
	fs, _ := Classify(in, rules)
	if !eq(types(fs), []string{GapRule}) {
		t.Errorf("types = %v, want rule_gap", types(fs))
	}
}

func TestTelemetryAndRuleGapAreIndependent(t *testing.T) {
	rules := parseRules([]map[string]any{rule("x", "T1003", nil)})
	in := Input{Verdict: verdict("miss", nil, []string{"4104"}), Inject: inject()}
	fs, _ := Classify(in, rules)
	if !eq(types(fs), []string{GapTelemetry, GapRule}) {
		t.Errorf("types = %v", types(fs))
	}
}

func TestNoGapWhenCoveredAndHealthy(t *testing.T) {
	rules := parseRules([]map[string]any{rule("PS Encoded", []any{"T1059.001"}, nil)})
	in := Input{Verdict: verdict("detected", []string{"4104"}, nil), Inject: inject(), Alerts: &AlertCheck{Observed: true}}
	if fs, _ := Classify(in, rules); len(fs) != 0 {
		t.Errorf("unexpected findings %+v", fs)
	}
}

func TestTuningGapWhenRulesDisabledOrSuppressed(t *testing.T) {
	rules := parseRules([]map[string]any{
		rule("Old PS rule", "T1059.001", map[string]any{"enabled": false}),
		rule("Noisy PS rule", "T1059.001", map[string]any{"suppressed": true}),
	})
	in := Input{Verdict: verdict("detected", nil, nil), Inject: inject()}
	fs, _ := Classify(in, rules)
	if !eq(types(fs), []string{GapTuning}) {
		t.Fatalf("types = %v", types(fs))
	}
	if d := fs[0].Description; !strings.Contains(d, "Old PS rule (disabled)") || !strings.Contains(d, "Noisy PS rule (suppressed)") {
		t.Errorf("description = %q", d)
	}
}

func TestOneActiveRuleMeansNoTuningGap(t *testing.T) {
	rules := parseRules([]map[string]any{
		rule("Disabled", "T1059.001", map[string]any{"enabled": false}),
		rule("Active", "T1059.001", nil),
	})
	in := Input{Verdict: verdict("detected", nil, nil), Inject: inject()}
	if fs, _ := Classify(in, rules); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

func TestRuleSilentRequiresExplicitNegativeAlertCheckAndCompleteTelemetry(t *testing.T) {
	rules := parseRules([]map[string]any{rule("PS Encoded", "T1059.001", nil)})

	in := Input{Verdict: verdict("detected", []string{"4104"}, nil), Inject: inject(), Alerts: &AlertCheck{Observed: false}}
	fs, _ := Classify(in, rules)
	if !eq(types(fs), []string{GapRuleSilent}) || !strings.Contains(fs[0].Description, "PS Encoded") {
		t.Errorf("explicit no-alert: %+v", fs)
	}

	// Alerts not checked: never claim silence, and say why.
	in.Alerts = nil
	fs, notes := Classify(in, rules)
	if len(fs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "rule_silent") {
		t.Errorf("unchecked: findings=%+v notes=%v", fs, notes)
	}

	// Alert observed: no gap.
	in.Alerts = &AlertCheck{Observed: true}
	if fs, _ := Classify(in, rules); len(fs) != 0 {
		t.Errorf("observed alert produced %+v", fs)
	}

	// Telemetry incomplete: silence is not attributable to the rule.
	in = Input{Verdict: verdict("partial", []string{"4104"}, []string{"4688"}), Inject: inject(), Alerts: &AlertCheck{Observed: false}}
	if got := types(func() []Finding { f, _ := Classify(in, rules); return f }()); !eq(got, []string{GapTelemetry}) {
		t.Errorf("incomplete telemetry types = %v, want only telemetry_gap", got)
	}
}

func TestInconclusiveProducesNothing(t *testing.T) {
	in := Input{Verdict: verdict("inconclusive", nil, []string{"4104"}), Inject: inject()}
	if fs, _ := Classify(in, parseRules([]map[string]any{rule("x", "T1003", nil)})); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

func TestUnknownRuleStateIsNotTuningGap(t *testing.T) {
	// No "enabled"/"suppressed" keys at all: must not be claimed as tuning.
	rules := parseRules([]map[string]any{{"name": "R", "technique_ids": "T1059.001"}})
	if fs, _ := Classify(Input{Verdict: verdict("detected", nil, nil), Inject: inject()}, rules); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

// ---- technique matching & parsing ----

func TestTechniqueMatching(t *testing.T) {
	cases := []struct {
		inject, rule string
		want         bool
	}{
		{"T1059.001", "T1059.001", true},
		{"T1059.001", "T1059", true}, // parent rule covers sub-technique
		{"T1055", "T1055.001", true}, // sub rule under inject's parent
		{"T1059.001", "T1059.003", false},
		{"T1059.001", "T1055", false},
		{"T1059", "T10599", false}, // no accidental prefix match
		{"T1059.001", "t1059.001", true},
		{"", "T1059", false},
	}
	for _, c := range cases {
		got := len(rulesFor(c.inject, parseRules([]map[string]any{{"name": "r", "technique_ids": c.rule}}))) == 1
		if got != c.want {
			t.Errorf("inject %q vs rule %q = %v, want %v", c.inject, c.rule, got, c.want)
		}
	}
}

func TestParseRulesShapes(t *testing.T) {
	rules := parseRules([]map[string]any{
		{"title": "By title", "techniques": []string{"t1059", " T1055 "}},
		{"name": "CSV", "mitre": "T1003, T1021;T1047"},
		{"technique_ids": []any{"T1086", 5}}, // unnamed, non-string ignored
		{"irrelevant": true},                 // dropped
	})
	if len(rules) != 3 {
		t.Fatalf("len = %d: %+v", len(rules), rules)
	}
	if rules[0].Name != "By title" || !eq(rules[0].Techniques, []string{"T1059", "T1055"}) {
		t.Errorf("rule0 = %+v", rules[0])
	}
	if !eq(rules[1].Techniques, []string{"T1003", "T1021", "T1047"}) {
		t.Errorf("rule1 = %+v", rules[1])
	}
	if rules[2].Name != "(unnamed rule)" || !eq(rules[2].Techniques, []string{"T1086"}) {
		t.Errorf("rule2 = %+v", rules[2])
	}
}

func TestIDsFromHandlesJSONBRoundTrip(t *testing.T) {
	if got := idsFrom([]any{"b", "a", 7}); !eq(got, []string{"a", "b"}) {
		t.Errorf("[]any = %v", got)
	}
	if got := idsFrom([]string{"z", "y"}); !eq(got, []string{"y", "z"}) {
		t.Errorf("[]string = %v", got)
	}
	if got := idsFrom(nil); len(got) != 0 {
		t.Errorf("nil = %v", got)
	}
	// Verdict as read back from Postgres has []any ids.
	v := verdict("miss", nil, nil)
	v.EventsExpected = map[string]any{"found_ids": []any{}, "missing_ids": []any{"4104"}}
	if fs, _ := Classify(Input{Verdict: v, Inject: inject()}, nil); !eq(types(fs), []string{GapTelemetry}) {
		t.Errorf("DB-shaped verdict misclassified: %v", types(fs))
	}
}

// ---- Analyze (I/O) ----

type rig struct {
	a  *Analyzer
	s  *fakeSIEM
	st *fakeStore
	au *fakeAudit
}

func newRig(rules []map[string]any) *rig {
	r := &rig{s: &fakeSIEM{rules: rules}, st: &fakeStore{}, au: &fakeAudit{}}
	r.a = New(r.s, r.st, r.au)
	return r
}

func TestAnalyzePersistsGapsAndAudits(t *testing.T) {
	r := newRig([]map[string]any{rule("Other", "T1003", nil)})
	v := verdict("miss", nil, []string{"4104"})
	res, err := r.a.Analyze(context.Background(), Input{Verdict: v, Inject: inject()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) != 2 || len(r.st.got) != 2 {
		t.Fatalf("gaps = %d stored = %d", len(res.Gaps), len(r.st.got))
	}
	g := r.st.got[0]
	if g.CampaignID != v.CampaignID || g.VerdictID != v.ID || g.TechniqueID != "T1059.001" || g.GapType != GapTelemetry {
		t.Errorf("gap = %+v", g)
	}
	if len(r.au.payloads) != 1 || !eq(r.au.payloads[0]["gap_types"].([]string), []string{GapTelemetry, GapRule}) {
		t.Errorf("audit = %v", r.au.payloads)
	}
}

func TestAnalyzeInconclusiveSkipsInventory(t *testing.T) {
	r := newRig(nil)
	res, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("inconclusive", nil, []string{"4104"}), Inject: inject()})
	if err != nil || len(res.Gaps) != 0 || r.s.calls != 0 || len(res.Notes) != 1 {
		t.Errorf("res=%+v err=%v inventoryCalls=%d", res, err, r.s.calls)
	}
}

func TestAnalyzeEmptyInventoryAssertsNoRuleGapsButKeepsTelemetry(t *testing.T) {
	r := newRig([]map[string]any{})
	res, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("miss", nil, []string{"4104"}), Inject: inject()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) != 1 || res.Gaps[0].GapType != GapTelemetry {
		t.Errorf("gaps = %+v; empty inventory must not yield rule_gap", res.Gaps)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "inventory") {
		t.Errorf("notes = %v", res.Notes)
	}
}

func TestAnalyzeInventoryErrorFailsWithoutPersisting(t *testing.T) {
	r := newRig(nil)
	r.s.err = errors.New("siem down")
	_, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("miss", nil, []string{"4104"}), Inject: inject()})
	if err == nil || !strings.Contains(err.Error(), "siem down") {
		t.Fatalf("err = %v", err)
	}
	if len(r.st.got) != 0 {
		t.Error("gaps persisted despite incomplete analysis")
	}
}

func TestAnalyzeNoGapsNoAuditEntry(t *testing.T) {
	r := newRig([]map[string]any{rule("PS", "T1059.001", nil)})
	res, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("detected", []string{"4104"}, nil), Inject: inject(), Alerts: &AlertCheck{Observed: true}})
	if err != nil || len(res.Gaps) != 0 || len(r.au.payloads) != 0 {
		t.Errorf("res=%+v err=%v audits=%d", res, err, len(r.au.payloads))
	}
}

func TestAnalyzeStoreAndAuditErrors(t *testing.T) {
	r := newRig([]map[string]any{rule("Other", "T1003", nil)})
	r.st.err = errors.New("db down")
	if _, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("miss", nil, []string{"1"}), Inject: inject()}); err == nil {
		t.Error("store error swallowed")
	}
	r = newRig([]map[string]any{rule("Other", "T1003", nil)})
	r.au.err = errors.New("audit down")
	res, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("miss", nil, []string{"1"}), Inject: inject()})
	if err == nil || res == nil || len(res.Gaps) != 2 {
		t.Errorf("audit failure must return stored gaps with the error: res=%+v err=%v", res, err)
	}
}

func TestAnalyzeValidation(t *testing.T) {
	r := newRig(nil)
	good := Input{Verdict: verdict("miss", nil, []string{"1"}), Inject: inject()}
	bad := map[string]func(*Input){
		"nil verdict":  func(i *Input) { i.Verdict = nil },
		"unpersisted":  func(i *Input) { i.Verdict.ID = uuid.Nil },
		"no campaign":  func(i *Input) { i.Verdict.CampaignID = uuid.Nil },
		"no technique": func(i *Input) { i.Inject.TechniqueID = "" },
	}
	for name, f := range bad {
		in := good
		v := *good.Verdict
		in.Verdict = &v
		f(&in)
		if _, err := r.a.Analyze(context.Background(), in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if r.s.calls != 0 {
		t.Error("inventory fetched for invalid input")
	}
}

func TestAnalyzeNotSupportedInventoryKeepsTelemetryGap(t *testing.T) {
	r := newRig(nil)
	r.s.err = fmt.Errorf("wrapped: %w", siem.ErrNotSupported)
	res, err := r.a.Analyze(context.Background(), Input{Verdict: verdict("miss", nil, []string{"4104"}), Inject: inject()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) != 1 || res.Gaps[0].GapType != GapTelemetry {
		t.Errorf("gaps = %+v", res.Gaps)
	}
}
