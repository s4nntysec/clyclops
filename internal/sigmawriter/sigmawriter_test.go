package sigmawriter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
	"gopkg.in/yaml.v3"
)

const shippedDir = "../../templates/sigma"

var fixedNow = time.Date(2026, 12, 17, 15, 4, 5, 0, time.UTC)

// ---- fakes ----

type fakeStore struct {
	open               *storage.SigmaRule
	findErr            error
	insertErr, linkErr error
	inserted           []*storage.SigmaRule
	linked             [][2]uuid.UUID
}

func (f *fakeStore) InsertSigmaRule(_ context.Context, r *storage.SigmaRule) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	r.ID = uuid.New()
	f.inserted = append(f.inserted, r)
	return nil
}
func (f *fakeStore) FindOpenSigmaRule(context.Context, string) (*storage.SigmaRule, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	if f.open != nil {
		return f.open, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) LinkGapToSigmaRule(_ context.Context, g, r uuid.UUID) error {
	if f.linkErr != nil {
		return f.linkErr
	}
	f.linked = append(f.linked, [2]uuid.UUID{g, r})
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

// ---- helpers ----

func inject() catalog.InjectSpec {
	return catalog.InjectSpec{ID: "psh-encodedcmd", TechniqueID: "T1059.001", TechniqueName: "PowerShell",
		Tactic: "execution", Description: "Runs an obfuscated PowerShell command", SigmaTemplate: "T1059"}
}

func gap(typ string) *storage.Gap {
	return &storage.Gap{ID: uuid.New(), CampaignID: uuid.New(), VerdictID: uuid.New(), TechniqueID: "T1059.001", GapType: typ}
}

type rig struct {
	w  *Writer
	st *fakeStore
	au *fakeAudit
}

func newRig(t *testing.T, dir string) *rig {
	t.Helper()
	r := &rig{st: &fakeStore{}, au: &fakeAudit{}}
	w, err := New(dir, r.st, r.au, Options{Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}
	r.w = w
	return r
}

func parse(t *testing.T, y string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatalf("generated YAML does not parse: %v\n%s", err, y)
	}
	return m
}

func keys(m map[string]any) []string {
	var k []string
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

// ---- generation ----

func TestGenerateValidRulesForShippedTemplates(t *testing.T) {
	cases := []struct {
		tmpl, tech, tactic, level, sourceTag string
	}{
		{"T1059", "T1059.001", "execution", "medium", "attack.execution"},
		{"T1055", "T1055.001", "defense_evasion", "high", "attack.defense-evasion"},
	}
	for _, c := range cases {
		r := newRig(t, shippedDir)
		in := inject()
		in.SigmaTemplate, in.TechniqueID, in.Tactic = c.tmpl, c.tech, c.tactic
		g := gap("rule_gap")
		g.TechniqueID = c.tech
		res, err := r.w.Generate(context.Background(), Input{Gap: g, Inject: in})
		if err != nil {
			t.Fatalf("%s: %v", c.tmpl, err)
		}
		if err := Validate(res.Rule.SigmaYAML); err != nil {
			t.Errorf("%s: invalid: %v\n%s", c.tmpl, err, res.Rule.SigmaYAML)
		}
		m := parse(t, res.Rule.SigmaYAML)
		if m["status"] != "experimental" || m["level"] != c.level || m["date"] != "2026-12-17" || m["author"] != author {
			t.Errorf("%s: fields = %v", c.tmpl, m)
		}
		tg := m["tags"].([]any)
		if tg[0] != "attack."+strings.ToLower(c.tech) || tg[1] != c.sourceTag {
			t.Errorf("%s: tags = %v", c.tmpl, tg)
		}
		if res.Rule.Status != "draft" || res.Rule.GeneratedBy != "cyclops" || res.Rule.TechniqueID != c.tech ||
			res.Rule.Title != "Detect "+in.TechniqueName+" ("+c.tech+")" || res.Reused {
			t.Errorf("%s: rule = %+v", c.tmpl, res.Rule)
		}
		if len(r.st.linked) != 1 || r.st.linked[0] != [2]uuid.UUID{g.ID, res.Rule.ID} || g.SigmaRuleID == nil {
			t.Errorf("%s: gap not linked: %v", c.tmpl, r.st.linked)
		}
		if len(r.au.entries) != 1 || r.au.entries[0]["_action"] != "sigma_generated" || r.au.entries[0]["reused"] != false ||
			r.au.entries[0]["_et"] != "sigma_rule" || r.au.entries[0]["_actor"] != auditActor {
			t.Errorf("%s: audit = %v", c.tmpl, r.au.entries)
		}
	}
}

func TestGeneratedRuleHasExactlyTheExpectedKeys(t *testing.T) {
	r := newRig(t, shippedDir)
	res, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"author", "date", "description", "detection", "falsepositives", "id", "level", "logsource", "status", "tags", "title"}
	if got := keys(parse(t, res.Rule.SigmaYAML)); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("keys = %v, want %v", got, want)
	}
}

func TestHostileInputsCannotInjectYAML(t *testing.T) {
	hostile := []string{
		"x\nlevel: critical\nstatus: stable",
		"x\"\nlevel: critical\n\"",
		"---\n!!python/object:os.system 'id'",
		"{{ .SigmaID }} {{template \"level\"}}",
		"a: b\n  c: d # comment",
		"x\u2028level: critical",
		"*alias &anchor <<: merge",
		"tab\there \x00 nul \x1b[31m esc",
		"emoji 😀 and \\ backslash and 'single' and \"double\"",
		"| block\n  scalar",
	}
	for _, h := range hostile {
		r := newRig(t, shippedDir)
		in := inject()
		in.TechniqueName, in.Description = h, h
		res, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: in})
		if err != nil {
			t.Errorf("%q: %v", h, err)
			continue
		}
		m := parse(t, res.Rule.SigmaYAML)
		want := []string{"author", "date", "description", "detection", "falsepositives", "id", "level", "logsource", "status", "tags", "title"}
		if got := keys(m); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: injected keys: %v", h, got)
		}
		if m["level"] != "medium" || m["status"] != "experimental" {
			t.Errorf("%q: level/status overridden: %v/%v", h, m["level"], m["status"])
		}
		if title := m["title"].(string); strings.ContainsAny(title, "\n\x00\x1b\u2028") || title != "Detect "+clean(h, maxName)+" (T1059.001)" {
			t.Errorf("%q: title = %q", h, title)
		}
		if desc := m["description"].(string); strings.ContainsAny(desc, "\n\x00\x1b\u2028") {
			t.Errorf("%q: description has control chars: %q", h, desc)
		}
	}
}

func TestInvalidTacticDroppedAndLongTextTruncated(t *testing.T) {
	r := newRig(t, shippedDir)
	in := inject()
	in.Tactic = "execution\nlevel: critical"
	in.Description = strings.Repeat("é", 5000)
	in.TechniqueName = strings.Repeat("N", 500)
	res, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: in})
	if err != nil {
		t.Fatal(err)
	}
	m := parse(t, res.Rule.SigmaYAML)
	if tg := m["tags"].([]any); len(tg) != 1 {
		t.Errorf("hostile tactic produced tag: %v", tg)
	}
	if n := len([]rune(m["description"].(string))); n > maxText {
		t.Errorf("description %d runes > %d", n, maxText)
	}
	if n := len([]rune(m["title"].(string))); n > maxName+len("Detect  (T1059.001)") {
		t.Errorf("title %d runes", n)
	}
}

func TestEmptyTechniqueNameFallsBackToID(t *testing.T) {
	r := newRig(t, shippedDir)
	in := inject()
	in.TechniqueName = "  \n "
	res, err := r.w.Generate(context.Background(), Input{Gap: gap("tuning_gap"), Inject: in})
	if err != nil || res.Rule.Title != "Detect T1059.001 (T1059.001)" {
		t.Errorf("res=%+v err=%v", res, err)
	}
}

func TestRuleIDIsFreshUUID(t *testing.T) {
	r := newRig(t, shippedDir)
	fixed := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	r.w.opt.NewID = func() uuid.UUID { return fixed }
	res, _ := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()})
	if parse(t, res.Rule.SigmaYAML)["id"] != fixed.String() {
		t.Error("sigma id not taken from NewID")
	}
}

// ---- applicability & dedupe ----

func TestTelemetryGapProducesNoRule(t *testing.T) {
	r := newRig(t, shippedDir)
	_, err := r.w.Generate(context.Background(), Input{Gap: gap("telemetry_gap"), Inject: inject()})
	if !errors.Is(err, ErrNotApplicable) || len(r.st.inserted) != 0 || len(r.au.entries) != 0 {
		t.Errorf("err=%v inserted=%d", err, len(r.st.inserted))
	}
}

func TestAllRuleGapTypesAccepted(t *testing.T) {
	for _, typ := range []string{"rule_gap", "rule_silent", "tuning_gap"} {
		r := newRig(t, shippedDir)
		if _, err := r.w.Generate(context.Background(), Input{Gap: gap(typ), Inject: inject()}); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}

func TestExistingOpenRuleIsReusedNotDuplicated(t *testing.T) {
	r := newRig(t, shippedDir)
	existing := &storage.SigmaRule{ID: uuid.New(), TechniqueID: "T1059.001", Status: "pending_review"}
	r.st.open = existing
	g := gap("rule_gap")
	res, err := r.w.Generate(context.Background(), Input{Gap: g, Inject: inject()})
	if err != nil || !res.Reused || res.Rule.ID != existing.ID {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(r.st.inserted) != 0 || len(r.st.linked) != 1 || r.st.linked[0][1] != existing.ID {
		t.Errorf("inserted=%d linked=%v", len(r.st.inserted), r.st.linked)
	}
	if r.au.entries[0]["reused"] != true {
		t.Errorf("audit = %v", r.au.entries[0])
	}
}

// ---- templates ----

func TestMissingOrInvalidTemplateNames(t *testing.T) {
	for _, name := range []string{"", "T9999", "../../etc/passwd", "a/b", `..\x`, "T1059.tmpl", "base", "has space", strings.Repeat("a", 65)} {
		r := newRig(t, shippedDir)
		in := inject()
		in.SigmaTemplate = name
		_, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: in})
		if !errors.Is(err, ErrNoTemplate) {
			t.Errorf("template %q: err = %v, want ErrNoTemplate", name, err)
		}
		if len(r.st.inserted) != 0 {
			t.Errorf("template %q: rule stored", name)
		}
	}
}

func writeTemplates(t *testing.T, tech string) string {
	t.Helper()
	dir := t.TempDir()
	base, _ := os.ReadFile(filepath.Join(shippedDir, "base.tmpl"))
	_ = os.WriteFile(filepath.Join(dir, "base.tmpl"), base, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "T1059.tmpl"), []byte(tech), 0o600)
	return dir
}

func TestBrokenTemplatesFailAndNothingIsStored(t *testing.T) {
	good := func(over map[string]string) string {
		parts := map[string]string{
			"logsource":      "logsource:\n    category: process_creation\n    product: windows",
			"detection":      "detection:\n    selection:\n        Image|endswith: '\\a.exe'\n    condition: selection",
			"falsepositives": "    - none",
			"level":          "medium",
		}
		for k, v := range over {
			parts[k] = v
		}
		var b strings.Builder
		for _, k := range []string{"logsource", "detection", "falsepositives", "level"} {
			b.WriteString("{{define \"" + k + "\"}}" + parts[k] + "{{end}}\n")
		}
		return b.String()
	}
	cases := map[string]string{
		"syntax error":          "{{define \"level\"}}{{end",
		"undefined subtemplate": strings.Replace(good(nil), "{{define \"level\"}}medium{{end}}", "", 1),
		"no condition":          good(map[string]string{"detection": "detection:\n    selection:\n        a: b"}),
		"bad level":             good(map[string]string{"level": "apocalyptic"}),
		"no logsource":          good(map[string]string{"logsource": "logsource: {}"}),
		"broken yaml":           good(map[string]string{"detection": "detection:\n  - [unclosed"}),
		"no selection":          good(map[string]string{"detection": "detection:\n    condition: selection"}),
	}
	for name, body := range cases {
		r := newRig(t, writeTemplates(t, body))
		_, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(r.st.inserted) != 0 || len(r.st.linked) != 0 {
			t.Errorf("%s: persisted despite failure", name)
		}
	}
	// Sanity: the helper's good output is accepted.
	r := newRig(t, writeTemplates(t, good(nil)))
	if _, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()}); err != nil {
		t.Errorf("good custom template rejected: %v", err)
	}
}

func TestNewRequiresBaseTemplate(t *testing.T) {
	if _, err := New(t.TempDir(), &fakeStore{}, &fakeAudit{}, Options{}); err == nil {
		t.Error("New accepted a directory without base.tmpl")
	}
	w, err := New(shippedDir, &fakeStore{}, &fakeAudit{}, Options{})
	if err != nil || w.opt.Now == nil || w.opt.NewID == nil {
		t.Errorf("defaults: %v %+v", err, w)
	}
}

// ---- errors ----

func TestInputValidation(t *testing.T) {
	r := newRig(t, shippedDir)
	linked := gap("rule_gap")
	id := uuid.New()
	linked.SigmaRuleID = &id
	unsaved := gap("rule_gap")
	unsaved.ID = uuid.Nil
	mismatch := gap("rule_gap")
	mismatch.TechniqueID = "T1055"
	badTech := inject()
	badTech.TechniqueID = "evil"
	cases := map[string]Input{
		"nil gap":        {Gap: nil, Inject: inject()},
		"unsaved gap":    {Gap: unsaved, Inject: inject()},
		"already linked": {Gap: linked, Inject: inject()},
		"mismatch":       {Gap: mismatch, Inject: inject()},
		"bad technique":  {Gap: gap("rule_gap"), Inject: badTech},
	}
	for name, in := range cases {
		if _, err := r.w.Generate(context.Background(), in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(r.st.inserted) != 0 {
		t.Error("rule stored for invalid input")
	}
}

func TestStoreAndAuditErrors(t *testing.T) {
	r := newRig(t, shippedDir)
	r.st.findErr = errors.New("db down")
	if _, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()}); err == nil {
		t.Error("find error swallowed")
	}
	r = newRig(t, shippedDir)
	r.st.insertErr = errors.New("db down")
	if _, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()}); err == nil {
		t.Error("insert error swallowed")
	}
	r = newRig(t, shippedDir)
	r.st.linkErr = errors.New("db down")
	if _, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()}); err == nil || len(r.au.entries) != 0 {
		t.Errorf("link error: err=%v audits=%d", err, len(r.au.entries))
	}
	r = newRig(t, shippedDir)
	r.au.err = errors.New("audit down")
	res, err := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()})
	if err == nil || res == nil || len(r.st.inserted) != 1 {
		t.Errorf("audit failure must return the stored rule with the error: res=%v err=%v", res, err)
	}
}

// ---- Validate ----

func TestValidateRejectsMalformedRules(t *testing.T) {
	r := newRig(t, shippedDir)
	res, _ := r.w.Generate(context.Background(), Input{Gap: gap("rule_gap"), Inject: inject()})
	good := res.Rule.SigmaYAML
	if err := Validate(good); err != nil {
		t.Fatal(err)
	}
	mut := map[string]string{
		"not yaml":     "title: [",
		"empty":        "",
		"bad id":       strings.Replace(good, "id: \"", "id: \"zz-", 1),
		"bad status":   strings.Replace(good, "status: experimental", "status: yolo", 1),
		"bad date":     strings.Replace(good, "date: \"2026-12-17\"", "date: \"17/12/2026\"", 1),
		"no title":     strings.Replace(good, "title:", "xtitle:", 1),
		"no tags":      strings.Replace(good, "tags:", "xtags:", 1),
		"no tech tag":  strings.Replace(good, "attack.t1059.001", "attack.execution", 1),
		"tags non-str": "title: a\nid: 11111111-1111-1111-1111-111111111111\nstatus: test\ndescription: d\nauthor: a\ndate: \"2026-01-02\"\nlevel: low\nlogsource: {product: windows}\ndetection: {selection: {a: b}, condition: selection}\ntags: [1]",
		"no detection": strings.Replace(good, "detection:", "xdetection:", 1),
	}
	for name, y := range mut {
		if err := Validate(y); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every inject in the shipped catalog must be able to produce a valid rule.
func TestEveryShippedInjectHasAValidSigmaTemplate(t *testing.T) {
	cat, err := catalog.Load("../../catalog/injects.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range cat.All() {
		r := newRig(t, shippedDir)
		g := gap("rule_gap")
		g.TechniqueID = in.TechniqueID
		res, err := r.w.Generate(context.Background(), Input{Gap: g, Inject: in})
		if err != nil {
			t.Errorf("%s (%s): %v", in.ID, in.SigmaTemplate, err)
			continue
		}
		if err := Validate(res.Rule.SigmaYAML); err != nil {
			t.Errorf("%s: invalid rule: %v", in.ID, err)
		}
	}
}
