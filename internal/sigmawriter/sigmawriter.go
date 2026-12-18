// Package sigmawriter turns detection gaps into candidate Sigma rules for human
// review. It only ever produces DETECTION rules (what to alert on); it never
// emits attack content, and nothing it writes is deployed: rules are stored as
// "draft" and must pass human review and a PR before promotion.
//
// Rules come from text/template files (templates/sigma/base.tmpl plus one
// <Txxxx>.tmpl per technique that defines "logsource", "detection",
// "falsepositives" and "level"). Static detection logic lives in those files;
// the dynamic values (title, description, tags, ...) are inserted only through
// the yq function, which renders a JSON string — a valid YAML scalar — so no
// value can break out of its field. Dynamic text is also stripped of control
// characters and length-capped. Every rendering is re-parsed and structurally
// validated (Validate) BEFORE it is stored; a rule that fails validation is
// never persisted.
//
// Gap types: rule_gap, rule_silent and tuning_gap get a rule. telemetry_gap
// does not: no rule can fire on data the SIEM never receives.
//
// To avoid flooding reviewers, an existing non-rejected rule for the same
// technique is reused (the gap is linked to it) instead of creating another.
package sigmawriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
	"gopkg.in/yaml.v3"
)

// Sentinel errors.
var (
	// ErrNotApplicable means the gap type does not produce a Sigma rule.
	ErrNotApplicable = errors.New("sigmawriter: gap type does not produce a rule")
	// ErrNoTemplate means the inject names no usable technique template.
	ErrNoTemplate = errors.New("sigmawriter: no template for technique")
)

const (
	auditActor = "cyclops-sigmawriter"
	author     = "CyclOps (Soow Sigma Purple Team)"
	maxName    = 120
	maxText    = 1000
	baseFile   = "base.tmpl"
)

var (
	templateNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	techniqueRe    = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	tacticRe       = regexp.MustCompile(`^[a-z][a-z_]{0,40}$`)
	attackTagRe    = regexp.MustCompile(`^attack\.t\d{4}(\.\d{3})?$`)
	levels         = map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}
	statuses       = map[string]bool{"stable": true, "test": true, "experimental": true, "deprecated": true, "unsupported": true}
)

// RuleStore is the persistence port (satisfied by *storage.Store).
type RuleStore interface {
	InsertSigmaRule(ctx context.Context, r *storage.SigmaRule) error
	FindOpenSigmaRule(ctx context.Context, techniqueID string) (*storage.SigmaRule, error)
	LinkGapToSigmaRule(ctx context.Context, gapID, ruleID uuid.UUID) error
}

// Auditor records audit entries (satisfied by *auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string,
		payload map[string]any) (*auditlog.Entry, error)
}

// Options customizes a Writer (mainly for tests).
type Options struct {
	Now   func() time.Time
	NewID func() uuid.UUID
}

// Writer generates candidate Sigma rules.
type Writer struct {
	dir   string
	store RuleStore
	audit Auditor
	opt   Options
}

// Input is one gap to turn into a rule.
type Input struct {
	Gap    *storage.Gap
	Inject catalog.InjectSpec
}

// Generated is the result of Generate.
type Generated struct {
	Rule   *storage.SigmaRule
	Reused bool // an existing open rule was linked instead of creating a new one
}

// New builds a Writer reading templates from templatesDir (e.g. "templates/sigma").
func New(templatesDir string, store RuleStore, audit Auditor, opt Options) (*Writer, error) {
	if _, err := os.Stat(filepath.Join(templatesDir, baseFile)); err != nil {
		return nil, fmt.Errorf("sigmawriter.New: %s not found in %q: %w", baseFile, templatesDir, err)
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	if opt.NewID == nil {
		opt.NewID = uuid.New
	}
	return &Writer{dir: templatesDir, store: store, audit: audit, opt: opt}, nil
}

// Generate creates (or reuses) a draft Sigma rule for the gap and links the gap
// to it. If only the audit write fails, the result is returned with the error.
func (w *Writer) Generate(ctx context.Context, in Input) (*Generated, error) {
	const op = "sigmawriter.Generate"
	if err := validateInput(in); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	g := in.Gap

	if existing, err := w.store.FindOpenSigmaRule(ctx, in.Inject.TechniqueID); err == nil {
		return w.finish(ctx, op, g, existing, true, in.Inject.SigmaTemplate)
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, fmt.Errorf("%s: find open rule: %w", op, err)
	}

	title, yamlText, err := w.render(in)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	rule := &storage.SigmaRule{TechniqueID: in.Inject.TechniqueID, Title: title,
		Status: "draft", SigmaYAML: yamlText, GeneratedBy: "cyclops"}
	if err := w.store.InsertSigmaRule(ctx, rule); err != nil {
		return nil, fmt.Errorf("%s: store rule: %w", op, err)
	}
	return w.finish(ctx, op, g, rule, false, in.Inject.SigmaTemplate)
}

func (w *Writer) finish(ctx context.Context, op string, g *storage.Gap, rule *storage.SigmaRule, reused bool, tmpl string) (*Generated, error) {
	if err := w.store.LinkGapToSigmaRule(ctx, g.ID, rule.ID); err != nil {
		return nil, fmt.Errorf("%s: link gap: %w", op, err)
	}
	g.SigmaRuleID = &rule.ID
	res := &Generated{Rule: rule, Reused: reused}
	if _, err := w.audit.Log(ctx, "sigma_rule", rule.ID.String(), "sigma_generated", auditActor,
		map[string]any{"gap_id": g.ID.String(), "gap_type": g.GapType, "technique_id": rule.TechniqueID,
			"template": tmpl, "reused": reused}); err != nil {
		return res, fmt.Errorf("%s: audit: %w", op, err)
	}
	return res, nil
}

type renderData struct {
	Title, Description, Author, Date, SigmaID string
	Tags                                      []string
	TechniqueID, TechniqueName, GapType       string
}

// render selects the template, executes it and validates the output.
func (w *Writer) render(in Input) (title, out string, err error) {
	name := in.Inject.SigmaTemplate
	if !templateNameRe.MatchString(name) || name == strings.TrimSuffix(baseFile, ".tmpl") {
		return "", "", fmt.Errorf("%w: invalid template name %q on inject %q", ErrNoTemplate, name, in.Inject.ID)
	}
	techFile := filepath.Join(w.dir, name+".tmpl")
	if _, err := os.Stat(techFile); err != nil {
		return "", "", fmt.Errorf("%w: %q for inject %q", ErrNoTemplate, name, in.Inject.ID)
	}
	t, err := template.New("sigma").Funcs(template.FuncMap{"yq": yq}).
		ParseFiles(filepath.Join(w.dir, baseFile), techFile)
	if err != nil {
		return "", "", fmt.Errorf("parse templates: %w", err)
	}

	techName := clean(in.Inject.TechniqueName, maxName)
	if techName == "" {
		techName = in.Inject.TechniqueID
	}
	d := renderData{
		Title:         fmt.Sprintf("Detect %s (%s)", techName, in.Inject.TechniqueID),
		Description:   clean(fmt.Sprintf("Candidate rule generated by CyclOps for a %s on %s. %s", in.Gap.GapType, in.Inject.TechniqueID, in.Inject.Description), maxText),
		Author:        author,
		Date:          w.opt.Now().UTC().Format("2006-01-02"),
		SigmaID:       w.opt.NewID().String(),
		Tags:          tags(in.Inject),
		TechniqueID:   in.Inject.TechniqueID,
		TechniqueName: techName,
		GapType:       in.Gap.GapType,
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, baseFile, d); err != nil {
		return "", "", fmt.Errorf("execute template %q: %w", name, err)
	}
	if err := Validate(buf.String()); err != nil {
		return "", "", fmt.Errorf("generated rule failed validation: %w", err)
	}
	return d.Title, buf.String(), nil
}

func tags(in catalog.InjectSpec) []string {
	out := []string{"attack." + strings.ToLower(in.TechniqueID)}
	if tacticRe.MatchString(in.Tactic) {
		out = append(out, "attack."+strings.ReplaceAll(in.Tactic, "_", "-"))
	}
	return out
}

// yq renders s as a double-quoted YAML scalar (a JSON string).
func yq(s string) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// clean replaces control characters (including newlines) with spaces,
// collapses whitespace and truncates to max runes.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

func validateInput(in Input) error {
	g := in.Gap
	switch {
	case g == nil:
		return errors.New("gap is required")
	case g.ID == uuid.Nil:
		return errors.New("gap must be persisted (nil id)")
	case g.SigmaRuleID != nil:
		return errors.New("gap already has a sigma rule")
	case g.GapType != "rule_gap" && g.GapType != "rule_silent" && g.GapType != "tuning_gap":
		return fmt.Errorf("%w: %s", ErrNotApplicable, g.GapType)
	case !techniqueRe.MatchString(in.Inject.TechniqueID):
		return fmt.Errorf("invalid technique id %q", in.Inject.TechniqueID)
	case g.TechniqueID != in.Inject.TechniqueID:
		return fmt.Errorf("gap technique %q does not match inject technique %q", g.TechniqueID, in.Inject.TechniqueID)
	}
	return nil
}

// Validate checks that yamlText is a structurally valid Sigma rule: parseable
// YAML with the required fields, a recognised status and level, a UUID id, a
// real date, a logsource, a detection block with a condition, and an ATT&CK tag.
func Validate(yamlText string) error {
	var r map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &r); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	str := func(k string) (string, error) {
		s, ok := r[k].(string)
		if !ok || strings.TrimSpace(s) == "" {
			return "", fmt.Errorf("missing or empty %q", k)
		}
		return s, nil
	}
	for _, k := range []string{"title", "description", "author"} {
		if _, err := str(k); err != nil {
			return err
		}
	}
	if id, err := str("id"); err != nil {
		return err
	} else if _, perr := uuid.Parse(id); perr != nil {
		return fmt.Errorf("id %q is not a UUID", id)
	}
	if st, err := str("status"); err != nil {
		return err
	} else if !statuses[st] {
		return fmt.Errorf("invalid status %q", st)
	}
	if lv, err := str("level"); err != nil {
		return err
	} else if !levels[lv] {
		return fmt.Errorf("invalid level %q", lv)
	}
	if d, err := str("date"); err != nil {
		return err
	} else if _, perr := time.Parse("2006-01-02", d); perr != nil {
		return fmt.Errorf("invalid date %q", d)
	}
	ls, ok := r["logsource"].(map[string]any)
	if !ok || len(ls) == 0 {
		return errors.New("missing logsource")
	}
	det, ok := r["detection"].(map[string]any)
	if !ok {
		return errors.New("missing detection")
	}
	if c, ok := det["condition"].(string); !ok || strings.TrimSpace(c) == "" {
		return errors.New("detection has no condition")
	}
	if len(det) < 2 {
		return errors.New("detection has no selection")
	}
	tg, ok := r["tags"].([]any)
	if !ok || len(tg) == 0 {
		return errors.New("missing tags")
	}
	hasTech := false
	for _, t := range tg {
		s, ok := t.(string)
		if !ok {
			return errors.New("tags must be strings")
		}
		if attackTagRe.MatchString(s) {
			hasTech = true
		}
	}
	if !hasTech {
		return errors.New("no attack.tNNNN technique tag")
	}
	return nil
}

// Compile-time checks that the production types satisfy the ports.
var (
	_ RuleStore = (*storage.Store)(nil)
	_ Auditor   = (*auditlog.Logger)(nil)
)
