// Package catalog loads the YAML catalog of pre-approved injects. Only injects
// explicitly marked approved are ever offered for execution.
package catalog

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var techniqueRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

var levels = map[string]bool{"low": true, "medium": true, "high": true}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
var contractRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// Source values of InjectSpec.Source.
const (
	SourceFile   = "file"
	SourceCustom = "custom"
)

// Errors for custom injects.
var (
	ErrInvalid   = errors.New("catalog: invalid inject")
	ErrDuplicate = errors.New("catalog: inject id already exists")
	ErrNotCustom = errors.New("catalog: only custom injects can be changed")
	ErrNotFound  = errors.New("catalog: unknown inject")
)

// Catalog is the in-memory inject catalog: the YAML file (fixed) plus custom
// injects created at runtime. Custom injects are always created unapproved and
// must be approved by someone else before they can run. Safe for concurrent use.
type Catalog struct {
	mu      sync.RWMutex
	injects []InjectSpec
	byID    map[string]int
}

// Load parses the YAML file at yamlPath. It fails only on I/O or syntax errors;
// semantic problems (duplicates, bad fields) are reported by Validate.
func Load(yamlPath string) (*Catalog, error) {
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return nil, fmt.Errorf("catalog.Load: %w", err)
	}
	var f file
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("catalog.Load: parse %q: %w", yamlPath, err)
	}
	c := &Catalog{injects: f.Injects, byID: make(map[string]int, len(f.Injects))}
	for i := range c.injects {
		c.injects[i].Source = SourceFile
		if _, dup := c.byID[c.injects[i].ID]; !dup {
			c.byID[c.injects[i].ID] = i // first definition wins; Validate flags duplicates
		}
	}
	return c, nil
}

// Get returns the inject with the given id, or an error if unknown.
func (c *Catalog) Get(id string) (*InjectSpec, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	i, ok := c.byID[id]
	if !ok {
		return nil, fmt.Errorf("catalog.Get: unknown inject %q", id)
	}
	cp := c.injects[i]
	return &cp, nil
}

// All returns a copy of every inject, approved or not, in order.
func (c *Catalog) All() []InjectSpec {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]InjectSpec{}, c.injects...)
}

// ListApproved returns only injects with approved: true.
func (c *Catalog) ListApproved() []InjectSpec {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := []InjectSpec{}
	for _, in := range c.injects {
		if in.Approved {
			out = append(out, in)
		}
	}
	return out
}

// ByTechnique returns all injects (approved or not) for a technique id.
func (c *Catalog) ByTechnique(techniqueID string) []InjectSpec {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := []InjectSpec{}
	for _, in := range c.injects {
		if in.TechniqueID == techniqueID {
			out = append(out, in)
		}
	}
	return out
}

// Validate returns every semantic problem found; an empty slice means valid.
func (c *Catalog) Validate() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var problems []string
	seen := map[string]bool{}
	for i, in := range c.injects {
		where := fmt.Sprintf("inject[%d] (%q)", i, in.ID)
		if in.ID == "" {
			problems = append(problems, where+": id is required")
		} else if seen[in.ID] {
			problems = append(problems, where+": duplicate id")
		}
		seen[in.ID] = true
		for _, p := range validateOne(in) {
			problems = append(problems, where+": "+p)
		}
	}
	return problems
}

func validateOne(in InjectSpec) []string {
	var p []string
	if !techniqueRe.MatchString(in.TechniqueID) {
		p = append(p, fmt.Sprintf("invalid technique_id %q (want Txxxx or Txxxx.xxx)", in.TechniqueID))
	}
	if in.Tactic == "" {
		p = append(p, "tactic is required")
	}
	if !levels[in.BlastRadius] {
		p = append(p, fmt.Sprintf("invalid blast_radius %q", in.BlastRadius))
	}
	if !levels[in.CostEstimate] {
		p = append(p, fmt.Sprintf("invalid cost_estimate %q", in.CostEstimate))
	}
	switch in.Platform {
	case "", "any", "windows", "linux", "macos":
	default:
		p = append(p, fmt.Sprintf("invalid platform %q (windows|linux|macos|any)", in.Platform))
	}
	if in.DetectionWindowSeconds <= 0 {
		p = append(p, "detection_window_seconds must be positive")
	}
	if len(in.ExpectedEventIDs) == 0 {
		p = append(p, "expected_event_ids must not be empty")
	}
	return p
}

// CheckCustom validates a spec a user wants to create, without adding it.
// Custom injects cannot carry free-form commands: they only reference an
// injector contract that already exists (and is vetted) in the execution
// platform, so ID, technique, expected events and that contract id are all
// that identify what will run.
func CheckCustom(in InjectSpec) error {
	var p []string
	if !idRe.MatchString(in.ID) {
		p = append(p, "id must be 2-63 chars of a-z 0-9 . _ - (starting with a letter or digit)")
	}
	p = append(p, validateOne(in)...)
	if strings.TrimSpace(in.TechniqueName) == "" || len(in.TechniqueName) > 120 {
		p = append(p, "technique_name is required (max 120)")
	}
	if len(in.Description) > 500 {
		p = append(p, "description too long (max 500)")
	}
	if in.InjectorContractID != "" && !contractRe.MatchString(in.InjectorContractID) {
		p = append(p, "injector_contract_id must be a UUID")
	}
	for _, e := range in.ExpectedEventIDs {
		if !eventRe.MatchString(e) {
			p = append(p, fmt.Sprintf("expected event id %q has unsupported characters", e))
		}
	}
	if in.BlastRadius == "high" {
		p = append(p, "high blast radius injects cannot be created at runtime; add them to the catalog file")
	}
	if len(p) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(p, "; "))
	}
	return nil
}

var eventRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// AddCustom adds a user-created inject. It is always stored unapproved and
// attributed to createdBy.
func (c *Catalog) AddCustom(in InjectSpec, createdBy string) (*InjectSpec, error) {
	if strings.TrimSpace(createdBy) == "" {
		return nil, fmt.Errorf("%w: creator is required", ErrInvalid)
	}
	in.Approved, in.Source, in.CreatedBy, in.ApprovedBy = false, SourceCustom, createdBy, ""
	if err := CheckCustom(in); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.byID[in.ID]; ok {
		return nil, fmt.Errorf("%w: %q", ErrDuplicate, in.ID)
	}
	c.injects = append(c.injects, in)
	c.byID[in.ID] = len(c.injects) - 1
	cp := in
	return &cp, nil
}

// Restore adds a custom inject loaded from storage, keeping its approval state.
// Invalid or duplicate records are skipped with an error.
func (c *Catalog) Restore(in InjectSpec) error {
	in.Source = SourceCustom
	if in.BlastRadius == "high" {
		in.Approved = false
	}
	if err := CheckCustom(in); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.byID[in.ID]; ok {
		return fmt.Errorf("%w: %q", ErrDuplicate, in.ID)
	}
	c.injects = append(c.injects, in)
	c.byID[in.ID] = len(c.injects) - 1
	return nil
}

// SetApproval approves or un-approves a custom inject. The approver must not
// be the creator (four-eyes). File injects cannot be changed here.
func (c *Catalog) SetApproval(id string, approved bool, by string) (*InjectSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i, ok := c.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	in := &c.injects[i]
	if in.Source != SourceCustom {
		return nil, ErrNotCustom
	}
	if approved && strings.EqualFold(strings.TrimSpace(by), in.CreatedBy) {
		return nil, fmt.Errorf("%w: the creator cannot approve their own inject", ErrInvalid)
	}
	in.Approved = approved
	in.ApprovedBy = ""
	if approved {
		in.ApprovedBy = by
	}
	cp := *in
	return &cp, nil
}

// RemoveCustom deletes a custom inject from the in-memory catalog.
func (c *Catalog) RemoveCustom(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	i, ok := c.byID[id]
	if !ok {
		return ErrNotFound
	}
	if c.injects[i].Source != SourceCustom {
		return ErrNotCustom
	}
	c.injects = append(c.injects[:i], c.injects[i+1:]...)
	c.byID = make(map[string]int, len(c.injects))
	for j := range c.injects {
		if _, dup := c.byID[c.injects[j].ID]; !dup {
			c.byID[c.injects[j].ID] = j
		}
	}
	return nil
}
