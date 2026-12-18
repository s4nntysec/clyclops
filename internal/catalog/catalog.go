// Package catalog loads the YAML catalog of pre-approved injects. Only injects
// explicitly marked approved are ever offered for execution.
package catalog

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

var techniqueRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

var levels = map[string]bool{"low": true, "medium": true, "high": true}

// Catalog is an immutable, in-memory view of the inject catalog.
type Catalog struct {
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
	for i, in := range f.Injects {
		if _, dup := c.byID[in.ID]; !dup {
			c.byID[in.ID] = i // first definition wins; Validate flags duplicates
		}
	}
	return c, nil
}

// Get returns the inject with the given id, or an error if unknown.
func (c *Catalog) Get(id string) (*InjectSpec, error) {
	i, ok := c.byID[id]
	if !ok {
		return nil, fmt.Errorf("catalog.Get: unknown inject %q", id)
	}
	cp := c.injects[i]
	return &cp, nil
}

// All returns a copy of every inject, approved or not, in file order.
func (c *Catalog) All() []InjectSpec {
	return append([]InjectSpec{}, c.injects...)
}

// ListApproved returns only injects with approved: true.
func (c *Catalog) ListApproved() []InjectSpec {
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
		if !techniqueRe.MatchString(in.TechniqueID) {
			problems = append(problems, fmt.Sprintf("%s: invalid technique_id %q (want Txxxx or Txxxx.xxx)", where, in.TechniqueID))
		}
		if in.Tactic == "" {
			problems = append(problems, where+": tactic is required")
		}
		if !levels[in.BlastRadius] {
			problems = append(problems, fmt.Sprintf("%s: invalid blast_radius %q", where, in.BlastRadius))
		}
		if !levels[in.CostEstimate] {
			problems = append(problems, fmt.Sprintf("%s: invalid cost_estimate %q", where, in.CostEstimate))
		}
		if in.DetectionWindowSeconds <= 0 {
			problems = append(problems, where+": detection_window_seconds must be positive")
		}
		if len(in.ExpectedEventIDs) == 0 {
			problems = append(problems, where+": expected_event_ids must not be empty")
		}
	}
	return problems
}
