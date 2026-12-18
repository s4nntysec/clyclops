package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const valid = `
injects:
  - id: a
    technique_id: T1059.001
    technique_name: PowerShell
    tactic: execution
    description: d
    expected_event_ids: ["4104"]
    detection_window_seconds: 300
    blast_radius: low
    approved: true
    cost_estimate: low
  - id: b
    technique_id: T1055
    technique_name: Injection
    tactic: defense_evasion
    description: d
    expected_event_ids: ["10"]
    detection_window_seconds: 120
    blast_radius: medium
    approved: false
    cost_estimate: low
`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "injects.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidYAML(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if p := c.Validate(); len(p) != 0 {
		t.Fatalf("unexpected problems: %v", p)
	}
	in, err := c.Get("a")
	if err != nil || in.TechniqueID != "T1059.001" || in.DetectionWindowSeconds != 300 {
		t.Errorf("Get(a) = %+v, %v", in, err)
	}
	if got := c.ByTechnique("T1055"); len(got) != 1 || got[0].ID != "b" {
		t.Errorf("ByTechnique = %v", got)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("expected error for missing file")
	}
	if _, err := Load(write(t, "injects: [unclosed")); err == nil {
		t.Error("expected error for bad YAML")
	}
}

func TestAllReturnsEveryInjectAsCopy(t *testing.T) {
	c, _ := Load(write(t, valid))
	all := c.All()
	if len(all) != 2 || all[0].ID != "a" || all[1].ID != "b" {
		t.Fatalf("All = %v", all)
	}
	all[0].ID = "mutated"
	if got, _ := c.Get("a"); got == nil || got.ID != "a" {
		t.Error("All leaked internal slice")
	}
}

func TestGetUnknownInjectError(t *testing.T) {
	c, _ := Load(write(t, valid))
	if _, err := c.Get("nope"); err == nil {
		t.Fatal("expected error for unknown inject")
	}
}

func TestListApprovedFilters(t *testing.T) {
	c, _ := Load(write(t, valid))
	got := c.ListApproved()
	if len(got) != 1 || got[0].ID != "a" {
		t.Errorf("ListApproved = %v, want only a", got)
	}
}

func TestValidateDuplicateIDs(t *testing.T) {
	c, _ := Load(write(t, strings.Replace(valid, "id: b", "id: a", 1)))
	if p := strings.Join(c.Validate(), "\n"); !strings.Contains(p, "duplicate id") {
		t.Errorf("problems = %q", p)
	}
}

func TestValidateInvalidTechniqueFormat(t *testing.T) {
	c, _ := Load(write(t, strings.Replace(valid, "T1055", "1055", 1)))
	if p := strings.Join(c.Validate(), "\n"); !strings.Contains(p, "invalid technique_id") {
		t.Errorf("problems = %q", p)
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	c, _ := Load(write(t, `injects: [{id: x, technique_id: bad, blast_radius: huge, cost_estimate: zzz}]`))
	if n := len(c.Validate()); n < 5 {
		t.Errorf("expected many problems at once, got %d", n)
	}
}

func TestShippedCatalogIsValid(t *testing.T) {
	c, err := Load("../../catalog/injects.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Validate(); len(p) != 0 {
		t.Errorf("shipped catalog invalid: %v", p)
	}
}
