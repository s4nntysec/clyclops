package catalog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func validCustom() InjectSpec {
	return InjectSpec{ID: "linux-enum-accounts", TechniqueID: "T1087.001", TechniqueName: "Local Account", Tactic: "discovery",
		BlastRadius: "low", CostEstimate: "low", DetectionWindowSeconds: 120, ExpectedEventIDs: []string{"execve"},
		InjectorContractID: "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95", Approved: true, Source: "file", ApprovedBy: "mallory"}
}

func newCat(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load("../../catalog/injects.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCustomInjectsAreCreatedUnapprovedAndNeedAnotherApprover(t *testing.T) {
	c := newCat(t)
	got, err := c.AddCustom(validCustom(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.Approved || got.Source != SourceCustom || got.CreatedBy != "alice" || got.ApprovedBy != "" {
		t.Errorf("forged flags survived: %+v", got)
	}
	for _, in := range c.ListApproved() {
		if in.ID == got.ID {
			t.Fatal("unapproved custom inject is offered for execution")
		}
	}
	if _, err := c.SetApproval(got.ID, true, "Alice"); !errors.Is(err, ErrInvalid) {
		t.Errorf("self approval = %v", err)
	}
	ap, err := c.SetApproval(got.ID, true, "bob")
	if err != nil || !ap.Approved || ap.ApprovedBy != "bob" {
		t.Fatalf("approve: %+v %v", ap, err)
	}
	found := false
	for _, in := range c.ListApproved() {
		found = found || in.ID == got.ID
	}
	if !found {
		t.Error("approved custom inject not offered")
	}
	if ap, _ = c.SetApproval(got.ID, false, "bob"); ap.Approved || ap.ApprovedBy != "" {
		t.Errorf("revoke: %+v", ap)
	}
	if _, err := c.SetApproval("nope", true, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if _, err := c.SetApproval("psh-encodedcmd", false, "bob"); !errors.Is(err, ErrNotCustom) {
		t.Errorf("file inject changed = %v", err)
	}
}

func TestCustomInjectValidation(t *testing.T) {
	c := newCat(t)
	for name, mut := range map[string]func(*InjectSpec){
		"bad id":        func(i *InjectSpec) { i.ID = "Bad ID; rm" },
		"short id":      func(i *InjectSpec) { i.ID = "a" },
		"bad technique": func(i *InjectSpec) { i.TechniqueID = "1059" },
		"no tactic":     func(i *InjectSpec) { i.Tactic = "" },
		"high blast":    func(i *InjectSpec) { i.BlastRadius = "high" },
		"bad blast":     func(i *InjectSpec) { i.BlastRadius = "x" },
		"no events":     func(i *InjectSpec) { i.ExpectedEventIDs = nil },
		"bad event":     func(i *InjectSpec) { i.ExpectedEventIDs = []string{`4104" OR "1"="1`} },
		"bad contract":  func(i *InjectSpec) { i.InjectorContractID = "../../etc/passwd" },
		"no name":       func(i *InjectSpec) { i.TechniqueName = " " },
		"long desc":     func(i *InjectSpec) { i.Description = strings.Repeat("x", 501) },
		"window":        func(i *InjectSpec) { i.DetectionWindowSeconds = 0 },
	} {
		in := validCustom()
		mut(&in)
		if _, err := c.AddCustom(in, "alice"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	if _, err := c.AddCustom(validCustom(), " "); !errors.Is(err, ErrInvalid) {
		t.Error("anonymous creator accepted")
	}
	if _, err := c.AddCustom(validCustom(), "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddCustom(validCustom(), "alice"); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate = %v", err)
	}
	dup := validCustom()
	dup.ID = "psh-encodedcmd"
	if _, err := c.AddCustom(dup, "alice"); !errors.Is(err, ErrDuplicate) {
		t.Errorf("clash with file inject = %v", err)
	}
}

func TestRestoreRemoveAndConcurrency(t *testing.T) {
	c := newCat(t)
	in := validCustom()
	in.CreatedBy, in.ApprovedBy = "alice", "bob"
	if err := c.Restore(in); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Get(in.ID); !got.Approved || got.Source != SourceCustom {
		t.Errorf("restored = %+v", got)
	}
	if err := c.Restore(in); !errors.Is(err, ErrDuplicate) {
		t.Errorf("dup restore = %v", err)
	}
	hi := validCustom()
	hi.ID, hi.BlastRadius = "hi-one", "high"
	if err := c.Restore(hi); err == nil {
		t.Error("high blast restored")
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x := validCustom()
			x.ID = fmt.Sprintf("c-%02d", i)
			_, _ = c.AddCustom(x, "alice")
			_ = c.ListApproved()
			_, _ = c.Get(x.ID)
		}(i)
	}
	wg.Wait()
	if err := c.RemoveCustom("c-03"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("c-03"); err == nil {
		t.Error("removed inject still present")
	}
	if got, err := c.Get("c-04"); err != nil || got.ID != "c-04" {
		t.Errorf("index corrupted after remove: %+v %v", got, err)
	}
	if err := c.RemoveCustom("psh-encodedcmd"); !errors.Is(err, ErrNotCustom) {
		t.Errorf("file inject removed: %v", err)
	}
	if err := c.RemoveCustom("zzz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if p := c.Validate(); len(p) != 0 {
		t.Errorf("catalog invalid after edits: %v", p)
	}
}

func TestPlatformValidation(t *testing.T) {
	c := newCat(t)
	in := validCustom()
	in.Platform = "plan9"
	if _, err := c.AddCustom(in, "alice"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad platform accepted: %v", err)
	}
	in.Platform = "linux"
	if _, err := c.AddCustom(in, "alice"); err != nil {
		t.Errorf("linux rejected: %v", err)
	}
}
