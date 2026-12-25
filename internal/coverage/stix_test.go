package coverage

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestExportSTIXIsAPortableDeterministicBundle(t *testing.T) {
	ts := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	tested := ts.Add(-time.Hour)
	due := ts.Add(24 * time.Hour)
	hosts := []HostCoverage{
		{Host: "canary-02", Platform: "windows", Cells: []Cell{
			{Host: "canary-02", TechniqueID: "T1033", TechniqueName: "System Owner/User Discovery", Tactic: "discovery",
				DataSource: "process_creation", State: Untested, Open: true, InjectIDs: []string{"win-whoami"}},
		}},
		{Host: "canary-01", Platform: "windows", Cells: []Cell{
			{Host: "canary-01", TechniqueID: "T1059.001", TechniqueName: "PowerShell", Tactic: "execution",
				DataSource: "process_creation", State: TestedGap, Open: true, LastVerdict: "miss", LastTested: &tested, NextDue: &due, Attempts: 1},
			{Host: "canary-01", TechniqueID: "T1059.001", TechniqueName: "PowerShell", Tactic: "execution",
				DataSource: "wineventlog", State: Fixed, Open: false, LastVerdict: "detected", LastTested: &tested},
		}},
	}
	b := ExportSTIX(hosts, ts)
	if b.Type != "bundle" || !strings.HasPrefix(b.ID, "bundle--") {
		t.Fatalf("bundle = %+v", b)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Type    string           `json:"type"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Type != "bundle" || len(parsed.Objects) == 0 {
		t.Fatalf("parsed = %s", raw)
	}
	idRe := regexp.MustCompile(`^[a-z-]+--[0-9a-f-]{36}$`)
	counts := map[string]int{}
	ids := map[string]bool{}
	attackByTechnique := map[string]string{}
	var report map[string]any
	for _, o := range parsed.Objects {
		typ, _ := o["type"].(string)
		id, _ := o["id"].(string)
		counts[typ]++
		if !idRe.MatchString(id) {
			t.Errorf("bad STIX id %q", id)
		}
		if ids[id] {
			t.Errorf("duplicate STIX id %q", id)
		}
		ids[id] = true
		if o["spec_version"] != "2.1" {
			t.Errorf("%s missing spec_version 2.1: %v", id, o)
		}
		if typ == "attack-pattern" {
			ext := o["external_references"].([]any)[0].(map[string]any)
			if ext["source_name"] != "mitre-attack" || ext["external_id"] == "" {
				t.Errorf("attack-pattern ref = %v", ext)
			}
			attackByTechnique[ext["external_id"].(string)] = id
		}
		if typ == "report" {
			report = o
		}
	}
	// identity + 2 attack-patterns + 3 notes + report
	if counts["identity"] != 1 || counts["attack-pattern"] != 2 || counts["note"] != 3 || counts["report"] != 1 {
		t.Errorf("counts = %v", counts)
	}
	if report == nil {
		t.Fatal("no report object")
	}
	refs := report["object_refs"].([]any)
	if len(refs) != 1+2+3 { // identity + patterns + notes
		t.Errorf("report refs = %v", refs)
	}
	for _, r := range refs {
		if !ids[r.(string)] {
			t.Errorf("dangling report ref %v", r)
		}
	}
	// Check custom note properties and that the gap cell is open with verdict.
	foundGap := false
	for _, o := range parsed.Objects {
		if o["type"] != "note" {
			continue
		}
		if o["x_cyclops_host"] == "canary-01" && o["x_cyclops_data_source"] == "process_creation" {
			foundGap = true
			if o["x_cyclops_state"] != "tested_gap" || o["x_cyclops_open"] != true || o["x_cyclops_last_verdict"] != "miss" ||
				o["x_cyclops_technique_id"] != "T1059.001" || o["x_cyclops_attempts"].(float64) != 1 {
				t.Errorf("gap note = %v", o)
			}
			or := o["object_refs"].([]any)
			if len(or) != 1 || or[0] != attackByTechnique["T1059.001"] {
				t.Errorf("note ref = %v", or)
			}
			if !strings.Contains(o["content"].(string), "process_creation") || !strings.Contains(o["content"].(string), "miss") {
				t.Errorf("content = %v", o["content"])
			}
		}
		if o["x_cyclops_host"] == "canary-01" && o["x_cyclops_data_source"] == "wineventlog" {
			if o["x_cyclops_state"] != "fixed" || o["x_cyclops_open"] != false {
				t.Errorf("fixed note = %v", o)
			}
		}
	}
	if !foundGap {
		t.Error("gap note missing")
	}
	// Same inputs/time => byte-identical output.
	raw2, _ := json.Marshal(ExportSTIX(hosts, ts))
	if string(raw) != string(raw2) {
		t.Error("export is not deterministic")
	}
}
