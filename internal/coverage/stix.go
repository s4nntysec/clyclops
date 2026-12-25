package coverage

import (
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// STIXBundle is a STIX 2.1 bundle. The export is intentionally portable:
// standard STIX 2.1 attack-pattern/note/report objects with CyclOps custom
// x_cyclops_* properties, not an OpenCTI-version-specific coverage schema.
type STIXBundle struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Objects []any  `json:"objects"`
}

type stixRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url,omitempty"`
}

type stixKillChain struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

type stixAttackPattern struct {
	Type               string          `json:"type"`
	SpecVersion        string          `json:"spec_version"`
	ID                 string          `json:"id"`
	Created            string          `json:"created"`
	Modified           string          `json:"modified"`
	Name               string          `json:"name"`
	Description        string          `json:"description,omitempty"`
	ExternalReferences []stixRef       `json:"external_references,omitempty"`
	KillChainPhases    []stixKillChain `json:"kill_chain_phases,omitempty"`
}

type stixNote struct {
	Type               string   `json:"type"`
	SpecVersion        string   `json:"spec_version"`
	ID                 string   `json:"id"`
	Created            string   `json:"created"`
	Modified           string   `json:"modified"`
	Content            string   `json:"content"`
	Authors            []string `json:"authors,omitempty"`
	ObjectRefs         []string `json:"object_refs"`
	XCyclopsHost       string   `json:"x_cyclops_host"`
	XCyclopsTechnique  string   `json:"x_cyclops_technique_id"`
	XCyclopsSource     string   `json:"x_cyclops_data_source"`
	XCyclopsState      string   `json:"x_cyclops_state"`
	XCyclopsOpen       bool     `json:"x_cyclops_open"`
	XCyclopsVerdict    string   `json:"x_cyclops_last_verdict,omitempty"`
	XCyclopsLastTested string   `json:"x_cyclops_last_tested,omitempty"`
	XCyclopsNextDue    string   `json:"x_cyclops_next_due,omitempty"`
	XCyclopsAttempts   int      `json:"x_cyclops_attempts"`
}

type stixReport struct {
	Type        string   `json:"type"`
	SpecVersion string   `json:"spec_version"`
	ID          string   `json:"id"`
	Created     string   `json:"created"`
	Modified    string   `json:"modified"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Published   string   `json:"published"`
	ReportTypes []string `json:"report_types"`
	ObjectRefs  []string `json:"object_refs"`
	Labels      []string `json:"labels,omitempty"`
}

type stixIdentity struct {
	Type          string `json:"type"`
	SpecVersion   string `json:"spec_version"`
	ID            string `json:"id"`
	Created       string `json:"created"`
	Modified      string `json:"modified"`
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	IdentityClass string `json:"identity_class"`
}

func stixID(kind, key string) string {
	ns := uuid.NameSpaceURL
	return kind + "--" + uuid.NewSHA1(ns, []byte("cyclops.stix:"+kind+":"+key)).String()
}

// ExportSTIX renders the coverage matrix as a deterministic STIX 2.1 bundle.
// Hosts should come from Service.Matrix; all cells (measured and untested) are
// included, with their current effective state. The exported notes carry
// x_cyclops_* properties and are attached to ATT&CK attack-pattern objects.
func ExportSTIX(hosts []HostCoverage, now time.Time) STIXBundle {
	ts := now.UTC().Format(time.RFC3339)
	bundleID := stixID("bundle", "coverage")
	identityID := stixID("identity", "cyclops")
	objects := []any{stixIdentity{
		Type: "identity", SpecVersion: "2.1", ID: identityID, Created: ts, Modified: ts,
		Name: "CyclOps", Description: "Detection-engineering coverage export", IdentityClass: "system",
	}}

	// Normalise order so re-exports are stable regardless of map iteration.
	hs := append([]HostCoverage(nil), hosts...)
	sort.Slice(hs, func(i, j int) bool { return strings.ToLower(hs[i].Host) < strings.ToLower(hs[j].Host) })

	type techInfo struct {
		name, tactic string
	}
	techs := map[string]techInfo{}
	seenTech := map[string]bool{}
	var refs []string
	refs = append(refs, identityID)

	for _, h := range hs {
		cells := append([]Cell(nil), h.Cells...)
		sort.Slice(cells, func(i, j int) bool {
			if cells[i].TechniqueID != cells[j].TechniqueID {
				return cells[i].TechniqueID < cells[j].TechniqueID
			}
			return cells[i].DataSource < cells[j].DataSource
		})
		for _, c := range cells {
			tid := strings.TrimSpace(c.TechniqueID)
			if tid == "" {
				tid = "unknown"
			}
			target := stixID("attack-pattern", tid)
			if !seenTech[tid] {
				seenTech[tid] = true
				info := techInfo{name: c.TechniqueName}
				if info.name == "" {
					info.name = tid
				}
				info.tactic = c.Tactic
				techs[tid] = info
				ap := stixAttackPattern{
					Type: "attack-pattern", SpecVersion: "2.1", ID: target, Created: ts, Modified: ts,
					Name: info.name, ExternalReferences: []stixRef{{SourceName: "mitre-attack", ExternalID: tid}},
				}
				if tid != "unknown" {
					ap.Description = "MITRE ATT&CK technique " + tid
					if info.tactic != "" {
						ap.KillChainPhases = []stixKillChain{{KillChainName: "mitre-attack", PhaseName: strings.ToLower(info.tactic)}}
					}
				}
				objects = append(objects, ap)
				refs = append(refs, target)
			}
			noteID := stixID("note", strings.ToLower(h.Host)+"|"+tid+"|"+strings.ToLower(c.DataSource))
			custom := c
			content := noteContent(h.Host, custom)
			refs = append(refs, noteID)
			objects = append(objects, stixNote{
				Type: "note", SpecVersion: "2.1", ID: noteID, Created: ts, Modified: ts,
				Content: content, Authors: []string{"cyclops"}, ObjectRefs: []string{target},
				XCyclopsHost: h.Host, XCyclopsTechnique: tid, XCyclopsSource: c.DataSource,
				XCyclopsState: string(c.State), XCyclopsOpen: c.Open, XCyclopsVerdict: c.LastVerdict,
				XCyclopsLastTested: rfc(c.LastTested), XCyclopsNextDue: rfc(c.NextDue), XCyclopsAttempts: c.Attempts,
			})
		}
	}

	objects = append(objects, stixReport{
		Type: "report", SpecVersion: "2.1", ID: stixID("report", "coverage"), Created: ts, Modified: ts,
		Name: "CyclOps detection coverage export", Published: ts,
		Description: "Detection coverage (host x MITRE ATT&CK technique x data source) from CyclOps. " +
			"This is a portable STIX 2.1 bundle with x_cyclops_* note properties; it is not an OpenCTI-native security-coverage connector.",
		ReportTypes: []string{"threat-report"}, ObjectRefs: refs, Labels: []string{"cyclops", "detection-coverage"},
	})
	return STIXBundle{Type: "bundle", ID: bundleID, Objects: objects}
}

func rfc(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func noteContent(host string, c Cell) string {
	var b strings.Builder
	b.WriteString("Host ")
	b.WriteString(host)
	b.WriteString(" | technique ")
	b.WriteString(c.TechniqueID)
	b.WriteString(" | data source ")
	b.WriteString(c.DataSource)
	b.WriteString(" | state ")
	b.WriteString(string(c.State))
	if c.LastVerdict != "" {
		b.WriteString(" | last verdict ")
		b.WriteString(c.LastVerdict)
	}
	if c.Open {
		b.WriteString(" | open")
	} else {
		b.WriteString(" | closed")
	}
	return b.String()
}
