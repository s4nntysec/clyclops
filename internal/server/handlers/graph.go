package handlers

import (
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// graphNode / graphEdge describe the evidence graph of a mission:
// mission -> step -> verdict (with evidence) -> gap -> candidate Sigma rule.
type graphNode struct {
	ID     string         `json:"id"`
	Type   string         `json:"type"` // mission|step|verdict|gap|sigma
	Label  string         `json:"label"`
	Status string         `json:"status,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

type graphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

const maxEvidenceEvents = 10

func (a *api) missionGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	m, err := a.Missions.GetMission(ctx, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	steps, err := a.Missions.ListMissionSteps(ctx, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	nodes := []graphNode{{ID: "m", Type: "mission", Label: m.Goal, Status: m.Status,
		Data: map[string]any{"target_host": m.TargetHost, "planner": m.Planner, "mode": m.Mode, "dry_run": m.DryRun}}}
	edges := []graphEdge{}
	seenRule := map[uuid.UUID]bool{}

	for _, s := range steps {
		if s.Action != "run" || s.InjectID == nil {
			continue
		}
		sid := fmt.Sprintf("s%d", s.Seq)
		sn := graphNode{ID: sid, Type: "step", Label: *s.InjectID, Data: map[string]any{"seq": s.Seq, "why": s.Rationale}}
		if s.Outcome != nil {
			sn.Status = *s.Outcome
		}
		if s.CampaignID != nil {
			sn.Data["campaign_id"] = s.CampaignID.String()
		}
		nodes = append(nodes, sn)
		edges = append(edges, graphEdge{From: "m", To: sid, Label: fmt.Sprintf("#%d", s.Seq)})
		if s.CampaignID == nil {
			continue
		}
		c, err := a.Store.GetCampaign(ctx, *s.CampaignID)
		if err != nil {
			continue
		}
		sn.Data["technique_id"] = c.TechniqueID
		nodes[len(nodes)-1] = sn
		v, err := a.Store.GetVerdictByCampaign(ctx, *s.CampaignID)
		if err != nil {
			continue // dry run / errored: no verdict, no evidence
		}
		vid := "v" + v.ID.String()
		nodes = append(nodes, graphNode{ID: vid, Type: "verdict", Label: v.Verdict, Status: v.Verdict, Data: evidence(v)})
		edges = append(edges, graphEdge{From: sid, To: vid, Label: "SIEM"})
		gaps, err := a.Store.ListGapsByCampaign(ctx, *s.CampaignID)
		if err != nil {
			continue
		}
		for _, g := range gaps {
			gid := "g" + g.ID.String()
			nodes = append(nodes, graphNode{ID: gid, Type: "gap", Label: g.GapType, Status: g.GapType,
				Data: map[string]any{"technique_id": g.TechniqueID, "description": g.Description, "resolved": g.Resolved}})
			edges = append(edges, graphEdge{From: vid, To: gid})
			if g.SigmaRuleID == nil {
				continue
			}
			rid := "r" + g.SigmaRuleID.String()
			if !seenRule[*g.SigmaRuleID] {
				seenRule[*g.SigmaRuleID] = true
				rn := graphNode{ID: rid, Type: "sigma", Label: "Sigma rule", Data: map[string]any{"rule_id": g.SigmaRuleID.String()}}
				if sr, err := a.Store.GetSigmaRule(ctx, *g.SigmaRuleID); err == nil {
					rn.Label, rn.Status = sr.Title, sr.Status
				}
				nodes = append(nodes, rn)
			}
			edges = append(edges, graphEdge{From: gid, To: rid, Label: "drafts"})
		}
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "edges": edges})
}

// evidence reduces a verdict to what a reviewer needs to check the claim:
// what was expected, what was found, the exact SIEM query, and a few normalised
// event headers. Raw event bodies are never exposed (they may hold sensitive data).
func evidence(v *storage.Verdict) map[string]any {
	d := map[string]any{"verdict_id": v.ID.String(), "target_host": v.TargetHost, "t0": v.T0, "t_queried": v.TQueried,
		"mttd_seconds": v.MTTDSeconds, "siem_query": v.SIEMQuery, "events_found": len(v.EventsFound)}
	for _, k := range []string{"event_ids", "found_ids", "missing_ids", "window_seconds", "reason", "attribution", "marker_events"} {
		if x, ok := v.EventsExpected[k]; ok {
			d[k] = x
		}
	}
	evs := []map[string]any{}
	for _, e := range v.EventsFound {
		m, ok := e.(map[string]any)
		if !ok || len(evs) >= maxEvidenceEvents {
			continue
		}
		row := map[string]any{}
		for _, k := range []string{"event_id", "event_type", "host", "timestamp", "user", "marker"} {
			if x, ok := m[k]; ok {
				row[k] = x
			}
		}
		evs = append(evs, row)
	}
	d["events"] = evs
	return d
}
