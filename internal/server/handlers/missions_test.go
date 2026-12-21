package handlers

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/agent"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeMissions struct {
	started  []agent.StartRequest
	startErr error
	abortErr error
	aborted  []uuid.UUID
	m        map[uuid.UUID]*storage.Mission
	steps    []storage.MissionStep
	intents  []storage.Intent
}

func newFakeMissions() *fakeMissions { return &fakeMissions{m: map[uuid.UUID]*storage.Mission{}} }

func (f *fakeMissions) Start(_ context.Context, r agent.StartRequest) (*storage.Mission, error) {
	f.started = append(f.started, r)
	if f.startErr != nil {
		return nil, f.startErr
	}
	m := &storage.Mission{ID: uuid.New(), Goal: r.Goal, TargetHost: r.TargetHost, Mode: r.Mode, Status: "running", InitiatedBy: r.Actor.Username, CreatedAt: time.Now()}
	f.m[m.ID] = m
	return m, nil
}
func (f *fakeMissions) Abort(_ context.Context, id uuid.UUID, _ orchestrator.Actor) error {
	f.aborted = append(f.aborted, id)
	return f.abortErr
}
func (f *fakeMissions) GetMission(_ context.Context, id uuid.UUID) (*storage.Mission, error) {
	if m, ok := f.m[id]; ok {
		return m, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeMissions) ListMissions(context.Context, int) ([]storage.Mission, error) {
	var out []storage.Mission
	for _, m := range f.m {
		out = append(out, *m)
	}
	return out, nil
}
func (f *fakeMissions) ListIntents(context.Context, uuid.UUID) ([]storage.Intent, error) {
	return f.intents, nil
}
func (f *fakeMissions) ListMissionSteps(context.Context, uuid.UUID) ([]storage.MissionStep, error) {
	return f.steps, nil
}

func TestMissionsStartUsesSessionIdentityAndRoles(t *testing.T) {
	r := newRig(t)
	body := `{"goal":"cobrir execution","target_host":"canary-01","mode":"execute","budget":{"max_steps":3,"max_blast_radius":"low"}}`
	// A client cannot choose who it acts as: unknown fields are rejected.
	want(t, r.do("op", "POST", "/api/v1/missions", strings.Replace(body, `"mode"`, `"initiated_by":"mallory","mode"`, 1)), 400)
	rec := r.do("op", "POST", "/api/v1/missions", body)
	want(t, rec, 201)
	if len(r.miss.started) != 1 {
		t.Fatal("not started")
	}
	got := r.miss.started[0]
	if got.Actor.Username != "op" || got.Budget.MaxSteps != 3 || got.Goal != "cobrir execution" {
		t.Errorf("start = %+v", got)
	}
	want(t, r.do("rev", "POST", "/api/v1/missions", body), 403)
	want(t, r.do("", "POST", "/api/v1/missions", body), 401)
	want(t, r.do("rev", "GET", "/api/v1/missions", ""), 200)
	want(t, r.do("", "GET", "/api/v1/missions", ""), 401)
	rec = r.do("rev", "DELETE", "/api/v1/missions/"+uuid.NewString(), "")
	want(t, rec, 403)
	if len(r.miss.started) != 1 {
		t.Error("forbidden role started a mission")
	}
}

func TestMissionsErrorMapping(t *testing.T) {
	r := newRig(t)
	body := `{"goal":"g","target_host":"canary-01","mode":"execute"}`
	r.miss.startErr = fmt.Errorf("agent.Start: %w: max_steps must be 1..25", agent.ErrInvalid)
	rec := r.do("op", "POST", "/api/v1/missions", body)
	want(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "max_steps must be 1..25") || strings.Contains(rec.Body.String(), "agent.Start") {
		t.Errorf("body = %s", rec.Body)
	}
	r.miss.startErr = agent.ErrBusy
	want(t, r.do("op", "POST", "/api/v1/missions", body), 409)
	r.miss.startErr = fmt.Errorf("db password=SECRET")
	rec = r.do("op", "POST", "/api/v1/missions", body)
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
	want(t, r.do("op", "POST", "/api/v1/missions", `{"unknown_field":1}`), 400)
}

func TestMissionsReadAndAbort(t *testing.T) {
	r := newRig(t)
	m := &storage.Mission{ID: uuid.New(), Goal: "g", TargetHost: "canary-01", Mode: "execute", Planner: "heuristic", Status: "running", InitiatedBy: "op"}
	r.miss.m[m.ID] = m
	inj, out := "psh", "miss"
	r.miss.steps = []storage.MissionStep{{Seq: 1, Action: "run", InjectID: &inj, Outcome: &out, Rationale: "r"}}
	r.miss.intents = []storage.Intent{{Seq: 1, InjectID: "psh", Status: "done", Outcome: &out}}
	rec := r.do("rev", "GET", "/api/v1/missions", "")
	want(t, rec, 200)
	if items := decode(t, rec)["items"].([]any); len(items) != 1 {
		t.Errorf("items = %v", items)
	}
	rec = r.do("rev", "GET", "/api/v1/missions/"+m.ID.String(), "")
	want(t, rec, 200)
	d := decode(t, rec)
	if steps := d["steps"].([]any); len(steps) != 1 || steps[0].(map[string]any)["outcome"] != "miss" {
		t.Errorf("detail = %v", d)
	}
	if ins := d["intents"].([]any); len(ins) != 1 || ins[0].(map[string]any)["status"] != "done" || ins[0].(map[string]any)["inject_id"] != "psh" {
		t.Errorf("intents = %v", d["intents"])
	}
	if d["mission"].(map[string]any)["budget"] == nil {
		t.Error("budget must never be null")
	}
	want(t, r.do("rev", "GET", "/api/v1/missions/"+uuid.NewString(), ""), 404)
	want(t, r.do("rev", "GET", "/api/v1/missions/nope", ""), 400)

	want(t, r.do("op", "DELETE", "/api/v1/missions/"+m.ID.String(), ""), 202)
	r.miss.abortErr = agent.ErrFinished
	want(t, r.do("op", "DELETE", "/api/v1/missions/"+m.ID.String(), ""), 409)
	r.miss.abortErr = agent.ErrNotFound
	want(t, r.do("op", "DELETE", "/api/v1/missions/"+m.ID.String(), ""), 404)
	r.miss.abortErr = fmt.Errorf("boom")
	want(t, r.do("op", "DELETE", "/api/v1/missions/"+m.ID.String(), ""), 500)
	want(t, r.do("op", "DELETE", "/api/v1/missions/bad", ""), 400)
}

func TestMissionGraphLinksStepVerdictGapAndSigmaWithSanitisedEvidence(t *testing.T) {
	r := newRig(t)
	m := &storage.Mission{ID: uuid.New(), Goal: "g", TargetHost: "canary-01", Mode: "execute", Planner: "heuristic", Status: "completed"}
	r.miss.m[m.ID] = m
	inj, out := "psh", "partial"
	cid := r.camp.ID
	r.miss.steps = []storage.MissionStep{
		{Seq: 1, Action: "run", InjectID: &inj, Outcome: &out, CampaignID: &cid, Rationale: "first"},
		{Seq: 2, Action: "run", InjectID: &inj},
		{Seq: 3, Action: "stop", Rationale: "done"},
	}
	var evs []any
	for i := 0; i < 15; i++ {
		evs = append(evs, map[string]any{"event_id": "4104", "event_type": "Win", "host": "canary-01", "timestamp": "2026-12-18T12:00:00Z", "raw": "SECRET-RAW-BODY password=hunter2"})
	}
	r.st.verdict = &storage.Verdict{ID: uuid.New(), Verdict: "partial", TargetHost: "canary-01", SIEMQuery: "<Reports/>", EventsFound: evs,
		EventsExpected: map[string]any{"event_ids": []string{"4104", "4688"}, "found_ids": []string{"4104"}, "missing_ids": []string{"4688"}, "reason": "one of two", "window_seconds": 300,
			"attribution": "marker", "marker_events": 2, "marker": "oaev-implant-INTERNAL"}}
	rule := r.rule
	r.st.gaps = []storage.Gap{{ID: uuid.New(), TechniqueID: "T1059.001", GapType: "rule_gap", Description: "no rule", SigmaRuleID: &rule.ID}, {ID: uuid.New(), GapType: "telemetry_gap"}}
	rec := r.do("rev", "GET", "/api/v1/missions/"+m.ID.String()+"/graph", "")
	want(t, rec, 200)
	if strings.Contains(rec.Body.String(), "SECRET-RAW-BODY") || strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatal("raw SIEM event body leaked into the graph")
	}
	d := decode(t, rec)
	types := map[string]int{}
	var verdict map[string]any
	for _, n := range d["nodes"].([]any) {
		nm := n.(map[string]any)
		types[nm["type"].(string)]++
		if nm["type"] == "verdict" {
			verdict = nm["data"].(map[string]any)
		}
	}
	if types["mission"] != 1 || types["step"] != 2 || types["verdict"] != 1 || types["gap"] != 2 || types["sigma"] != 1 {
		t.Errorf("types = %v", types)
	}
	if got := len(verdict["events"].([]any)); got != 10 || verdict["events_found"].(float64) != 15 {
		t.Errorf("events = %d / %v", got, verdict["events_found"])
	}
	if verdict["siem_query"] != "<Reports/>" || len(verdict["missing_ids"].([]any)) != 1 {
		t.Errorf("evidence = %v", verdict)
	}
	if verdict["attribution"] != "marker" || verdict["marker_events"].(float64) != 2 {
		t.Errorf("attribution missing from evidence: %v", verdict)
	}
	if _, leaked := verdict["marker"]; leaked {
		t.Error("the raw marker string is not part of the evidence contract")
	}
	if len(d["edges"].([]any)) < 6 {
		t.Errorf("edges = %v", d["edges"])
	}
	want(t, r.do("", "GET", "/api/v1/missions/"+m.ID.String()+"/graph", ""), 401)
	want(t, r.do("rev", "GET", "/api/v1/missions/"+uuid.NewString()+"/graph", ""), 404)
	want(t, r.do("rev", "GET", "/api/v1/missions/x/graph", ""), 400)
}
