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
