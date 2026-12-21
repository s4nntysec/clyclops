package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/agent"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// MissionRunner is the agent surface the API needs (*agent.Manager).
type MissionRunner interface {
	Start(ctx context.Context, req agent.StartRequest) (*storage.Mission, error)
	Abort(ctx context.Context, id uuid.UUID, actor orchestrator.Actor) error
}

// MissionStore is the read side of missions (*storage.Store).
type MissionStore interface {
	GetMission(ctx context.Context, id uuid.UUID) (*storage.Mission, error)
	ListMissions(ctx context.Context, limit int) ([]storage.Mission, error)
	ListMissionSteps(ctx context.Context, missionID uuid.UUID) ([]storage.MissionStep, error)
	ListIntents(ctx context.Context, missionID uuid.UUID) ([]storage.Intent, error)
}

type intentView struct {
	Seq        int        `json:"seq"`
	InjectID   string     `json:"inject_id"`
	Status     string     `json:"status"`
	Outcome    *string    `json:"outcome"`
	CampaignID *uuid.UUID `json:"campaign_id"`
	ClaimedBy  *string    `json:"claimed_by"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

type missionView struct {
	ID          uuid.UUID      `json:"id"`
	Goal        string         `json:"goal"`
	TargetHost  string         `json:"target_host"`
	Mode        string         `json:"mode"`
	DryRun      bool           `json:"dry_run"`
	Planner     string         `json:"planner"`
	Status      string         `json:"status"`
	StopReason  *string        `json:"stop_reason"`
	Budget      map[string]any `json:"budget"`
	Usage       map[string]any `json:"usage"`
	InitiatedBy string         `json:"initiated_by"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

type missionStepView struct {
	Seq        int        `json:"seq"`
	Action     string     `json:"action"`
	InjectID   *string    `json:"inject_id"`
	Rationale  string     `json:"rationale"`
	CampaignID *uuid.UUID `json:"campaign_id"`
	Outcome    *string    `json:"outcome"`
	CreatedAt  time.Time  `json:"created_at"`
}

func toMission(m *storage.Mission) missionView {
	b, u := m.Budget, m.Usage
	if b == nil {
		b = map[string]any{}
	}
	if u == nil {
		u = map[string]any{}
	}
	return missionView{ID: m.ID, Goal: m.Goal, TargetHost: m.TargetHost, Mode: m.Mode, DryRun: m.DryRun, Planner: m.Planner,
		Status: m.Status, StopReason: m.StopReason, Budget: b, Usage: u, InitiatedBy: m.InitiatedBy,
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

func (a *api) missionsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.listMissions)
	r.Get("/{id}", a.getMission)
	r.Get("/{id}/graph", a.missionGraph)
	// Autonomous chaining is more powerful than a single campaign: reviewers are read-only.
	w := r.With(server.RoleMiddleware(server.RoleOperator, server.RoleAdmin))
	w.Post("/", a.startMission)
	w.Delete("/{id}", a.abortMission)
	return r
}

func (a *api) listMissions(w http.ResponseWriter, r *http.Request) {
	ms, err := a.Missions.ListMissions(r.Context(), 50)
	if err != nil {
		fail(w, r, err)
		return
	}
	items := make([]missionView, 0, len(ms))
	for i := range ms {
		items = append(items, toMission(&ms[i]))
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *api) getMission(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	m, err := a.Missions.GetMission(r.Context(), id)
	if err != nil {
		fail(w, r, err)
		return
	}
	steps, err := a.Missions.ListMissionSteps(r.Context(), id)
	if err != nil {
		fail(w, r, err)
		return
	}
	sv := make([]missionStepView, 0, len(steps))
	for _, s := range steps {
		sv = append(sv, missionStepView{Seq: s.Seq, Action: s.Action, InjectID: s.InjectID, Rationale: s.Rationale,
			CampaignID: s.CampaignID, Outcome: s.Outcome, CreatedAt: s.CreatedAt})
	}
	ins, err := a.Missions.ListIntents(r.Context(), id)
	if err != nil {
		fail(w, r, err)
		return
	}
	iv := make([]intentView, 0, len(ins))
	for _, i := range ins {
		iv = append(iv, intentView{Seq: i.Seq, InjectID: i.InjectID, Status: i.Status, Outcome: i.Outcome,
			CampaignID: i.CampaignID, ClaimedBy: i.ClaimedBy, CreatedAt: i.CreatedAt, FinishedAt: i.FinishedAt})
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"mission": toMission(m), "steps": sv, "intents": iv})
}

type startMissionReq struct {
	Goal       string       `json:"goal"`
	TargetHost string       `json:"target_host"`
	Mode       string       `json:"mode"`
	DryRun     bool         `json:"dry_run"`
	Budget     agent.Budget `json:"budget"`
}

func (a *api) startMission(w http.ResponseWriter, r *http.Request) {
	var req startMissionReq
	if !server.DecodeJSON(w, r, &req) {
		return
	}
	m, err := a.MissionRunner.Start(r.Context(), agent.StartRequest{Goal: req.Goal, TargetHost: req.TargetHost,
		Mode: req.Mode, DryRun: req.DryRun, Budget: req.Budget, Actor: actor(principal(r))})
	switch {
	case errors.Is(err, agent.ErrInvalid):
		server.WriteError(w, http.StatusBadRequest, errText(err))
		return
	case errors.Is(err, agent.ErrBusy):
		server.WriteError(w, http.StatusConflict, "a mission is already running on this host (or too many missions are running)")
		return
	case err != nil:
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, map[string]any{"mission_id": m.ID, "status": m.Status})
}

func (a *api) abortMission(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	switch err := a.MissionRunner.Abort(r.Context(), id, actor(principal(r))); {
	case errors.Is(err, agent.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not found")
	case errors.Is(err, agent.ErrFinished):
		server.WriteError(w, http.StatusConflict, "mission already finished")
	case err != nil:
		fail(w, r, err)
	default:
		server.WriteJSON(w, http.StatusAccepted, map[string]any{"mission_id": id, "status": "aborting"})
	}
}

// errText returns the validation message of an agent.ErrInvalid (these are
// written by this codebase, safe to show, and contain no internal detail).
func errText(err error) string {
	msg := err.Error()
	const p = "agent: invalid mission request: "
	if i := strings.Index(msg, p); i >= 0 {
		return msg[i+len(p):]
	}
	return "invalid mission request"
}
