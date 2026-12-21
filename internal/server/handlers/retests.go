package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// RetestStore is the retest persistence surface the API needs (*storage.Store).
type RetestStore interface {
	ListRetests(ctx context.Context, limit int) ([]storage.Retest, error)
	RetestMetrics(ctx context.Context) (*storage.RetestMetrics, error)
	RetestNow(ctx context.Context, id uuid.UUID) error
}

type retestView struct {
	ID         uuid.UUID  `json:"id"`
	SigmaRule  uuid.UUID  `json:"sigma_rule_id"`
	GapID      uuid.UUID  `json:"gap_id"`
	InjectID   string     `json:"inject_id"`
	Technique  string     `json:"technique_id"`
	Host       string     `json:"target_host"`
	Status     string     `json:"status"`
	LastResult *string    `json:"last_result"`
	Attempts   int        `json:"attempts"`
	NotBefore  time.Time  `json:"not_before"`
	CampaignID *uuid.UUID `json:"campaign_id"`
	Baseline   uuid.UUID  `json:"baseline_campaign_id"`
	Note       string     `json:"note"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

type retestMetricsView struct {
	Pending            int      `json:"pending"`
	Running            int      `json:"running"`
	Fixed              int      `json:"fixed"`
	StillGap           int      `json:"still_gap"`
	Inconclusive       int      `json:"inconclusive"`
	MeanSecondsToClose *float64 `json:"mean_seconds_to_close"`
	Regressions        int      `json:"regressions"`
}

func (a *api) retestsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.listRetests)
	// "Retest now" tells CyclOps the rule is already deployed. The run still goes
	// through scope, catalog and approval; reviewers stay read-only.
	r.With(server.RoleMiddleware(server.RoleOperator, server.RoleAdmin)).Post("/{id}/start", a.startRetest)
	return r
}

func (a *api) listRetests(w http.ResponseWriter, r *http.Request) {
	ts, err := a.Retests.ListRetests(r.Context(), 100)
	if err != nil {
		fail(w, r, err)
		return
	}
	m, err := a.Retests.RetestMetrics(r.Context())
	if err != nil {
		fail(w, r, err)
		return
	}
	items := make([]retestView, 0, len(ts))
	for _, t := range ts {
		items = append(items, retestView{ID: t.ID, SigmaRule: t.SigmaRuleID, GapID: t.GapID, InjectID: t.InjectID, Technique: t.TechniqueID,
			Host: t.TargetHost, Status: t.Status, LastResult: t.LastResult, Attempts: t.Attempts, NotBefore: t.NotBefore,
			CampaignID: t.CampaignID, Baseline: t.BaselineCampaignID, Note: t.Note, CreatedAt: t.CreatedAt, FinishedAt: t.FinishedAt})
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "metrics": retestMetricsView{
		Pending: m.Pending, Running: m.Running, Fixed: m.Fixed, StillGap: m.StillGap, Inconclusive: m.Inconclusive,
		MeanSecondsToClose: m.MeanSecondsToClose, Regressions: m.Regressions}})
}

func (a *api) startRetest(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := a.Retests.RetestNow(r.Context(), id); err != nil {
		fail(w, r, err)
		return
	}
	if _, err := a.Audit.Log(r.Context(), "retest", id.String(), "retest_requested_now", principal(r).Username, nil); err != nil {
		server.WriteError(w, http.StatusInternalServerError, "retest updated but the audit entry failed")
		return
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "pending", "due": "now"})
}
