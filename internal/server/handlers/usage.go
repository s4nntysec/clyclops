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

// LLMUsageReader exposes planner token/cost accounting (satisfied by *storage.Store).
type LLMUsageReader interface {
	SumLLMUsageSince(ctx context.Context, since time.Time) (storage.LLMUsageSummary, error)
	ListLLMUsage(ctx context.Context, limit int) ([]storage.LLMUsage, error)
}

// LessonReader exposes deterministic between-mission lessons (*storage.Store).
type LessonReader interface {
	ListLessons(ctx context.Context, host string, limit int) ([]storage.Lesson, error)
}

type usageItemView struct {
	ID        uuid.UUID  `json:"id"`
	MissionID *uuid.UUID `json:"mission_id"`
	Profile   string     `json:"profile"`
	Model     string     `json:"model"`
	TokensIn  int        `json:"tokens_in"`
	TokensOut int        `json:"tokens_out"`
	CostUSD   float64    `json:"cost_usd"`
	OK        bool       `json:"ok"`
	CreatedAt time.Time  `json:"created_at"`
}

func (a *api) llmRouter(u LLMUsageReader) http.Handler {
	r := chi.NewRouter()
	r.Get("/usage", func(w http.ResponseWriter, r *http.Request) {
		days, ok := intParam(w, r, "days", 1, 90)
		if !ok {
			return
		}
		limit, ok := intParam(w, r, "limit", 50, 500)
		if !ok {
			return
		}
		if days < 1 {
			days = 1
		}
		if limit < 1 {
			limit = 50
		}
		since := a.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
		sum, err := u.SumLLMUsageSince(r.Context(), since)
		if err != nil {
			fail(w, r, err)
			return
		}
		rows, err := u.ListLLMUsage(r.Context(), limit)
		if err != nil {
			fail(w, r, err)
			return
		}
		items := make([]usageItemView, 0, len(rows))
		for _, x := range rows {
			items = append(items, usageItemView{ID: x.ID, MissionID: x.MissionID, Profile: x.Profile, Model: x.Model,
				TokensIn: x.TokensIn, TokensOut: x.TokensOut, CostUSD: x.CostUSD, OK: x.OK, CreatedAt: x.CreatedAt})
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{
			"days": days, "since": since, "summary": map[string]any{
				"calls": sum.Calls, "tokens_in": sum.TokensIn, "tokens_out": sum.TokensOut,
				"tokens_total": sum.TokensIn + sum.TokensOut, "cost_usd": sum.CostUSD,
			},
			"items": items,
		})
	})
	return r
}

type lessonItemView struct {
	ID           uuid.UUID      `json:"id"`
	Host         string         `json:"host"`
	TechniqueID  string         `json:"technique_id"`
	InjectID     string         `json:"inject_id"`
	Kind         string         `json:"kind"`
	Text         string         `json:"text"`
	Confidence   int            `json:"confidence"`
	Observations int            `json:"observations"`
	SourceType   string         `json:"source_type"`
	SourceID     *uuid.UUID     `json:"source_id"`
	Evidence     map[string]any `json:"evidence"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

func (a *api) lessonsRouter(l LessonReader) http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if len(host) > 253 {
			server.WriteError(w, http.StatusBadRequest, "invalid host")
			return
		}
		limit, ok := intParam(w, r, "limit", 50, 200)
		if !ok {
			return
		}
		if limit < 1 {
			limit = 50
		}
		rows, err := l.ListLessons(r.Context(), host, limit)
		if err != nil {
			fail(w, r, err)
			return
		}
		items := make([]lessonItemView, 0, len(rows))
		for _, x := range rows {
			items = append(items, lessonItemView{ID: x.ID, Host: x.Host, TechniqueID: x.TechniqueID, InjectID: x.InjectID,
				Kind: x.Kind, Text: x.Text, Confidence: x.Confidence, Observations: x.Observations,
				SourceType: x.SourceType, SourceID: x.SourceID, Evidence: x.Evidence,
				CreatedAt: x.CreatedAt, UpdatedAt: x.UpdatedAt})
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	return r
}
