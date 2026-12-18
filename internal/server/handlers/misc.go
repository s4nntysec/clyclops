package handlers

import (
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/soow-sigma/cyclops/internal/planner"
	"github.com/soow-sigma/cyclops/internal/server"
)

// ---- scoreboard ----

func (a *api) scoreboardRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		days, ok := intParam(w, r, "days", 30, 3650)
		if !ok {
			return
		}
		s, err := a.Board.Summary(r.Context(), days)
		if err != nil {
			fail(w, r, err)
			return
		}
		server.WriteJSON(w, http.StatusOK, toSummary(s))
	})
	r.Get("/tactics", func(w http.ResponseWriter, r *http.Request) {
		days, ok := intParam(w, r, "days", 30, 3650)
		if !ok {
			return
		}
		ts, err := a.Board.Tactics(r.Context(), days)
		if err != nil {
			fail(w, r, err)
			return
		}
		items := make([]tacticView, 0, len(ts))
		for _, t := range ts {
			items = append(items, tacticView(t))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	r.Get("/trend", func(w http.ResponseWriter, r *http.Request) {
		days, ok := intParam(w, r, "days", 90, 3650)
		if !ok {
			return
		}
		q := r.URL.Query()
		pts, err := a.Board.Trend(r.Context(), q.Get("metric"), days, q.Get("granularity"))
		if err != nil {
			fail(w, r, err)
			return
		}
		items := make([]trendView, 0, len(pts))
		for _, p := range pts {
			items = append(items, trendView(p))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	return r
}

// ---- catalog ----

func (a *api) catalogRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		all := a.Catalog.All()
		items := make([]injectView, 0, len(all))
		for _, s := range all {
			items = append(items, toInject(s))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	if a.Contracts != nil {
		r.Get("/contracts", a.listContracts)
	}
	r.Get("/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, err := a.Catalog.Get(chi.URLParam(r, "id"))
		if err != nil {
			server.WriteError(w, http.StatusNotFound, "not found")
			return
		}
		server.WriteJSON(w, http.StatusOK, toInject(*s))
	})
	if a.CatalogStore != nil {
		r.With(server.RoleMiddleware(server.RoleOperator, server.RoleAdmin)).Post("/", a.createInject)
		r.With(server.RoleMiddleware(server.RoleReviewer, server.RoleAdmin)).Post("/{id}/approve", a.approveInject(true))
		r.With(server.RoleMiddleware(server.RoleReviewer, server.RoleAdmin)).Post("/{id}/revoke", a.approveInject(false))
		r.With(server.RoleMiddleware(server.RoleAdmin)).Delete("/{id}", a.deleteInject)
	}
	return r
}

// ---- audit ----

func (a *api) auditRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		limit, ok := intParam(w, r, "limit", 100, 1000)
		if !ok {
			return
		}
		if limit == 0 {
			limit = 100
		}
		q := r.URL.Query()
		es, err := a.Store.ListAuditEntries(r.Context(), q.Get("entity_type"), q.Get("entity_id"), limit)
		if err != nil {
			fail(w, r, err)
			return
		}
		items := make([]auditView, 0, len(es))
		for _, e := range es {
			items = append(items, toAudit(e))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	r.With(server.RoleMiddleware(server.RoleReviewer)).Post("/verify", func(w http.ResponseWriter, r *http.Request) {
		last, err := a.Store.GetLastAuditEntry(r.Context())
		if err != nil {
			fail(w, r, err)
			return
		}
		var to int64
		if last != nil {
			to = last.Seq
		}
		res, err := a.Audit.Verify(r.Context(), 1, to)
		if err != nil {
			fail(w, r, err)
			return
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"valid": res.Valid, "broken_at_seq": res.BrokenAtSeq, "entries_checked": res.EntriesChecked})
	})
	return r
}

// ---- planner ----

func (a *api) planRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		limit, ok := intParam(w, r, "limit", 10, 100)
		if !ok {
			return
		}
		sug, err := a.Planner.Plan(r.Context(), limit)
		if err != nil {
			fail(w, r, err)
			return
		}
		type view struct {
			InjectID    string `json:"inject_id"`
			TechniqueID string `json:"technique_id"`
			Tactic      string `json:"tactic"`
			BlastRadius string `json:"blast_radius"`
			Source      string `json:"source"`
			Score       int    `json:"score"`
			Reason      string `json:"reason"`
			QueueItemID string `json:"queue_item_id,omitempty"`
		}
		items := make([]view, 0, len(sug))
		for _, s := range sug {
			items = append(items, view(s))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	r.Get("/gaps", func(w http.ResponseWriter, r *http.Request) {
		gs, err := a.Planner.Gaps(r.Context())
		if err != nil {
			fail(w, r, err)
			return
		}
		type view struct {
			TechniqueID   string     `json:"technique_id"`
			TechniqueName string     `json:"technique_name"`
			Tactic        string     `json:"tactic"`
			Reason        string     `json:"reason"`
			LastTested    *time.Time `json:"last_tested"`
		}
		items := make([]view, 0, len(gs))
		for _, g := range gs {
			items = append(items, view(g))
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
	r.Post("/enqueue", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			InjectID string `json:"inject_id"`
			Priority int    `json:"priority"`
			Reason   string `json:"reason"`
		}
		if !server.DecodeJSON(w, r, &b) {
			return
		}
		if b.Priority < 0 || b.Priority > 10 || strings.TrimSpace(b.Reason) == "" || utf8.RuneCountInString(b.Reason) > 1000 || len(b.InjectID) > 128 {
			server.WriteError(w, http.StatusBadRequest, "priority must be 1..10 and reason (max 1000 characters) is required")
			return
		}
		item, err := a.Planner.Enqueue(r.Context(), planner.EnqueueRequest{InjectID: b.InjectID, Priority: b.Priority,
			Reason: b.Reason, RequestedBy: principal(r).Username})
		if err != nil {
			if item == nil {
				fail(w, r, err)
				return
			}
			// item stored but its audit entry failed: surface it, do not hide.
			fail(w, r, err)
			return
		}
		server.WriteJSON(w, http.StatusCreated, map[string]any{"id": item.ID, "inject_id": item.InjectID, "priority": item.Priority, "status": item.Status})
	})
	return r
}

// ---- scope (any authenticated user) ----

// scopeRouter exposes the canary allow-list (read-only) so the UI can offer
// only valid targets. The server still enforces scope on every submit.
func (a *api) scopeRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		server.WriteJSON(w, http.StatusOK, map[string]any{
			"canary_hosts": nonNil(a.Config.Scope.CanaryHosts), "canary_users": nonNil(a.Config.Scope.CanaryUsers)})
	})
	return r
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- settings (admin) ----

func (a *api) settingsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		c := a.Config
		server.WriteJSON(w, http.StatusOK, map[string]any{
			"scope":     map[string]any{"canary_hosts": c.Scope.CanaryHosts, "canary_users": c.Scope.CanaryUsers, "max_events_per_campaign": c.Scope.MaxEventsPerCampaign},
			"openaev":   map[string]any{"base_url": c.OpenAEV.BaseURL, "timeout_seconds": c.OpenAEV.TimeoutSeconds, "max_retries": c.OpenAEV.MaxRetries, "api_key_configured": c.OpenAEV.APIKey != ""},
			"siem":      map[string]any{"base_url": c.SIEM.BaseURL, "username": c.SIEM.Username, "timeout_seconds": c.SIEM.TimeoutSeconds, "rate_limit_rps": c.SIEM.RateLimitRPS, "password_configured": c.SIEM.Password != ""},
			"server":    map[string]any{"port": c.Server.Port, "session_ttl_hours": c.Server.SessionTTLHours},
			"read_only": true,
		})
	})
	// Scope, secrets and approval policy are the safety barriers; changing them
	// from the web UI would let a stolen session widen what CyclOps may touch.
	// They are changed in the deployment configuration and need a restart.
	r.Put("/", func(w http.ResponseWriter, r *http.Request) {
		server.WriteError(w, http.StatusNotImplemented, "settings are read-only; change the deployment configuration and restart")
	})
	r.Get("/healthcheck", func(w http.ResponseWriter, r *http.Request) {
		type res struct {
			OK    bool   `json:"ok"`
			Error string `json:"error,omitempty"`
		}
		out := map[string]res{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for name, chk := range a.Health {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := contextTimeout(r, 10*time.Second)
				defer cancel()
				err := chk(ctx)
				v := res{OK: err == nil}
				if err != nil {
					v.Error = "check failed" // detail goes to logs, never to the client
					logHealth(name, err)
				}
				mu.Lock()
				out[name] = v
				mu.Unlock()
			}()
		}
		wg.Wait()
		server.WriteJSON(w, http.StatusOK, out)
	})
	return r
}
