package handlers

import (
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var sigmaStatuses = map[string]bool{"draft": true, "pending_review": true, "approved": true, "promoted": true, "rejected": true}

func (a *api) sigmaRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.listSigma)
	r.Get("/{id}", a.getSigma)
	rev := server.RoleMiddleware(server.RoleReviewer)
	r.With(rev).Post("/{id}/approve", a.approveSigma)
	r.With(rev).Post("/{id}/reject", a.rejectSigma)
	r.With(server.RoleMiddleware()).Post("/{id}/promote", a.promoteSigma) // admin only (RoleMiddleware passes admin alone when no roles)
	return r
}

func (a *api) listSigma(w http.ResponseWriter, r *http.Request) {
	st := r.URL.Query().Get("status")
	if st != "" && !sigmaStatuses[st] {
		server.WriteError(w, http.StatusBadRequest, "invalid status")
		return
	}
	rules, err := a.Store.ListSigmaRules(r.Context(), st)
	if err != nil {
		fail(w, r, err)
		return
	}
	items := make([]sigmaView, 0, len(rules))
	for i := range rules {
		items = append(items, toSigma(&rules[i], false))
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *api) getSigma(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	rule, err := a.Store.GetSigmaRule(r.Context(), id)
	if err != nil {
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, toSigma(rule, true))
}

// review applies an atomic transition, then audits it. The audit entry is
// written after the state change; a failure to audit is surfaced as 500 even
// though the change is stored, so it is noticed and never silent.
func (a *api) review(w http.ResponseWriter, r *http.Request, from []string, to, action string, upd storage.SigmaRuleUpdate, payload map[string]any) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := a.Store.TransitionSigmaRuleStatus(r.Context(), id, from, to, upd); err != nil {
		fail(w, r, err)
		return
	}
	p := principal(r)
	if _, err := a.Audit.Log(r.Context(), "sigma_rule", id.String(), action, p.Username, payload); err != nil {
		fail(w, r, err)
		return
	}
	rule, err := a.Store.GetSigmaRule(r.Context(), id)
	if err != nil {
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, toSigma(rule, true))
}

func (a *api) approveSigma(w http.ResponseWriter, r *http.Request) {
	by := principal(r).Username
	a.review(w, r, []string{"draft", "pending_review"}, "approved", "sigma_approved", storage.SigmaRuleUpdate{ReviewedBy: &by}, map[string]any{})
}

type reasonReq struct {
	Reason string `json:"reason"`
}

func (a *api) rejectSigma(w http.ResponseWriter, r *http.Request) {
	var b reasonReq
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	reason := strings.TrimSpace(b.Reason)
	if reason == "" || utf8.RuneCountInString(reason) > 1000 {
		server.WriteError(w, http.StatusBadRequest, "a reason (max 1000 characters) is required")
		return
	}
	by := principal(r).Username
	a.review(w, r, []string{"draft", "pending_review", "approved"}, "rejected", "sigma_rejected",
		storage.SigmaRuleUpdate{ReviewedBy: &by}, map[string]any{"reason": reason})
}

type promoteReq struct {
	PRURL string `json:"pr_url"`
}

// promoteSigma marks an already-approved rule as promoted to the SIEM repo.
// CyclOps never deploys rules: a human opens the PR and records its URL here.
func (a *api) promoteSigma(w http.ResponseWriter, r *http.Request) {
	var b promoteReq
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	u, err := url.Parse(strings.TrimSpace(b.PRURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(b.PRURL) > 2000 {
		server.WriteError(w, http.StatusBadRequest, "pr_url must be an https URL")
		return
	}
	pr := u.String()
	by := principal(r).Username
	a.review(w, r, []string{"approved"}, "promoted", "sigma_promoted",
		storage.SigmaRuleUpdate{PromotedBy: &by, PRURL: &pr}, map[string]any{"pr_url": pr})
}
