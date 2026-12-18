package handlers

import (
	"log"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/server"
)

func (a *api) approvalsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.listApprovals)
	r.With(server.RoleMiddleware(server.RoleReviewer)).Post("/{id}/approve", a.decide(true))
	r.With(server.RoleMiddleware(server.RoleReviewer)).Post("/{id}/reject", a.decide(false))
	return r
}

func (a *api) listApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := a.Gate.ListPending(r.Context())
	if err != nil {
		fail(w, r, err)
		return
	}
	items := make([]*approvalView, 0, len(list))
	for i := range list {
		items = append(items, toApproval(&list[i]))
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type decisionReq struct {
	Reason string `json:"reason"`
}

// decide records a human decision (the approval package enforces role,
// no-self-approval, expiry and finality) and then tells the orchestrator,
// which starts the campaign (approve) or aborts it (reject).
func (a *api) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var body decisionReq
		if !emptyBodyOK(w, r, &body) {
			return
		}
		p := principal(r)
		got, err := a.Gate.Decide(r.Context(), id, approval.Actor{Username: p.Username, Role: p.Role}, approve, body.Reason)
		if err != nil {
			fail(w, r, err)
			return
		}
		out := map[string]any{"approval": toApproval(got)}
		if err := a.Orch.HandleDecision(r.Context(), got); err != nil {
			// The decision is durable; only the follow-up failed. Say so without internals.
			log.Printf("handlers: approval %s decided but orchestrator follow-up failed: %v", got.ID, err)
			out["warning"] = "decision recorded, but the campaign could not be updated; check its status"
		}
		server.WriteJSON(w, http.StatusOK, out)
	}
}
