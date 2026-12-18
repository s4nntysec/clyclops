package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var storageNotFound = storage.ErrNotFound

var (
	techniqueRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	statusSet   = map[string]bool{"planned": true, "running": true, "completed": true, "aborted": true, "error": true}
)

func (a *api) campaignsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.listCampaigns)
	r.Post("/", a.createCampaign)
	r.Get("/{id}", a.getCampaign)
	r.Delete("/{id}", a.abortCampaign)
	r.Get("/{id}/stream", a.stream)
	return r
}

func (a *api) listCampaigns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status, tech := q.Get("status"), q.Get("technique_id")
	if status != "" && !statusSet[status] {
		server.WriteError(w, http.StatusBadRequest, "invalid status")
		return
	}
	if tech != "" && !techniqueRE.MatchString(tech) {
		server.WriteError(w, http.StatusBadRequest, "invalid technique_id")
		return
	}
	limit, ok := intParam(w, r, "limit", 20, 200)
	if !ok {
		return
	}
	if limit == 0 {
		limit = 20
	}
	offset, ok := intParam(w, r, "offset", 0, 1_000_000)
	if !ok {
		return
	}
	cs, total, err := a.Store.ListCampaigns(r.Context(), status, tech, limit, offset)
	if err != nil {
		fail(w, r, err)
		return
	}
	items := make([]campaignView, 0, len(cs))
	for i := range cs {
		items = append(items, toCampaign(&cs[i]))
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}

type createCampaignReq struct {
	InjectID    string     `json:"inject_id"`
	TargetHost  string     `json:"target_host"`
	TargetUser  *string    `json:"target_user"`
	Mode        string     `json:"mode"`
	DryRun      bool       `json:"dry_run"`
	QueueItemID *uuid.UUID `json:"queue_item_id"`
}

func (a *api) createCampaign(w http.ResponseWriter, r *http.Request) {
	var req createCampaignReq
	if !server.DecodeJSON(w, r, &req) {
		return
	}
	if len(req.InjectID) > 128 || len(req.TargetHost) > 253 || (req.TargetUser != nil && len(*req.TargetUser) > 128) {
		server.WriteError(w, http.StatusBadRequest, "field too long")
		return
	}
	res, err := a.Orch.Submit(r.Context(), orchestrator.SubmitRequest{InjectID: req.InjectID, TargetHost: req.TargetHost,
		TargetUser: req.TargetUser, Mode: req.Mode, DryRun: req.DryRun, Actor: actor(principal(r)), QueueItemID: req.QueueItemID})
	if err != nil {
		fail(w, r, err)
		return
	}
	out := map[string]any{"campaign_id": res.Campaign.ID, "status": res.Campaign.Status, "approval_required": res.ApprovalRequired}
	status := http.StatusCreated
	if res.ApprovalRequired {
		status = http.StatusAccepted
		out["approval_id"] = res.ApprovalID
	}
	server.WriteJSON(w, status, out)
}

func (a *api) getCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	d, err := a.campaignDetail(r, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, d)
}

func (a *api) campaignDetail(r *http.Request, id uuid.UUID) (map[string]any, error) {
	ctx := r.Context()
	c, err := a.Store.GetCampaign(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"campaign": toCampaign(c), "verdict": (*verdictView)(nil), "gaps": []gapView{},
		"sigma_rules": []sigmaView{}, "approval": (*approvalView)(nil)}
	v, err := a.Store.GetVerdictByCampaign(ctx, id)
	switch {
	case err == nil:
		out["verdict"] = toVerdict(v)
	case !isNotFound(err):
		return nil, err
	}
	gaps, err := a.Store.ListGapsByCampaign(ctx, id)
	if err != nil {
		return nil, err
	}
	gv, rules, seen := make([]gapView, 0, len(gaps)), []sigmaView{}, map[uuid.UUID]bool{}
	for _, g := range gaps {
		gv = append(gv, toGap(g))
		if g.SigmaRuleID != nil && !seen[*g.SigmaRuleID] {
			seen[*g.SigmaRuleID] = true
			if sr, err := a.Store.GetSigmaRule(ctx, *g.SigmaRuleID); err == nil {
				rules = append(rules, toSigma(sr, false))
			} else if !isNotFound(err) {
				return nil, err
			}
		}
	}
	out["gaps"], out["sigma_rules"] = gv, rules
	ap, err := a.Store.LatestApprovalForEntity(ctx, "campaign", id)
	switch {
	case err == nil:
		out["approval"] = toApproval(ap)
	case !isNotFound(err):
		return nil, err
	}
	return out, nil
}

func (a *api) abortCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := a.Orch.Abort(r.Context(), id, actor(principal(r))); err != nil {
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"campaign_id": id, "status": orchestrator.StatusAborted})
}

// stream delegates to the SSE broker after checking the campaign exists, so
// clients cannot open listeners on arbitrary ids.
func (a *api) stream(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if _, err := a.Store.GetCampaign(r.Context(), id); err != nil {
		fail(w, r, err)
		return
	}
	a.Stream.ServeHTTP(w, r)
}

// Snapshot returns the broker snapshot function: the campaign's current state
// as events, so a client that connects late (or reconnects) is consistent.
func Snapshot(st Store) func(ctx context.Context, campaignID string) ([]server.Event, bool, error) {
	return func(ctx context.Context, campaignID string) ([]server.Event, bool, error) {
		id, err := uuid.Parse(campaignID)
		if err != nil {
			return nil, false, err
		}
		c, err := st.GetCampaign(ctx, id)
		if err != nil {
			return nil, false, fmt.Errorf("handlers.Snapshot: %w", err)
		}
		data := map[string]any{"status": c.Status}
		if c.T0 != nil {
			data["t0"] = c.T0
		}
		if c.Verdict != nil {
			data["verdict"] = *c.Verdict
		}
		if c.MTTDSeconds != nil {
			data["mttd_seconds"] = *c.MTTDSeconds
		}
		evs := []server.Event{{Type: "status", Data: data}}
		gaps, err := st.ListGapsByCampaign(ctx, id)
		if err != nil {
			return nil, false, fmt.Errorf("handlers.Snapshot: %w", err)
		}
		for _, g := range gaps {
			evs = append(evs, server.Event{Type: "gap", Data: map[string]any{"gap_type": g.GapType, "technique_id": g.TechniqueID}})
			if g.SigmaRuleID != nil {
				if sr, err := st.GetSigmaRule(ctx, *g.SigmaRuleID); err == nil {
					evs = append(evs, server.Event{Type: "sigma", Data: map[string]any{"sigma_rule_id": sr.ID, "title": sr.Title, "status": sr.Status}})
				}
			}
		}
		terminal := c.Status == orchestrator.StatusCompleted || c.Status == orchestrator.StatusAborted || c.Status == orchestrator.StatusError
		return evs, terminal, nil
	}
}

func isNotFound(err error) bool { return errors.Is(err, storageNotFound) }
