// Package handlers implements the REST API (/api/v1) on top of the server
// package. Handlers contain no business rules: they authenticate the caller
// (via server.PrincipalFrom), validate input, call the owning package and map
// its sentinel errors to HTTP statuses. Error responses never echo internal
// error text; unexpected errors are logged and answered with a generic 500.
//
// Every handler takes the acting identity from the session, never from the
// request body, so a client cannot act (or approve) on behalf of someone else.
package handlers

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/planner"
	"github.com/soow-sigma/cyclops/internal/scoreboard"
	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Orch is the orchestrator surface the API needs.
type Orch interface {
	Submit(ctx context.Context, req orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error)
	Abort(ctx context.Context, id uuid.UUID, actor orchestrator.Actor) error
	HandleDecision(ctx context.Context, a *storage.Approval) error
}

// Gate is the approval surface the API needs.
type Gate interface {
	ListPending(ctx context.Context) ([]storage.Approval, error)
	Decide(ctx context.Context, id uuid.UUID, decider approval.Actor, approve bool, reason string) (*storage.Approval, error)
}

// Store is the persistence the API reads and the sigma review it writes.
type Store interface {
	GetCampaign(ctx context.Context, id uuid.UUID) (*storage.Campaign, error)
	ListCampaigns(ctx context.Context, status, techniqueID string, limit, offset int) ([]storage.Campaign, int, error)
	GetVerdictByCampaign(ctx context.Context, id uuid.UUID) (*storage.Verdict, error)
	ListGapsByCampaign(ctx context.Context, id uuid.UUID) ([]storage.Gap, error)
	LatestApprovalForEntity(ctx context.Context, entityType string, id uuid.UUID) (*storage.Approval, error)
	GetSigmaRule(ctx context.Context, id uuid.UUID) (*storage.SigmaRule, error)
	ListSigmaRules(ctx context.Context, status string) ([]storage.SigmaRule, error)
	TransitionSigmaRuleStatus(ctx context.Context, id uuid.UUID, from []string, to string, upd storage.SigmaRuleUpdate) error
	ListAuditEntries(ctx context.Context, entityType, entityID string, limit int) ([]auditlog.Entry, error)
	GetLastAuditEntry(ctx context.Context) (*auditlog.Entry, error)
}

// Auditor records audit entries and verifies the chain (*auditlog.Logger).
type Auditor interface {
	Log(ctx context.Context, entityType, entityID, action, actor string, payload map[string]any) (*auditlog.Entry, error)
	Verify(ctx context.Context, fromSeq, toSeq int64) (*auditlog.ChainResult, error)
}

// Board is the scoreboard surface.
type Board interface {
	Summary(ctx context.Context, days int) (*scoreboard.Summary, error)
	Tactics(ctx context.Context, days int) ([]scoreboard.TacticCoverage, error)
	Trend(ctx context.Context, metric string, days int, granularity string) ([]scoreboard.TrendPoint, error)
}

// Plan is the planner surface.
type Plan interface {
	Plan(ctx context.Context, limit int) ([]planner.Suggestion, error)
	Gaps(ctx context.Context) ([]planner.CoverageGap, error)
	Enqueue(ctx context.Context, req planner.EnqueueRequest) (*storage.PlanItem, error)
}

// HealthCheck probes one dependency. It must not return secrets in its error.
type HealthCheck func(ctx context.Context) error

// Deps wires the API.
type Deps struct {
	Orch    Orch
	Gate    Gate
	Store   Store
	Audit   Auditor
	Board   Board
	Planner Plan
	Catalog *catalog.Catalog
	// Missions (optional): autonomous missions API, mounted only when both are set.
	// CatalogStore (optional) enables creating/approving custom injects.
	CatalogStore CatalogStore
	// Contracts (optional) lets users browse and verify ThreatOps contracts.
	Contracts     Contracts
	Missions      MissionStore
	MissionRunner MissionRunner
	// Coverage (optional): the detection-coverage frontier API.
	Coverage CoverageReader
	// Retests (optional): the gap retest loop API.
	Retests RetestStore
	// LLMUsage and Lessons (optional) expose planner spend and learned facts.
	LLMUsage LLMUsageReader
	Lessons  LessonReader
	Config   *config.Config
	// Stream serves the SSE feed of a campaign ({id} URL param); pass the server's Broker.
	Stream http.Handler
	// Health maps a dependency name (database, openaev, siem) to its probe.
	Health map[string]HealthCheck
	Now    func() time.Time
}

// Register mounts every API area on s.
func Register(s *server.Server, d Deps) {
	if d.Now == nil {
		d.Now = time.Now
	}
	a := &api{Deps: d}
	s.MountAPI("/campaigns", a.campaignsRouter())
	if d.Missions != nil && d.MissionRunner != nil {
		s.MountAPI("/missions", a.missionsRouter())
	}
	if d.Coverage != nil {
		s.MountAPI("/coverage", a.coverageRouter())
	}
	if d.Retests != nil {
		s.MountAPI("/retests", a.retestsRouter())
	}
	if d.LLMUsage != nil {
		s.MountAPI("/llm", a.llmRouter(d.LLMUsage))
	}
	if d.Lessons != nil {
		s.MountAPI("/lessons", a.lessonsRouter(d.Lessons))
	}
	s.MountAPI("/report", a.reportRouter())
	s.MountAPI("/approvals", a.approvalsRouter())
	s.MountAPI("/sigma", a.sigmaRouter())
	s.MountAPI("/scoreboard", a.scoreboardRouter())
	s.MountAPI("/catalog", a.catalogRouter())
	s.MountAPI("/audit", a.auditRouter())
	s.MountAPI("/plan", a.planRouter())
	s.MountAPI("/scope", a.scopeRouter())
	s.MountAPI("/settings", a.settingsRouter(), server.RoleAdmin)
}

type api struct{ Deps }

// ---- helpers ----

func principal(r *http.Request) server.Principal {
	p, _ := server.PrincipalFrom(r.Context())
	return p
}

func parseID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		server.WriteError(w, http.StatusBadRequest, "invalid id")
		return uuid.Nil, false
	}
	return id, true
}

// intParam parses an optional non-negative integer query parameter.
func intParam(w http.ResponseWriter, r *http.Request, name string, def, max int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > max {
		server.WriteError(w, http.StatusBadRequest, "invalid "+name)
		return 0, false
	}
	return n, true
}

// fail maps known errors to statuses and hides everything else.
func fail(w http.ResponseWriter, r *http.Request, err error) {
	type rule struct {
		err    error
		status int
		msg    string
	}
	for _, x := range []rule{
		{storage.ErrNotFound, http.StatusNotFound, "not found"},
		{orchestrator.ErrOutOfScope, http.StatusForbidden, "target is outside the approved canary scope"},
		{orchestrator.ErrUnknownInject, http.StatusNotFound, "unknown inject"},
		{orchestrator.ErrNotApproved, http.StatusUnprocessableEntity, "inject is not approved in the catalog"},
		{orchestrator.ErrInvalidMode, http.StatusBadRequest, "mode must be measure or execute"},
		{governor.ErrRateLimited, http.StatusTooManyRequests, "SOC noise limit reached for this hour; try again later"},
		{governor.ErrOutsideWindow, http.StatusConflict, "outside the agreed execution window"},
		{orchestrator.ErrHostBusy, http.StatusConflict, "another campaign is already running on this host"},
		{orchestrator.ErrNotAbortable, http.StatusConflict, "campaign already finished"},
		{orchestrator.ErrNotPlanned, http.StatusConflict, "campaign is not planned"},
		{approval.ErrForbidden, http.StatusForbidden, "your role may not decide approvals"},
		{approval.ErrSelfApproval, http.StatusForbidden, "you cannot decide your own request"},
		{approval.ErrReasonRequired, http.StatusBadRequest, "a reason is required to reject"},
		{approval.ErrExpired, http.StatusGone, "approval request expired"},
		{approval.ErrNotPending, http.StatusConflict, "already decided"},
		{storage.ErrNotPending, http.StatusConflict, "item is not in a state that allows this action"},
		{planner.ErrUnknownInject, http.StatusNotFound, "unknown inject"},
		{planner.ErrNotApproved, http.StatusUnprocessableEntity, "inject is not approved in the catalog"},
		{planner.ErrAlreadyQueued, http.StatusConflict, "inject already queued"},
		{scoreboard.ErrInvalid, http.StatusBadRequest, "invalid parameter"},
	} {
		if errors.Is(err, x.err) {
			server.WriteError(w, x.status, x.msg)
			return
		}
	}
	log.Printf("handlers: %s %s: %v", r.Method, r.URL.Path, err)
	server.WriteError(w, http.StatusInternalServerError, "internal error")
}

// emptyBodyOK decodes a JSON body when one is present; absent bodies are fine.
func emptyBodyOK(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return server.DecodeJSON(w, r, dst)
}

func actor(p server.Principal) orchestrator.Actor {
	return orchestrator.Actor{Username: p.Username, Role: p.Role}
}

func contextTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

func logHealth(name string, err error) { log.Printf("handlers: healthcheck %s failed: %v", name, err) }
