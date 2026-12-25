package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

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

const secret = "0123456789abcdef0123456789abcdef-secret"

// ---- fakes ----

type users struct{ m map[string]*storage.User }

func (u users) GetUserByUsername(_ context.Context, n string) (*storage.User, error) {
	if x, ok := u.m[n]; ok {
		return x, nil
	}
	return nil, storage.ErrNotFound
}
func (users) InsertUser(context.Context, *storage.User) error                 { return nil }
func (users) UpdateUserPasswordHash(context.Context, uuid.UUID, string) error { return nil }
func (users) CountUsers(context.Context) (int, error)                         { return 3, nil }

type fakeOrch struct {
	submit   func(orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error)
	abortErr error
	hdErr    error
	got      orchestrator.SubmitRequest
	abortBy  string
	decided  []*storage.Approval
}

func (f *fakeOrch) Submit(_ context.Context, r orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
	f.got = r
	return f.submit(r)
}
func (f *fakeOrch) Abort(_ context.Context, _ uuid.UUID, a orchestrator.Actor) error {
	f.abortBy = a.Username
	return f.abortErr
}
func (f *fakeOrch) HandleDecision(_ context.Context, a *storage.Approval) error {
	f.decided = append(f.decided, a)
	return f.hdErr
}

type fakeGate struct {
	pending []storage.Approval
	err     error
	approve bool
	reason  string
	by      approval.Actor
}

func (f *fakeGate) ListPending(context.Context) ([]storage.Approval, error) { return f.pending, f.err }
func (f *fakeGate) Decide(_ context.Context, id uuid.UUID, by approval.Actor, ok bool, reason string) (*storage.Approval, error) {
	f.by, f.approve, f.reason = by, ok, reason
	if f.err != nil {
		return nil, f.err
	}
	st := "rejected"
	if ok {
		st = "approved"
	}
	return &storage.Approval{ID: id, EntityType: "campaign", EntityID: uuid.New(), Status: st, RequestedBy: "op"}, nil
}

type fakeStore struct {
	mu      sync.Mutex
	camps   map[uuid.UUID]*storage.Campaign
	verdict *storage.Verdict
	gaps    []storage.Gap
	rules   map[uuid.UUID]*storage.SigmaRule
	appr    *storage.Approval
	audit   []auditlog.Entry
	last    *auditlog.Entry
	err     error
	trFrom  []string
	trTo    string
	trUpd   storage.SigmaRuleUpdate
}

func (f *fakeStore) GetCampaign(_ context.Context, id uuid.UUID) (*storage.Campaign, error) {
	if f.err != nil {
		return nil, f.err
	}
	if c, ok := f.camps[id]; ok {
		return c, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) ListCampaigns(_ context.Context, status, tech string, limit, offset int) ([]storage.Campaign, int, error) {
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []storage.Campaign
	for _, c := range f.camps {
		out = append(out, *c)
	}
	return out, 42, nil
}
func (f *fakeStore) GetVerdictByCampaign(context.Context, uuid.UUID) (*storage.Verdict, error) {
	if f.verdict == nil {
		return nil, storage.ErrNotFound
	}
	return f.verdict, nil
}
func (f *fakeStore) ListGapsByCampaign(context.Context, uuid.UUID) ([]storage.Gap, error) {
	return f.gaps, nil
}
func (f *fakeStore) LatestApprovalForEntity(context.Context, string, uuid.UUID) (*storage.Approval, error) {
	if f.appr == nil {
		return nil, storage.ErrNotFound
	}
	return f.appr, nil
}
func (f *fakeStore) GetSigmaRule(_ context.Context, id uuid.UUID) (*storage.SigmaRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.rules[id]; ok {
		cp := *r
		return &cp, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) ListSigmaRules(_ context.Context, status string) ([]storage.SigmaRule, error) {
	var out []storage.SigmaRule
	for _, r := range f.rules {
		if status == "" || r.Status == status {
			out = append(out, *r)
		}
	}
	return out, f.err
}
func (f *fakeStore) TransitionSigmaRuleStatus(_ context.Context, id uuid.UUID, from []string, to string, upd storage.SigmaRuleUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trFrom, f.trTo, f.trUpd = from, to, upd
	r, ok := f.rules[id]
	if !ok {
		return storage.ErrNotFound
	}
	for _, s := range from {
		if r.Status == s {
			r.Status = to
			if upd.PRURL != nil {
				r.PRURL = upd.PRURL
			}
			if upd.ReviewedBy != nil {
				r.ReviewedBy = upd.ReviewedBy
			}
			return nil
		}
	}
	return storage.ErrNotPending
}
func (f *fakeStore) ListAuditEntries(context.Context, string, string, int) ([]auditlog.Entry, error) {
	return f.audit, f.err
}
func (f *fakeStore) GetLastAuditEntry(context.Context) (*auditlog.Entry, error) { return f.last, f.err }

type fakeAudit struct {
	mu      sync.Mutex
	entries []string
	err     error
	verr    error
	res     *auditlog.ChainResult
	to      int64
}

func (f *fakeAudit) Log(_ context.Context, et, id, action, actor string, p map[string]any) (*auditlog.Entry, error) {
	f.mu.Lock()
	f.entries = append(f.entries, et+":"+action+":"+actor)
	f.mu.Unlock()
	return &auditlog.Entry{}, f.err
}
func (f *fakeAudit) Verify(_ context.Context, from, to int64) (*auditlog.ChainResult, error) {
	f.to = to
	return f.res, f.verr
}

type fakeBoard struct{ sum *scoreboard.Summary }

func (f fakeBoard) Summary(_ context.Context, days int) (*scoreboard.Summary, error) {
	if days == 999 {
		return nil, scoreboard.ErrInvalid
	}
	return f.sum, nil
}
func (fakeBoard) Tactics(context.Context, int) ([]scoreboard.TacticCoverage, error) {
	r := 0.5
	return []scoreboard.TacticCoverage{{Tactic: "execution", TechniquesTotal: 2, DetectionRate: &r}}, nil
}
func (fakeBoard) Trend(_ context.Context, metric string, days int, g string) ([]scoreboard.TrendPoint, error) {
	if metric == "bogus" {
		return nil, scoreboard.ErrInvalid
	}
	return []scoreboard.TrendPoint{{Start: time.Unix(0, 0).UTC(), Value: nil, Samples: 0}}, nil
}

type fakePlan struct {
	enqErr error
	got    planner.EnqueueRequest
}

func (f *fakePlan) Plan(context.Context, int) ([]planner.Suggestion, error) {
	return []planner.Suggestion{{InjectID: "i", Score: 5}}, nil
}
func (f *fakePlan) Gaps(context.Context) ([]planner.CoverageGap, error) {
	return []planner.CoverageGap{{TechniqueID: "T1059"}}, nil
}
func (f *fakePlan) Enqueue(_ context.Context, r planner.EnqueueRequest) (*storage.PlanItem, error) {
	f.got = r
	if f.enqErr != nil {
		return nil, f.enqErr
	}
	return &storage.PlanItem{ID: uuid.New(), InjectID: r.InjectID, Priority: 5, Status: "pending"}, nil
}

// ---- rig ----

type rig struct {
	h       http.Handler
	orch    *fakeOrch
	gate    *fakeGate
	st      *fakeStore
	au      *fakeAudit
	plan    *fakePlan
	cfg     *config.Config
	toks    map[string]string
	srv     *server.Server
	camp    *storage.Campaign
	rule    *storage.SigmaRule
	miss    *fakeMissions
	cat     *catalog.Catalog
	cs      *fakeCatStore
	ct      *fakeContracts
	rt      *fakeRetests
	usage   *fakeUsage
	lessons *fakeLessons
}

func newRig(t *testing.T) *rig {
	t.Helper()
	cat, err := catalog.Load("../../../catalog/injects.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Server:  config.ServerConfig{JWTSecret: secret, SessionTTLHours: 1, Port: 8080},
		Scope:   config.ScopeConfig{CanaryHosts: []string{"canary-01"}, CanaryUsers: []string{"synthetic-01"}, MaxEventsPerCampaign: 500},
		OpenAEV: config.OpenAEVConfig{BaseURL: "https://openaev.example", APIKey: "SUPER-SECRET-OAEV"},
		SIEM:    config.SIEMConfig{BaseURL: "https://siem.example", Username: "svc", Password: "SUPER-SECRET-SIEM"},
		DB:      config.DBConfig{URL: "postgres://u:DBPASSWORD@h/db"},
	}
	us := users{m: map[string]*storage.User{}}
	for _, n := range []string{"op", "rev", "adm"} {
		h, _ := bcrypt.GenerateFromPassword([]byte("pw-"+n), bcrypt.MinCost)
		role := map[string]string{"op": server.RoleOperator, "rev": server.RoleReviewer, "adm": server.RoleAdmin}[n]
		us.m[n] = &storage.User{ID: uuid.New(), Username: n, PasswordHash: string(h), Role: role}
	}
	srv, err := server.New(server.Options{Config: cfg, Users: us, BcryptCost: bcrypt.MinCost})
	if err != nil {
		t.Fatal(err)
	}
	camp := &storage.Campaign{ID: uuid.New(), TechniqueID: "T1059.001", InjectID: "psh", TargetHost: "canary-01", Status: "completed",
		Mode: "execute", InitiatedBy: "op", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	rule := &storage.SigmaRule{ID: uuid.New(), TechniqueID: "T1059.001", Title: "R", Status: "draft", SigmaYAML: "title: R", GeneratedBy: "cyclops"}
	rg := &rig{orch: &fakeOrch{}, gate: &fakeGate{}, au: &fakeAudit{res: &auditlog.ChainResult{Valid: true, EntriesChecked: 7}},
		plan: &fakePlan{}, cfg: cfg, toks: map[string]string{}, srv: srv, camp: camp, rule: rule}
	rg.cat = cat
	rg.miss = newFakeMissions()
	rg.rt = &fakeRetests{}
	rg.cs, rg.ct = &fakeCatStore{}, &fakeContracts{known: map[string]bool{"6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95": true}}
	rg.st = &fakeStore{camps: map[uuid.UUID]*storage.Campaign{camp.ID: camp}, rules: map[uuid.UUID]*storage.SigmaRule{rule.ID: rule}}
	rg.usage, rg.lessons = &fakeUsage{}, &fakeLessons{}
	rg.orch.submit = func(r orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
		return &orchestrator.SubmitResult{Campaign: &storage.Campaign{ID: uuid.New(), Status: "planned"}}, nil
	}
	Register(srv, Deps{Orch: rg.orch, Gate: rg.gate, Store: rg.st, Audit: rg.au, Board: fakeBoard{sum: &scoreboard.Summary{Days: 30, OpenGaps: map[string]int{"rule_gap": 1}}},
		Planner: rg.plan, Catalog: cat, Config: cfg, Stream: srv.Broker(), Missions: rg.miss, MissionRunner: rg.miss, Coverage: fakeCoverage{}, Retests: rg.rt, CatalogStore: rg.cs, Contracts: rg.ct, LLMUsage: rg.usage, Lessons: rg.lessons,
		Health: map[string]HealthCheck{"database": func(context.Context) error { return nil },
			"siem": func(context.Context) error { return errors.New("dial tcp 10.0.0.5: password=SUPER-SECRET-SIEM") }}})
	rg.h = srv.Handler()
	for _, n := range []string{"op", "rev", "adm"} {
		rec := rg.do("", "POST", "/api/v1/auth/login", `{"username":"`+n+`","password":"pw-`+n+`"}`)
		var out struct{ Token string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.Token == "" {
			t.Fatalf("login %s: %s", n, rec.Body)
		}
		rg.toks[n] = out.Token
	}
	return rg
}

func (r *rig) do(as, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.1:1"
	if as != "" {
		req.Header.Set("Authorization", "Bearer "+r.toks[as])
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	return m
}

func want(t *testing.T, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("status = %d, want %d; body %s", rec.Code, code, rec.Body)
	}
}

// ---- tests ----

func TestEveryRouteRequiresAuthentication(t *testing.T) {
	r := newRig(t)
	id := uuid.NewString()
	for _, rt := range [][2]string{
		{"GET", "/campaigns"}, {"POST", "/campaigns"}, {"GET", "/campaigns/" + id}, {"DELETE", "/campaigns/" + id},
		{"GET", "/campaigns/" + id + "/stream"}, {"GET", "/approvals"}, {"POST", "/approvals/" + id + "/approve"},
		{"POST", "/approvals/" + id + "/reject"}, {"GET", "/sigma"}, {"GET", "/sigma/" + id}, {"POST", "/sigma/" + id + "/promote"},
		{"POST", "/sigma/" + id + "/reject"}, {"POST", "/sigma/" + id + "/approve"}, {"GET", "/scoreboard"}, {"GET", "/scoreboard/tactics"},
		{"GET", "/scoreboard/trend"}, {"GET", "/catalog"}, {"GET", "/catalog/x"}, {"GET", "/audit"}, {"POST", "/audit/verify"},
		{"GET", "/plan"}, {"GET", "/plan/gaps"}, {"POST", "/plan/enqueue"}, {"GET", "/scope"}, {"GET", "/settings"}, {"PUT", "/settings"}, {"GET", "/settings/healthcheck"},
	} {
		if rec := r.do("", rt[0], "/api/v1"+rt[1], "{}"); rec.Code != 401 {
			t.Errorf("%s %s without token => %d", rt[0], rt[1], rec.Code)
		}
	}
}

func TestRoleMatrix(t *testing.T) {
	r := newRig(t)
	id := uuid.NewString()
	for _, c := range []struct {
		method, path, body string
		op, rev, adm       bool // allowed (status != 403)
	}{
		{"POST", "/approvals/" + id + "/approve", "", false, true, true},
		{"POST", "/approvals/" + id + "/reject", `{"reason":"x"}`, false, true, true},
		{"POST", "/sigma/" + id + "/approve", "", false, true, true},
		{"POST", "/sigma/" + id + "/reject", `{"reason":"x"}`, false, true, true},
		{"POST", "/sigma/" + id + "/promote", `{"pr_url":"https://g.example/pr/1"}`, false, false, true},
		{"POST", "/audit/verify", "", false, true, true},
		{"GET", "/settings", "", false, false, true},
		{"PUT", "/settings", "{}", false, false, true},
		{"GET", "/settings/healthcheck", "", false, false, true},
		{"GET", "/approvals", "", true, true, true},
		{"POST", "/campaigns", `{}`, true, true, true},
	} {
		for who, allowed := range map[string]bool{"op": c.op, "rev": c.rev, "adm": c.adm} {
			rec := r.do(who, c.method, "/api/v1"+c.path, c.body)
			if (rec.Code == 403) == allowed {
				t.Errorf("%s %s as %s => %d (allowed=%v)", c.method, c.path, who, rec.Code, allowed)
			}
		}
	}
}

func TestCreateCampaignUsesSessionIdentityAndReportsApproval(t *testing.T) {
	r := newRig(t)
	rec := r.do("op", "POST", "/api/v1/campaigns", `{"inject_id":"psh-encodedcmd","target_host":"canary-01","mode":"execute","dry_run":false}`)
	want(t, rec, 201)
	m := decode(t, rec)
	if m["approval_required"] != false || m["status"] != "planned" || m["campaign_id"] == nil {
		t.Errorf("body = %v", m)
	}
	if r.orch.got.Actor.Username != "op" || r.orch.got.Actor.Role != server.RoleOperator || r.orch.got.TargetHost != "canary-01" {
		t.Errorf("submit = %+v", r.orch.got)
	}
	// identity can never come from the body
	rec = r.do("op", "POST", "/api/v1/campaigns", `{"inject_id":"i","target_host":"h","mode":"execute","actor":"adm"}`)
	want(t, rec, 400)

	ap := uuid.New()
	r.orch.submit = func(orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) {
		return &orchestrator.SubmitResult{Campaign: &storage.Campaign{ID: uuid.New(), Status: "planned"}, ApprovalRequired: true, ApprovalID: &ap}, nil
	}
	rec = r.do("op", "POST", "/api/v1/campaigns", `{"inject_id":"i","target_host":"canary-01","mode":"execute"}`)
	want(t, rec, 202)
	if m := decode(t, rec); m["approval_id"] != ap.String() || m["approval_required"] != true {
		t.Errorf("body = %v", m)
	}
}

func TestCreateCampaignErrorMapping(t *testing.T) {
	r := newRig(t)
	for err, code := range map[error]int{
		orchestrator.ErrOutOfScope: 403, orchestrator.ErrUnknownInject: 404, orchestrator.ErrNotApproved: 422,
		orchestrator.ErrInvalidMode: 400, orchestrator.ErrHostBusy: 409, governor.ErrRateLimited: 429, governor.ErrOutsideWindow: 409,
		errors.New("pq: password authentication failed for user cyclops"): 500,
	} {
		e := err
		r.orch.submit = func(orchestrator.SubmitRequest) (*orchestrator.SubmitResult, error) { return nil, e }
		rec := r.do("op", "POST", "/api/v1/campaigns", `{"inject_id":"i","target_host":"h","mode":"execute"}`)
		if rec.Code != code {
			t.Errorf("%v => %d, want %d", err, rec.Code, code)
		}
		if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "pq:") {
			t.Errorf("internal error leaked: %s", rec.Body)
		}
	}
	long := strings.Repeat("a", 300)
	for _, b := range []string{`not json`, `{"target_host":"` + long + `"}`, `{"inject_id":"` + long + `"}`, `{"target_user":"` + long + `"}`} {
		if rec := r.do("op", "POST", "/api/v1/campaigns", b); rec.Code != 400 {
			t.Errorf("%.30s => %d", b, rec.Code)
		}
	}
}

func TestListCampaignsValidationAndShape(t *testing.T) {
	r := newRig(t)
	rec := r.do("op", "GET", "/api/v1/campaigns?status=completed&technique_id=T1059.001&limit=5&offset=10", "")
	want(t, rec, 200)
	m := decode(t, rec)
	items := m["items"].([]any)
	if m["total"].(float64) != 42 || m["limit"].(float64) != 5 || m["offset"].(float64) != 10 || len(items) != 1 {
		t.Errorf("body = %v", m)
	}
	first := items[0].(map[string]any)
	if first["technique_id"] == nil || first["TechniqueID"] != nil {
		t.Errorf("view must be snake_case: %v", first)
	}
	if m := decode(t, r.do("op", "GET", "/api/v1/campaigns", "")); m["limit"].(float64) != 20 {
		t.Errorf("default limit = %v", m["limit"])
	}
	for _, q := range []string{"status=hacked", "technique_id=T1%3BDROP", "limit=-1", "limit=9999", "limit=x", "offset=-3"} {
		if rec := r.do("op", "GET", "/api/v1/campaigns?"+q, ""); rec.Code != 400 {
			t.Errorf("%s => %d", q, rec.Code)
		}
	}
	r.st.err = errors.New("boom")
	if rec := r.do("op", "GET", "/api/v1/campaigns", ""); rec.Code != 500 {
		t.Errorf("store error => %d", rec.Code)
	}
}

func TestCampaignDetailAggregatesVerdictGapsSigmaApproval(t *testing.T) {
	r := newRig(t)
	rec := r.do("op", "GET", "/api/v1/campaigns/"+r.camp.ID.String(), "")
	want(t, rec, 200)
	m := decode(t, rec)
	if m["verdict"] != nil || len(m["gaps"].([]any)) != 0 || m["approval"] != nil || m["campaign"] == nil {
		t.Errorf("empty detail = %v", m)
	}
	mttd := 9
	r.st.verdict = &storage.Verdict{ID: uuid.New(), Verdict: "miss", MTTDSeconds: &mttd, EventsFound: []any{1, 2}, SIEMQuery: "SELECT secret"}
	r.st.gaps = []storage.Gap{{ID: uuid.New(), GapType: "rule_gap", SigmaRuleID: &r.rule.ID}, {ID: uuid.New(), GapType: "telemetry_gap", SigmaRuleID: &r.rule.ID}}
	r.st.appr = &storage.Approval{ID: uuid.New(), Status: "approved"}
	rec = r.do("op", "GET", "/api/v1/campaigns/"+r.camp.ID.String(), "")
	m = decode(t, rec)
	if v := m["verdict"].(map[string]any); v["verdict"] != "miss" || v["events_found"].(float64) != 2 || v["siem_query"] != nil {
		t.Errorf("verdict = %v", v)
	}
	if len(m["gaps"].([]any)) != 2 || len(m["sigma_rules"].([]any)) != 1 || m["approval"] == nil {
		t.Errorf("detail = %v", m)
	}
	if strings.Contains(rec.Body.String(), "sigma_yaml") {
		t.Error("detail must not inline rule YAML")
	}
	if rec := r.do("op", "GET", "/api/v1/campaigns/"+uuid.NewString(), ""); rec.Code != 404 {
		t.Errorf("unknown => %d", rec.Code)
	}
	if rec := r.do("op", "GET", "/api/v1/campaigns/not-a-uuid", ""); rec.Code != 400 {
		t.Errorf("bad id => %d", rec.Code)
	}
}

func TestAbortCampaign(t *testing.T) {
	r := newRig(t)
	want(t, r.do("rev", "DELETE", "/api/v1/campaigns/"+r.camp.ID.String(), ""), 200)
	if r.orch.abortBy != "rev" {
		t.Errorf("abort actor = %q", r.orch.abortBy)
	}
	r.orch.abortErr = orchestrator.ErrNotAbortable
	want(t, r.do("op", "DELETE", "/api/v1/campaigns/"+r.camp.ID.String(), ""), 409)
	r.orch.abortErr = storage.ErrNotFound
	want(t, r.do("op", "DELETE", "/api/v1/campaigns/"+uuid.NewString(), ""), 404)
	want(t, r.do("op", "DELETE", "/api/v1/campaigns/zzz", ""), 400)
}

func TestStreamRequiresExistingCampaign(t *testing.T) {
	r := newRig(t)
	want(t, r.do("op", "GET", "/api/v1/campaigns/"+uuid.NewString()+"/stream", ""), 404)
	want(t, r.do("op", "GET", "/api/v1/campaigns/xx/stream", ""), 400)
	// Existing campaign + snapshot of a finished campaign: status, then done.
	r.srv.Broker().Snapshot = Snapshot(r.st)
	rec := r.do("op", "GET", "/api/v1/campaigns/"+r.camp.ID.String()+"/stream", "")
	body := rec.Body.String()
	if !strings.Contains(body, `event: status`) || !strings.Contains(body, `"status":"completed"`) || !strings.HasSuffix(body, "event: done\ndata: {}\n\n") {
		t.Errorf("stream = %q", body)
	}
}

func TestSnapshotContents(t *testing.T) {
	r := newRig(t)
	t0, v, m := time.Now(), "miss", 5
	r.camp.Status, r.camp.T0, r.camp.Verdict, r.camp.MTTDSeconds = "running", &t0, &v, &m
	r.st.gaps = []storage.Gap{{GapType: "rule_gap", TechniqueID: "T1", SigmaRuleID: &r.rule.ID}}
	evs, done, err := Snapshot(r.st)(context.Background(), r.camp.ID.String())
	if err != nil || done || len(evs) != 3 || evs[0].Data["verdict"] != "miss" || evs[0].Data["mttd_seconds"] != 5 || evs[2].Type != "sigma" {
		t.Errorf("evs=%v done=%v err=%v", evs, done, err)
	}
	for _, s := range []string{"aborted", "error", "completed"} {
		r.camp.Status = s
		if _, done, _ := Snapshot(r.st)(context.Background(), r.camp.ID.String()); !done {
			t.Errorf("%s must end the stream", s)
		}
	}
	if _, _, err := Snapshot(r.st)(context.Background(), "nope"); err == nil {
		t.Error("bad id")
	}
	if _, _, err := Snapshot(r.st)(context.Background(), uuid.NewString()); err == nil {
		t.Error("unknown campaign")
	}
}

func TestApprovalDecisionsUseSessionIdentityAndNotifyOrchestrator(t *testing.T) {
	r := newRig(t)
	id := uuid.NewString()
	rec := r.do("rev", "POST", "/api/v1/approvals/"+id+"/approve", "")
	want(t, rec, 200)
	if !r.gate.approve || r.gate.by.Username != "rev" || r.gate.by.Role != server.RoleReviewer || len(r.orch.decided) != 1 || r.orch.decided[0].Status != "approved" {
		t.Errorf("gate=%+v decided=%v", r.gate, r.orch.decided)
	}
	if decode(t, rec)["warning"] != nil {
		t.Error("unexpected warning")
	}
	rec = r.do("adm", "POST", "/api/v1/approvals/"+id+"/reject", `{"reason":"too risky"}`)
	want(t, rec, 200)
	if r.gate.approve || r.gate.reason != "too risky" || r.orch.decided[1].Status != "rejected" {
		t.Errorf("gate=%+v", r.gate)
	}
	// decision recorded, follow-up failed: success + generic warning, no internals
	r.orch.hdErr = errors.New("db exploded: secret-dsn")
	rec = r.do("rev", "POST", "/api/v1/approvals/"+id+"/approve", "")
	want(t, rec, 200)
	if w, _ := decode(t, rec)["warning"].(string); w == "" || strings.Contains(rec.Body.String(), "secret-dsn") {
		t.Errorf("body = %s", rec.Body)
	}
	want(t, r.do("rev", "POST", "/api/v1/approvals/"+id+"/approve", `{"reason":1}`), 400)
	want(t, r.do("rev", "POST", "/api/v1/approvals/xx/approve", ""), 400)
}

func TestApprovalErrorMapping(t *testing.T) {
	r := newRig(t)
	id := uuid.NewString()
	for err, code := range map[error]int{approval.ErrForbidden: 403, approval.ErrSelfApproval: 403, approval.ErrReasonRequired: 400,
		approval.ErrExpired: 410, approval.ErrNotPending: 409, approval.ErrNotFound: 404} {
		r.gate.err = err
		rec := r.do("rev", "POST", "/api/v1/approvals/"+id+"/reject", `{"reason":"r"}`)
		if rec.Code != code {
			t.Errorf("%v => %d, want %d", err, rec.Code, code)
		}
	}
	if len(r.orch.decided) != 0 {
		t.Error("orchestrator notified of a failed decision")
	}
	r.gate.err = nil
	r.gate.pending = []storage.Approval{{ID: uuid.New(), Status: "pending", RequestedBy: "op"}}
	m := decode(t, r.do("op", "GET", "/api/v1/approvals", ""))
	if len(m["items"].([]any)) != 1 {
		t.Errorf("pending = %v", m)
	}
	r.gate.err = errors.New("x")
	want(t, r.do("op", "GET", "/api/v1/approvals", ""), 500)
}

func TestSigmaReviewFlow(t *testing.T) {
	r := newRig(t)
	p := "/api/v1/sigma/" + r.rule.ID.String()
	m := decode(t, r.do("op", "GET", p, ""))
	if m["sigma_yaml"] != "title: R" {
		t.Errorf("detail = %v", m)
	}
	if l := decode(t, r.do("op", "GET", "/api/v1/sigma?status=draft", "")); len(l["items"].([]any)) != 1 || l["items"].([]any)[0].(map[string]any)["sigma_yaml"] != nil {
		t.Errorf("list = %v", l)
	}
	want(t, r.do("op", "GET", "/api/v1/sigma?status=evil", ""), 400)
	want(t, r.do("op", "GET", "/api/v1/sigma/"+uuid.NewString(), ""), 404)

	// cannot promote a rule that was never approved
	want(t, r.do("adm", "POST", p+"/promote", `{"pr_url":"https://git.example/pr/1"}`), 409)
	rec := r.do("rev", "POST", p+"/approve", "")
	want(t, rec, 200)
	if decode(t, rec)["status"] != "approved" || r.au.entries[len(r.au.entries)-1] != "sigma_rule:sigma_approved:rev" {
		t.Errorf("approve: %s %v", rec.Body, r.au.entries)
	}
	// approving twice is a conflict, not a silent overwrite
	want(t, r.do("rev", "POST", p+"/approve", ""), 409)
	for _, bad := range []string{`{"pr_url":"http://git.example/pr/1"}`, `{"pr_url":"javascript:alert(1)"}`, `{"pr_url":"https://user:pw@git.example/x"}`,
		`{"pr_url":""}`, `{"pr_url":"https:///x"}`, `{}`} {
		if rec := r.do("adm", "POST", p+"/promote", bad); rec.Code != 400 {
			t.Errorf("%s => %d", bad, rec.Code)
		}
	}
	rec = r.do("adm", "POST", p+"/promote", `{"pr_url":"https://git.example/org/repo/pull/7"}`)
	want(t, rec, 200)
	if decode(t, rec)["status"] != "promoted" || r.st.trUpd.PromotedBy == nil || *r.st.trUpd.PromotedBy != "adm" {
		t.Errorf("promote: %s", rec.Body)
	}
	// a promoted rule can no longer be rejected
	want(t, r.do("rev", "POST", p+"/reject", `{"reason":"late"}`), 409)
}

func TestSigmaRejectNeedsReasonAndAuditsIt(t *testing.T) {
	r := newRig(t)
	p := "/api/v1/sigma/" + r.rule.ID.String()
	for _, b := range []string{`{}`, `{"reason":"   "}`, `{"reason":"` + strings.Repeat("x", 1001) + `"}`, `nope`} {
		if rec := r.do("rev", "POST", p+"/reject", b); rec.Code != 400 {
			t.Errorf("%.20s => %d", b, rec.Code)
		}
	}
	want(t, r.do("rev", "POST", p+"/reject", `{"reason":"noisy"}`), 200)
	if r.rule.Status != "rejected" {
		t.Errorf("status = %s", r.rule.Status)
	}
	want(t, r.do("rev", "POST", "/api/v1/sigma/"+uuid.NewString()+"/reject", `{"reason":"x"}`), 404)
	want(t, r.do("rev", "POST", "/api/v1/sigma/zz/approve", ""), 400)
}

func TestSigmaAuditFailureIsNotSilent(t *testing.T) {
	r := newRig(t)
	r.au.err = errors.New("chain conflict")
	want(t, r.do("rev", "POST", "/api/v1/sigma/"+r.rule.ID.String()+"/approve", ""), 500)
}

func TestScoreboardNoDataIsNullNotZero(t *testing.T) {
	r := newRig(t)
	m := decode(t, r.do("op", "GET", "/api/v1/scoreboard?days=30", ""))
	if m["has_data"] != false || m["detection_rate"] != nil || m["mttd_p50_seconds"] != nil {
		t.Errorf("no-data summary = %v", m)
	}
	rate := 0.0
	if tv := toSummary(&scoreboard.Summary{Conclusive: 3, DetectionRate: &rate}); !tv.HasData || tv.DetectionRate == nil || *tv.DetectionRate != 0 {
		t.Errorf("0%% with data must stay 0: %+v", tv)
	}
	want(t, r.do("op", "GET", "/api/v1/scoreboard?days=999", ""), 400)
	want(t, r.do("op", "GET", "/api/v1/scoreboard?days=x", ""), 400)
	tm := decode(t, r.do("op", "GET", "/api/v1/scoreboard/tactics", ""))
	if tm["items"].([]any)[0].(map[string]any)["detection_rate"].(float64) != 0.5 {
		t.Errorf("tactics = %v", tm)
	}
	tr := decode(t, r.do("op", "GET", "/api/v1/scoreboard/trend?metric=detection_rate&days=90&granularity=weekly", ""))
	if tr["items"].([]any)[0].(map[string]any)["value"] != nil {
		t.Errorf("trend = %v", tr)
	}
	want(t, r.do("op", "GET", "/api/v1/scoreboard/trend?metric=bogus", ""), 400)
	want(t, r.do("op", "GET", "/api/v1/scoreboard/tactics?days=-1", ""), 400)
	want(t, r.do("op", "GET", "/api/v1/scoreboard/trend?days=-1", ""), 400)
}

func TestCatalogEndpoints(t *testing.T) {
	r := newRig(t)
	m := decode(t, r.do("op", "GET", "/api/v1/catalog", ""))
	items := m["items"].([]any)
	if len(items) < 2 {
		t.Fatalf("catalog = %v", m)
	}
	id := items[0].(map[string]any)["id"].(string)
	d := decode(t, r.do("op", "GET", "/api/v1/catalog/"+id, ""))
	if d["expected_event_ids"] == nil || d["technique_id"] == nil {
		t.Errorf("inject = %v", d)
	}
	want(t, r.do("op", "GET", "/api/v1/catalog/nope", ""), 404)
}

func TestAuditEndpoints(t *testing.T) {
	r := newRig(t)
	r.st.audit = []auditlog.Entry{{Seq: 1, EventID: uuid.New(), Action: "x", Payload: map[string]any{"a": 1}}}
	m := decode(t, r.do("op", "GET", "/api/v1/audit?entity_type=campaign&limit=5", ""))
	if len(m["items"].([]any)) != 1 || m["items"].([]any)[0].(map[string]any)["seq"].(float64) != 1 {
		t.Errorf("audit = %v", m)
	}
	want(t, r.do("op", "GET", "/api/v1/audit?limit=5000", ""), 400)
	want(t, r.do("op", "GET", "/api/v1/audit?limit=0", ""), 200)

	r.st.last = &auditlog.Entry{Seq: 7}
	m = decode(t, r.do("rev", "POST", "/api/v1/audit/verify", ""))
	if m["valid"] != true || m["entries_checked"].(float64) != 7 || r.au.to != 7 {
		t.Errorf("verify = %v to=%d", m, r.au.to)
	}
	broken := int64(4)
	r.au.res = &auditlog.ChainResult{Valid: false, BrokenAtSeq: &broken}
	m = decode(t, r.do("adm", "POST", "/api/v1/audit/verify", ""))
	if m["valid"] != false || m["broken_at_seq"].(float64) != 4 {
		t.Errorf("verify = %v", m)
	}
	r.st.last = nil // empty log
	want(t, r.do("adm", "POST", "/api/v1/audit/verify", ""), 200)
	r.au.verr = errors.New("x")
	want(t, r.do("adm", "POST", "/api/v1/audit/verify", ""), 500)
}

func TestPlannerEndpoints(t *testing.T) {
	r := newRig(t)
	if m := decode(t, r.do("op", "GET", "/api/v1/plan?limit=3", "")); len(m["items"].([]any)) != 1 {
		t.Errorf("plan = %v", m)
	}
	if m := decode(t, r.do("op", "GET", "/api/v1/plan/gaps", "")); m["items"].([]any)[0].(map[string]any)["technique_id"] != "T1059" {
		t.Errorf("gaps = %v", m)
	}
	want(t, r.do("op", "GET", "/api/v1/plan?limit=1000", ""), 400)
	rec := r.do("op", "POST", "/api/v1/plan/enqueue", `{"inject_id":"i","priority":7,"reason":"new TTP"}`)
	want(t, rec, 201)
	if r.plan.got.RequestedBy != "op" || r.plan.got.Priority != 7 {
		t.Errorf("enqueue = %+v", r.plan.got)
	}
	for _, b := range []string{`{"inject_id":"i","reason":""}`, `{"inject_id":"i","priority":11,"reason":"x"}`, `{"inject_id":"i","priority":-1,"reason":"x"}`, `{}`} {
		if rec := r.do("op", "POST", "/api/v1/plan/enqueue", b); rec.Code != 400 {
			t.Errorf("%s => %d", b, rec.Code)
		}
	}
	for err, code := range map[error]int{planner.ErrUnknownInject: 404, planner.ErrNotApproved: 422, planner.ErrAlreadyQueued: 409, errors.New("x"): 500} {
		r.plan.enqErr = err
		if rec := r.do("op", "POST", "/api/v1/plan/enqueue", `{"inject_id":"i","reason":"r"}`); rec.Code != code {
			t.Errorf("%v => %d want %d", err, rec.Code, code)
		}
	}
}

func TestSettingsNeverExposeSecretsAndAreReadOnly(t *testing.T) {
	r := newRig(t)
	rec := r.do("adm", "GET", "/api/v1/settings", "")
	want(t, rec, 200)
	for _, s := range []string{"SUPER-SECRET-OAEV", "SUPER-SECRET-SIEM", "DBPASSWORD", secret} {
		if strings.Contains(rec.Body.String(), s) {
			t.Fatalf("settings leak %q: %s", s, rec.Body)
		}
	}
	m := decode(t, rec)
	if m["read_only"] != true || m["openaev"].(map[string]any)["api_key_configured"] != true {
		t.Errorf("settings = %v", m)
	}
	want(t, r.do("adm", "PUT", "/api/v1/settings", `{"scope":{"canary_hosts":["*"]}}`), 501)
	if len(r.cfg.Scope.CanaryHosts) != 1 {
		t.Error("scope changed through the API")
	}
}

func TestHealthcheckReportsStatusWithoutLeakingErrors(t *testing.T) {
	r := newRig(t)
	rec := r.do("adm", "GET", "/api/v1/settings/healthcheck", "")
	want(t, rec, 200)
	m := decode(t, rec)
	if m["database"].(map[string]any)["ok"] != true || m["siem"].(map[string]any)["ok"] != false {
		t.Errorf("health = %v", m)
	}
	if strings.Contains(rec.Body.String(), "SUPER-SECRET-SIEM") || strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Errorf("health leaks: %s", rec.Body)
	}
}

func TestHelpers(t *testing.T) {
	if nz(nil) == nil || len(nz(nil)) != 0 {
		t.Error("nz")
	}
	if toVerdict(nil) != nil || toApproval(nil) != nil {
		t.Error("nil views")
	}
	rec := httptest.NewRecorder()
	if !emptyBodyOK(rec, httptest.NewRequest("POST", "/", nil), &struct{}{}) {
		t.Error("empty body must be accepted")
	}
}

func TestScopeIsReadableByEveryRoleAndHasNoSecrets(t *testing.T) {
	r := newRig(t)
	for _, who := range []string{"op", "rev", "adm"} {
		rec := r.do(who, "GET", "/api/v1/scope", "")
		want(t, rec, 200)
		m := decode(t, rec)
		if h := m["canary_hosts"].([]any); len(h) != 1 || h[0] != "canary-01" || len(m) != 2 {
			t.Errorf("%s: scope = %v", who, m)
		}
	}
	r.cfg.Scope.CanaryUsers = nil
	if m := decode(t, r.do("op", "GET", "/api/v1/scope", "")); m["canary_users"] == nil {
		t.Error("nil list must serialise as []")
	}
}
