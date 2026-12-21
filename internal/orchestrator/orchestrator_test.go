package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/correlator"
	"github.com/soow-sigma/cyclops/internal/gapanalyzer"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/sigmawriter"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var fixedNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const catYAML = `
injects:
  - {id: low,    technique_id: T1059.001, technique_name: PowerShell, tactic: execution, description: d, expected_event_ids: ["4104"], detection_window_seconds: 300, blast_radius: low,    approved: true,  cost_estimate: low}
  - {id: high,   technique_id: T1486,     technique_name: Encrypt,    tactic: impact,    description: d, expected_event_ids: ["1"],    detection_window_seconds: 60,  blast_radius: high,   approved: true,  cost_estimate: low}
  - {id: nope,   technique_id: T1490,     technique_name: IR,         tactic: impact,    description: d, expected_event_ids: ["1"],    detection_window_seconds: 60,  blast_radius: low,    approved: false, cost_estimate: low}
`

// ---- shared ordered call log ----

type callLog struct {
	mu sync.Mutex
	l  []string
}

func (c *callLog) add(s string) { c.mu.Lock(); c.l = append(c.l, s); c.mu.Unlock() }
func (c *callLog) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.l...)
}
func (c *callLog) count(prefix string) int {
	n := 0
	for _, s := range c.snapshot() {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}
func (c *callLog) index(s string) int {
	for i, x := range c.snapshot() {
		if x == s {
			return i
		}
	}
	return -1
}

// ---- fakes ----

type fakeStore struct {
	mu     sync.Mutex
	log    *callLog
	camps  map[uuid.UUID]*storage.Campaign
	items  map[uuid.UUID]string
	insErr error
	// insertHook, if set, runs at the start of InsertCampaign before the campaign
	// becomes visible. A test uses it to widen the window between the governor's
	// count and the insert that count is meant to include.
	insertHook func()
}

func newStore(l *callLog) *fakeStore {
	return &fakeStore{log: l, camps: map[uuid.UUID]*storage.Campaign{}, items: map[uuid.UUID]string{}}
}
func (f *fakeStore) InsertCampaign(_ context.Context, c *storage.Campaign) error {
	if f.insertHook != nil {
		f.insertHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.insErr != nil {
		return f.insErr
	}
	c.ID, c.CreatedAt, c.UpdatedAt = uuid.New(), fixedNow, fixedNow
	cp := *c
	f.camps[c.ID] = &cp
	return nil
}
func (f *fakeStore) GetCampaign(_ context.Context, id uuid.UUID) (*storage.Campaign, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.camps[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	cp := *c
	return &cp, nil
}
func (f *fakeStore) ListCampaigns(_ context.Context, status, _ string, _, _ int) ([]storage.Campaign, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.Campaign
	for _, c := range f.camps {
		if status == "" || c.Status == status {
			out = append(out, *c)
		}
	}
	return out, len(out), nil
}
func (f *fakeStore) TransitionCampaignStatus(_ context.Context, id uuid.UUID, from, to string, u storage.CampaignUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.camps[id]
	if !ok {
		return storage.ErrNotFound
	}
	if c.Status != from {
		return fmt.Errorf("%w (status is %q)", storage.ErrNotPending, c.Status)
	}
	f.log.add("transition:" + from + ">" + to)
	c.Status = to
	if u.T0 != nil {
		c.T0 = u.T0
	}
	if u.TExpectedEnd != nil {
		c.TExpectedEnd = u.TExpectedEnd
	}
	if u.Verdict != nil {
		c.Verdict = u.Verdict
	}
	if u.MTTDSeconds != nil {
		c.MTTDSeconds = u.MTTDSeconds
	}
	if u.AuthorizedBy != nil {
		c.AuthorizedBy = u.AuthorizedBy
	}
	return nil
}
func (f *fakeStore) UpdatePlanItemStatus(_ context.Context, id uuid.UUID, status string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items[id] = status
	return nil
}

// CountExecutions mirrors storage.Store.CountExecutions so a real governor can
// be wired to the fake store (budget enforcement under concurrency).
func (f *fakeStore) CountExecutions(_ context.Context, since time.Time, host string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.camps {
		if c.Mode != ModeExecute {
			continue
		}
		if dry, _ := c.Metadata["dry_run"].(bool); dry {
			continue
		}
		if c.CreatedAt.Before(since) {
			continue
		}
		if c.Status == StatusAborted && c.T0 == nil {
			continue
		}
		if host != "" && !strings.EqualFold(c.TargetHost, host) {
			continue
		}
		n++
	}
	return n, nil
}

func (f *fakeStore) get(id uuid.UUID) *storage.Campaign {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *f.camps[id]
	return &cp
}
func (f *fakeStore) setStatus(id uuid.UUID, st string, updated time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.camps[id].Status, f.camps[id].UpdatedAt = st, updated
}

type fakeOpenAEV struct {
	log      *callLog
	fireErr  error
	waitRes  *openaev.InjectResult
	waitErr  error
	fireHook func()
	fireRaw  map[string]any
	mu       sync.Mutex
	fires    []fireCall
}
type fireCall struct {
	inject, host string
	dry          bool
}

func (f *fakeOpenAEV) ListInjects(context.Context) ([]map[string]any, error) { return nil, nil }
func (f *fakeOpenAEV) FireInject(_ context.Context, inj, host string, _ *string, _ string, dry bool) (*openaev.InjectResult, error) {
	f.log.add(fmt.Sprintf("fire(dry=%v)", dry))
	f.mu.Lock()
	f.fires = append(f.fires, fireCall{inj, host, dry})
	f.mu.Unlock()
	if f.fireHook != nil {
		f.fireHook()
	}
	if f.fireErr != nil {
		return nil, f.fireErr
	}
	return &openaev.InjectResult{Status: openaev.StatusQueued, DryRun: dry, Raw: f.fireRaw}, nil
}
func (f *fakeOpenAEV) GetCampaignStatus(context.Context, string) (*openaev.InjectResult, error) {
	return nil, nil
}
func (f *fakeOpenAEV) WaitForCompletion(context.Context, string, time.Duration, time.Duration) (*openaev.InjectResult, error) {
	f.log.add("wait")
	if f.waitErr != nil {
		return f.waitRes, f.waitErr
	}
	if f.waitRes != nil {
		return f.waitRes, nil
	}
	return &openaev.InjectResult{Status: openaev.StatusCompleted}, nil
}

type fakeCorrelator struct {
	log     *callLog
	verdict string
	mttd    *int
	err     error
	doPanic bool
	hook    func()
	mu      sync.Mutex
	reqs    []correlator.Request
}

func (f *fakeCorrelator) Correlate(_ context.Context, req correlator.Request) (*storage.Verdict, error) {
	f.log.add("correlate")
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	if f.hook != nil {
		f.hook()
	}
	if f.doPanic {
		panic("boom")
	}
	if f.err != nil {
		return nil, f.err
	}
	v := f.verdict
	if v == "" {
		v = "miss"
	}
	if req.ExecutionFailed {
		v = "inconclusive"
	}
	return &storage.Verdict{ID: uuid.New(), CampaignID: req.CampaignID, Verdict: v, MTTDSeconds: f.mttd,
		TargetHost: req.TargetHost, TechniqueID: req.Inject.TechniqueID, InjectID: req.Inject.ID}, nil
}

type fakeAnalyzer struct {
	log  *callLog
	gaps []string
	err  error
}

func (f *fakeAnalyzer) Analyze(_ context.Context, in gapanalyzer.Input) (*gapanalyzer.Result, error) {
	f.log.add("analyze")
	if f.err != nil {
		return nil, f.err
	}
	r := &gapanalyzer.Result{}
	for _, t := range f.gaps {
		r.Gaps = append(r.Gaps, &storage.Gap{ID: uuid.New(), CampaignID: in.Verdict.CampaignID, VerdictID: in.Verdict.ID,
			TechniqueID: in.Inject.TechniqueID, GapType: t})
	}
	return r, nil
}

type fakeWriter struct {
	log *callLog
	err error
}

func (f *fakeWriter) Generate(_ context.Context, in sigmawriter.Input) (*sigmawriter.Generated, error) {
	f.log.add("generate:" + in.Gap.GapType)
	if f.err != nil {
		return nil, f.err
	}
	return &sigmawriter.Generated{Rule: &storage.SigmaRule{ID: uuid.New(), Title: "T", Status: "draft"}}, nil
}

type fakeGate struct {
	mu         sync.Mutex
	log        *callLog
	needs      func(spec catalog.InjectSpec, mode string, dry bool) bool
	authErr    error
	reqErr     error
	noApproval bool
	decidedBy  string
	approvals  []uuid.UUID
}

func (f *fakeGate) NeedsApproval(spec catalog.InjectSpec, mode string, dry bool) (bool, string) {
	if f.needs != nil {
		return f.needs(spec, mode, dry), "fake"
	}
	if dry || mode == ModeMeasure {
		return false, "nothing executes"
	}
	return spec.BlastRadius != "low", "fake"
}
func (f *fakeGate) Request(_ context.Context, r approval.Request) (*storage.Approval, bool, error) {
	f.log.add("approval-request")
	if f.noApproval {
		return nil, false, errors.New("cannot open approval")
	}
	a := &storage.Approval{ID: uuid.New(), EntityType: r.EntityType, EntityID: r.EntityID}
	f.mu.Lock()
	f.approvals = append(f.approvals, a.ID)
	f.mu.Unlock()
	return a, true, f.reqErr
}
func (f *fakeGate) Authorize(context.Context, string, uuid.UUID) error {
	f.log.add("authorize")
	return f.authErr
}
func (f *fakeGate) Check(context.Context, string, uuid.UUID) (string, *storage.Approval, error) {
	by := f.decidedBy
	if by == "" {
		by = "bob"
	}
	return "approved", &storage.Approval{DecidedBy: &by}, nil
}

type fakeAudit struct {
	mu      sync.Mutex
	entries []string
}

func (f *fakeAudit) Log(_ context.Context, _, _, action, _ string, _ map[string]any) (*auditlog.Entry, error) {
	f.mu.Lock()
	f.entries = append(f.entries, action)
	f.mu.Unlock()
	return &auditlog.Entry{}, nil
}
func (f *fakeAudit) has(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.entries {
		if a == action {
			return true
		}
	}
	return false
}

type fakePub struct {
	mu     sync.Mutex
	events []string // "type" or "type:status"
}

func (f *fakePub) Publish(_ string, e Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := e.Type
	if st, ok := e.Data["status"].(string); ok {
		s += ":" + st
	}
	f.events = append(f.events, s)
}
func (f *fakePub) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

// ---- rig ----

type rig struct {
	o       *Orchestrator
	st      *fakeStore
	log     *callLog
	oa      *fakeOpenAEV
	co      *fakeCorrelator
	an      *fakeAnalyzer
	wr      *fakeWriter
	gate    *fakeGate
	au      *fakeAudit
	pub     *fakePub
	cov     *fakeCoverage
	exp     *fakeExpectations
	gov     *fakeGovernor
	sleeps  []time.Duration
	smu     sync.Mutex
	sleepFn func(ctx context.Context, d time.Duration) error
}

func newRig(t *testing.T, mut func(*Options)) *rig {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Load(p)
	if err != nil || len(cat.Validate()) != 0 {
		t.Fatalf("catalog: %v %v", err, cat.Validate())
	}
	l := &callLog{}
	r := &rig{log: l, st: newStore(l), oa: &fakeOpenAEV{log: l}, co: &fakeCorrelator{log: l},
		an: &fakeAnalyzer{log: l}, wr: &fakeWriter{log: l}, gate: &fakeGate{log: l}, au: &fakeAudit{}, pub: &fakePub{}}
	r.cov = &fakeCoverage{st: r.st}
	r.exp = &fakeExpectations{}
	r.gov = &fakeGovernor{}
	opt := Options{Scope: config.ScopeConfig{CanaryHosts: []string{"canary-01", "canary-02"}, CanaryUsers: []string{"synthetic-01"}},
		Now: func() time.Time { return fixedNow },
		Sleep: func(ctx context.Context, d time.Duration) error {
			r.smu.Lock()
			r.sleeps = append(r.sleeps, d)
			fn := r.sleepFn
			r.smu.Unlock()
			l.add("sleep")
			if fn != nil {
				return fn(ctx, d)
			}
			return nil
		}}
	if mut != nil {
		mut(&opt)
	}
	r.o = New(Dependencies{Catalog: cat, Store: r.st, OpenAEV: r.oa, Correlator: r.co, Analyzer: r.an, Writer: r.wr,
		Gate: r.gate, Audit: r.au, Publisher: r.pub, Coverage: r.cov, Expectations: r.exp, Governor: r.gov}, opt)
	t.Cleanup(func() { _ = r.o.Shutdown(context.Background()) })
	return r
}

var alice = Actor{Username: "alice", Role: "operator"}

func (r *rig) submit(t *testing.T, mut func(*SubmitRequest)) *SubmitResult {
	t.Helper()
	req := SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice}
	if mut != nil {
		mut(&req)
	}
	res, err := r.o.Submit(context.Background(), req)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	return res
}

func (r *rig) submitErr(req SubmitRequest) error {
	_, err := r.o.Submit(context.Background(), req)
	return err
}

func eqs(a, b []string) bool { return strings.Join(a, "|") == strings.Join(b, "|") }

// ---- happy path & ordering ----

func TestExecuteHappyPathOrderAndEvents(t *testing.T) {
	r := newRig(t, nil)
	mttd := 87
	r.co.verdict, r.co.mttd = "miss", &mttd
	r.an.gaps = []string{"telemetry_gap", "rule_gap"}
	res := r.submit(t, nil)
	r.o.Wait()

	if res.ApprovalRequired || res.Campaign.Status != StatusPlanned {
		t.Errorf("res = %+v", res)
	}
	c := r.st.get(res.Campaign.ID)
	if c.Status != StatusCompleted || *c.Verdict != "miss" || *c.MTTDSeconds != 87 || c.T0 == nil || !c.T0.Equal(fixedNow) ||
		!c.TExpectedEnd.Equal(fixedNow.Add(300*time.Second)) || c.AuthorizedBy != nil || c.InitiatedBy != "alice" {
		t.Errorf("campaign = %+v", c)
	}
	want := []string{"transition:planned>running", "fire(dry=false)", "wait", "sleep", "correlate", "transition:running>completed",
		"analyze", "generate:rule_gap"}
	if got := r.log.snapshot(); !eqs(got, want) {
		t.Errorf("call order:\n got  %v\n want %v", got, want)
	}
	if len(r.sleeps) != 1 || r.sleeps[0] != 330*time.Second {
		t.Errorf("sleeps = %v, want one wait of window+grace = 330s", r.sleeps)
	}
	wantEv := []string{"status:running", "status:completed", "gap", "gap", "sigma:draft", "done"}
	if got := r.pub.list(); !eqs(got, wantEv) {
		t.Errorf("events = %v, want %v", got, wantEv)
	}
	for _, a := range []string{"campaign_created", "campaign_started", "campaign_completed"} {
		if !r.au.has(a) {
			t.Errorf("missing audit %s", a)
		}
	}
	if len(r.co.reqs) != 1 || r.co.reqs[0].ExecutionFailed || !r.co.reqs[0].T0.Equal(fixedNow) {
		t.Errorf("correlator req = %+v", r.co.reqs)
	}
}

func TestDetectedVerdictSkipsNothingButGapsAreOnlyForGapTypes(t *testing.T) {
	r := newRig(t, nil)
	r.co.verdict = "detected"
	r.an.gaps = []string{"tuning_gap", "rule_silent", "telemetry_gap"}
	r.submit(t, nil)
	r.o.Wait()
	if r.log.count("generate:") != 2 || r.log.index("generate:telemetry_gap") != -1 {
		t.Errorf("log = %v (telemetry_gap must not reach the writer)", r.log.snapshot())
	}
}

// ---- safeguards before anything is created or fired ----

func TestSubmitRejectsBeforeCreatingOrFiringAnything(t *testing.T) {
	user := func(s string) *string { return &s }
	cases := []struct {
		name string
		mut  func(*SubmitRequest)
		want error
	}{
		{"host not canary", func(q *SubmitRequest) { q.TargetHost = "prod-db-01" }, ErrOutOfScope},
		{"empty host", func(q *SubmitRequest) { q.TargetHost = "" }, ErrOutOfScope},
		{"substring host", func(q *SubmitRequest) { q.TargetHost = "canary" }, ErrOutOfScope},
		{"user not canary", func(q *SubmitRequest) { q.TargetUser = user("domain-admin") }, ErrOutOfScope},
		{"unknown inject", func(q *SubmitRequest) { q.InjectID = "ghost" }, ErrUnknownInject},
		{"unapproved inject", func(q *SubmitRequest) { q.InjectID = "nope" }, ErrNotApproved},
		{"bad mode", func(q *SubmitRequest) { q.Mode = "destroy" }, ErrInvalidMode},
		{"empty mode", func(q *SubmitRequest) { q.Mode = "" }, ErrInvalidMode},
		{"no actor", func(q *SubmitRequest) { q.Actor = Actor{} }, nil},
	}
	for _, c := range cases {
		r := newRig(t, nil)
		req := SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice}
		c.mut(&req)
		err := r.submitErr(req)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: err = %v", c.name, err)
		}
		r.o.Wait()
		if len(r.st.camps) != 0 || len(r.log.snapshot()) != 0 || len(r.au.entries) != 0 {
			t.Errorf("%s: side effects: camps=%d calls=%v", c.name, len(r.st.camps), r.log.snapshot())
		}
	}
}

func TestScopeIsCaseInsensitiveButExact(t *testing.T) {
	r := newRig(t, nil)
	r.submit(t, func(q *SubmitRequest) { q.TargetHost = "CANARY-02" })
	r.o.Wait()
	if r.log.count("fire") != 1 {
		t.Error("case-insensitive canary host rejected")
	}
}

// ---- approval ----

func TestApprovalRequiredFlowAuthorizesBeforeClaimAndFire(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" })
	r.o.Wait()
	if !res.ApprovalRequired || res.ApprovalID == nil || len(r.log.snapshot()) != 1 || r.log.snapshot()[0] != "approval-request" {
		t.Fatalf("res=%+v log=%v; nothing may run before approval", res, r.log.snapshot())
	}
	if r.st.get(res.Campaign.ID).Status != StatusPlanned {
		t.Error("campaign left planned expected")
	}

	r.gate.decidedBy = "carol"
	err := r.o.HandleDecision(context.Background(), &storage.Approval{EntityType: "campaign", EntityID: res.Campaign.ID, Status: "approved"})
	if err != nil {
		t.Fatal(err)
	}
	r.o.Wait()
	c := r.st.get(res.Campaign.ID)
	if c.Status != StatusCompleted || c.AuthorizedBy == nil || *c.AuthorizedBy != "carol" {
		t.Errorf("campaign = %+v (authorized_by must record the approver)", c)
	}
	ia, ic, ifire := r.log.index("authorize"), r.log.index("transition:planned>running"), r.log.index("fire(dry=false)")
	if !(ia >= 0 && ia < ic && ic < ifire) {
		t.Errorf("order violated: authorize=%d claim=%d fire=%d in %v", ia, ic, ifire, r.log.snapshot())
	}
}

func TestRunStaysPlannedAndFiresNothingWhenApprovalNotGranted(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" })
	r.gate.authErr = approval.ErrNotGranted
	err := r.o.Run(context.Background(), res.Campaign.ID)
	if !errors.Is(err, approval.ErrNotGranted) {
		t.Errorf("err = %v", err)
	}
	if r.st.get(res.Campaign.ID).Status != StatusPlanned || r.log.count("fire") != 0 || r.log.count("transition") != 0 {
		t.Errorf("status=%s log=%v", r.st.get(res.Campaign.ID).Status, r.log.snapshot())
	}
}

func TestRejectedOrExpiredApprovalAbortsCampaign(t *testing.T) {
	for _, st := range []string{"rejected", "expired"} {
		r := newRig(t, nil)
		res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" })
		if err := r.o.HandleDecision(context.Background(), &storage.Approval{EntityType: "campaign", EntityID: res.Campaign.ID, Status: st}); err != nil {
			t.Fatal(err)
		}
		r.o.Wait()
		if r.st.get(res.Campaign.ID).Status != StatusAborted || r.log.count("fire") != 0 {
			t.Errorf("%s: status=%s fires=%d", st, r.st.get(res.Campaign.ID).Status, r.log.count("fire"))
		}
		if got := r.pub.list(); !eqs(got, []string{"status:aborted", "done"}) {
			t.Errorf("%s: events = %v", st, got)
		}
	}
}

func TestHandleDecisionIgnoresOtherEntitiesAndNil(t *testing.T) {
	r := newRig(t, nil)
	if err := r.o.HandleDecision(context.Background(), nil); err != nil {
		t.Error(err)
	}
	if err := r.o.HandleDecision(context.Background(), &storage.Approval{EntityType: "sigma_rule", EntityID: uuid.New(), Status: "approved"}); err != nil {
		t.Error(err)
	}
	r.o.Wait()
	if len(r.log.snapshot()) != 0 {
		t.Errorf("calls = %v", r.log.snapshot())
	}
	// Rejecting a campaign that is not planned any more reports it.
	res := r.submit(t, nil)
	r.o.Wait()
	err := r.o.HandleDecision(context.Background(), &storage.Approval{EntityType: "campaign", EntityID: res.Campaign.ID, Status: "rejected"})
	if err == nil {
		t.Error("rejecting a finished campaign must report an error")
	}
}

func TestSubmitAbortsCampaignWhenApprovalCannotBeOpened(t *testing.T) {
	r := newRig(t, nil)
	r.gate.noApproval = true
	err := r.submitErr(SubmitRequest{InjectID: "high", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice})
	if err == nil {
		t.Fatal("expected error")
	}
	for _, c := range r.st.camps {
		if c.Status != StatusAborted {
			t.Errorf("campaign left %s, must not dangle as planned", c.Status)
		}
	}
}

func TestApprovalAuditFailureDoesNotBlockSubmit(t *testing.T) {
	r := newRig(t, nil)
	r.gate.reqErr = errors.New("audit")
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" })
	if !res.ApprovalRequired {
		t.Error("approval still required")
	}
}

// ---- dry run / measure ----

func TestDryRunNeverExecutesAndProducesNoVerdict(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high"; q.DryRun = true })
	r.o.Wait()
	if res.ApprovalRequired {
		t.Error("dry run must not need approval")
	}
	c := r.st.get(res.Campaign.ID)
	if c.Status != StatusCompleted || c.Verdict != nil {
		t.Errorf("campaign = %+v", c)
	}
	if got := r.log.snapshot(); !eqs(got, []string{"transition:planned>running", "fire(dry=true)", "transition:running>completed"}) {
		t.Errorf("calls = %v (no wait, sleep, correlate or analysis allowed)", got)
	}
	if r.oa.fires[0].dry != true {
		t.Error("dry run reached OpenAEV as a real run")
	}
}

func TestMeasureModeFiresNothingAndUsesClosedPastWindow(t *testing.T) {
	r := newRig(t, nil)
	r.co.verdict = "detected"
	res := r.submit(t, func(q *SubmitRequest) { q.Mode = ModeMeasure; q.InjectID = "high" })
	r.o.Wait()
	if res.ApprovalRequired {
		t.Error("measure must not need approval")
	}
	if r.log.count("fire") != 0 || r.log.count("wait") != 0 || r.log.count("sleep") != 0 {
		t.Errorf("calls = %v", r.log.snapshot())
	}
	req := r.co.reqs[0]
	wantT0 := fixedNow.Add(-(60*time.Second + r.o.opt.MeasureMargin))
	if !req.T0.Equal(wantT0) || !req.T0.Add(60*time.Second+r.o.opt.IngestionGrace).Before(fixedNow) {
		t.Errorf("T0 = %v, want %v and a window closed incl. grace", req.T0, wantT0)
	}
	if r.st.get(res.Campaign.ID).Status != StatusCompleted {
		t.Error("not completed")
	}
}

// ---- failures ----

func TestFailedOrTimedOutExecutionIsInconclusiveAndSkipsAnalysis(t *testing.T) {
	for name, set := range map[string]func(*fakeOpenAEV){
		"failed":  func(o *fakeOpenAEV) { o.waitRes = &openaev.InjectResult{Status: openaev.StatusFailed} },
		"timeout": func(o *fakeOpenAEV) { o.waitErr = openaev.ErrTimeout },
	} {
		r := newRig(t, nil)
		set(r.oa)
		res := r.submit(t, nil)
		r.o.Wait()
		c := r.st.get(res.Campaign.ID)
		if c.Status != StatusCompleted || c.Verdict == nil || *c.Verdict != "inconclusive" || !r.co.reqs[0].ExecutionFailed {
			t.Errorf("%s: campaign=%+v reqs=%+v", name, c, r.co.reqs)
		}
		if r.log.count("sleep") != 0 || r.log.count("analyze") != 0 {
			t.Errorf("%s: must not wait for the window or analyze: %v", name, r.log.snapshot())
		}
	}
}

func TestFireErrorMarksErrorAndIsNeverRetried(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireErr = errors.New("502")
	res := r.submit(t, nil)
	r.o.Wait()
	if r.st.get(res.Campaign.ID).Status != StatusError || r.log.count("fire") != 1 {
		t.Errorf("status=%s fires=%d", r.st.get(res.Campaign.ID).Status, r.log.count("fire"))
	}
	if r.log.count("wait") != 0 || r.log.count("correlate") != 0 || !r.au.has("campaign_error") {
		t.Errorf("log=%v", r.log.snapshot())
	}
	if got := r.pub.list(); !eqs(got, []string{"status:running", "status:error", "done"}) {
		t.Errorf("events = %v", got)
	}
}

func TestWaitAndCorrelatorErrorsMarkError(t *testing.T) {
	r := newRig(t, nil)
	r.oa.waitErr = errors.New("openaev down")
	res := r.submit(t, nil)
	r.o.Wait()
	if r.st.get(res.Campaign.ID).Status != StatusError {
		t.Error("wait error must end in error status")
	}
	r = newRig(t, nil)
	r.co.err = errors.New("siem down")
	res = r.submit(t, nil)
	r.o.Wait()
	if r.st.get(res.Campaign.ID).Status != StatusError || r.log.count("analyze") != 0 {
		t.Errorf("status=%s log=%v", r.st.get(res.Campaign.ID).Status, r.log.snapshot())
	}
}

func TestPanicNeverStrandsCampaignInRunning(t *testing.T) {
	r := newRig(t, nil)
	r.co.doPanic = true
	res := r.submit(t, nil)
	r.o.Wait() // must not crash the test binary
	if st := r.st.get(res.Campaign.ID).Status; st != StatusError {
		t.Errorf("status = %s, want error", st)
	}
	if !r.au.has("campaign_error") {
		t.Error("panic not audited")
	}
}

func TestCorrelatorAuditErrorWithStoredVerdictStillCompletes(t *testing.T) {
	r := newRig(t, nil)
	r.co.verdict = "detected"
	// a correlator that returns the verdict together with an audit error
	r.o.d.Correlator = correlatorFunc(func(ctx context.Context, req correlator.Request) (*storage.Verdict, error) {
		v, _ := r.co.Correlate(ctx, req)
		return v, errors.New("audit down")
	})
	res := r.submit(t, nil)
	r.o.Wait()
	if c := r.st.get(res.Campaign.ID); c.Status != StatusCompleted || *c.Verdict != "detected" {
		t.Errorf("campaign = %+v", c)
	}
}

type correlatorFunc func(context.Context, correlator.Request) (*storage.Verdict, error)

func (f correlatorFunc) Correlate(ctx context.Context, r correlator.Request) (*storage.Verdict, error) {
	return f(ctx, r)
}

func TestAnalysisFailuresNeverUndoTheVerdict(t *testing.T) {
	r := newRig(t, nil)
	r.an.err = errors.New("inventory down")
	res := r.submit(t, nil)
	r.o.Wait()
	if r.st.get(res.Campaign.ID).Status != StatusCompleted || !r.au.has("analysis_failed") {
		t.Errorf("status=%s", r.st.get(res.Campaign.ID).Status)
	}
	if got := r.pub.list(); got[len(got)-1] != "done" {
		t.Errorf("events = %v; done must still be published", got)
	}

	r = newRig(t, nil)
	r.an.gaps = []string{"rule_gap"}
	r.wr.err = errors.New("db")
	res = r.submit(t, nil)
	r.o.Wait()
	if r.st.get(res.Campaign.ID).Status != StatusCompleted || !r.au.has("sigma_failed") {
		t.Error("writer failure mishandled")
	}

	r = newRig(t, nil)
	r.an.gaps = []string{"rule_gap"}
	r.wr.err = sigmawriter.ErrNoTemplate
	r.submit(t, nil)
	r.o.Wait()
	if r.au.has("sigma_failed") {
		t.Error("a missing template is expected, not a failure")
	}
}

// ---- abort / shutdown / races ----

func TestAbortRunningCampaignEndsAbortedAndSkipsCorrelation(t *testing.T) {
	r := newRig(t, nil)
	entered := make(chan struct{})
	r.sleepFn = func(ctx context.Context, d time.Duration) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	res := r.submit(t, nil)
	<-entered
	if err := r.o.Abort(context.Background(), res.Campaign.ID, Actor{Username: "bob", Role: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	r.o.Wait()
	if st := r.st.get(res.Campaign.ID).Status; st != StatusAborted {
		t.Errorf("status = %s", st)
	}
	if r.log.count("correlate") != 0 || !r.au.has("campaign_aborted") {
		t.Errorf("log = %v", r.log.snapshot())
	}
	ev := r.pub.list()
	n := 0
	for _, e := range ev {
		if e == "status:aborted" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("aborted published %d times: %v", n, ev)
	}
	if err := r.o.Abort(context.Background(), res.Campaign.ID, alice); !errors.Is(err, ErrNotAbortable) {
		t.Errorf("second abort = %v, want ErrNotAbortable", err)
	}
}

func TestAbortPlannedAndUnknown(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" }) // stays planned
	if err := r.o.Abort(context.Background(), res.Campaign.ID, alice); err != nil {
		t.Fatal(err)
	}
	if r.st.get(res.Campaign.ID).Status != StatusAborted {
		t.Error("planned campaign not aborted")
	}
	if err := r.o.Abort(context.Background(), uuid.New(), alice); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if len(r.o.aborting) != 0 {
		t.Errorf("aborting flags leaked: %v", r.o.aborting)
	}
}

func TestShutdownMovesRunningCampaignsToTerminalStatus(t *testing.T) {
	r := newRig(t, nil)
	entered := make(chan struct{})
	r.sleepFn = func(ctx context.Context, d time.Duration) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	res := r.submit(t, nil)
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.o.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.st.get(res.Campaign.ID).Status; st != StatusError {
		t.Errorf("status = %s; a shutdown must never leave the campaign running", st)
	}
	if r.log.count("correlate") != 0 {
		t.Error("correlated after shutdown")
	}
}

func TestShutdownTimeout(t *testing.T) {
	r := newRig(t, nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	r.sleepFn = func(ctx context.Context, d time.Duration) error {
		close(entered)
		<-release // ignores cancellation: simulates a stuck dependency
		return nil
	}
	r.submit(t, nil)
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := r.o.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
	close(release)
	r.o.Wait()
}

func TestConcurrentRunsOfOneCampaignFireExactlyOnce(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireHook = func() { time.Sleep(20 * time.Millisecond) }
	c := &storage.Campaign{TechniqueID: "T1059.001", InjectID: "low", TargetHost: "canary-01", Status: StatusPlanned,
		Mode: ModeExecute, InitiatedBy: "alice", Metadata: map[string]any{}}
	_ = r.st.InsertCampaign(context.Background(), c)
	var wg sync.WaitGroup
	var notPlanned int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.o.Run(context.Background(), c.ID); errors.Is(err, ErrNotPlanned) {
				atomic.AddInt32(&notPlanned, 1)
			}
		}()
	}
	wg.Wait()
	if n := r.log.count("fire"); n != 1 {
		t.Errorf("fired %d times, want exactly 1", n)
	}
	if notPlanned != 7 || r.st.get(c.ID).Status != StatusCompleted {
		t.Errorf("notPlanned=%d status=%s", notPlanned, r.st.get(c.ID).Status)
	}
}

func TestRunRequiresPlannedStatus(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, nil)
	r.o.Wait()
	if err := r.o.Run(context.Background(), res.Campaign.ID); !errors.Is(err, ErrNotPlanned) {
		t.Errorf("err = %v", err)
	}
	if err := r.o.Run(context.Background(), uuid.New()); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

func TestRunRevalidatesScopeAndCatalogRightBeforeFiring(t *testing.T) {
	r := newRig(t, nil)
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" }) // waiting for approval
	// An operator removes the host from the canary list while it waits.
	r.o.opt.Scope.CanaryHosts = []string{"canary-02"}
	err := r.o.Run(context.Background(), res.Campaign.ID)
	if !errors.Is(err, ErrOutOfScope) {
		t.Errorf("err = %v", err)
	}
	if r.st.get(res.Campaign.ID).Status != StatusAborted || r.log.count("fire") != 0 || r.log.count("authorize") != 0 {
		t.Errorf("status=%s log=%v; scope must be re-checked before approval and fire", r.st.get(res.Campaign.ID).Status, r.log.snapshot())
	}

	// A campaign row pointing at an inject that was un-approved in the catalog.
	r = newRig(t, nil)
	c := &storage.Campaign{TechniqueID: "T1490", InjectID: "nope", TargetHost: "canary-01", Status: StatusPlanned,
		Mode: ModeExecute, InitiatedBy: "x", Metadata: map[string]any{}}
	_ = r.st.InsertCampaign(context.Background(), c)
	if err := r.o.Run(context.Background(), c.ID); !errors.Is(err, ErrNotApproved) || r.log.count("fire") != 0 {
		t.Errorf("err=%v log=%v", err, r.log.snapshot())
	}
}

// ---- host and concurrency ----

func TestSubmitRejectsHostWithRunningCampaign(t *testing.T) {
	r := newRig(t, nil)
	c := &storage.Campaign{TechniqueID: "T1", InjectID: "low", TargetHost: "Canary-01", Status: StatusRunning,
		Mode: ModeExecute, InitiatedBy: "x", Metadata: map[string]any{}}
	_ = r.st.InsertCampaign(context.Background(), c)
	err := r.submitErr(SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice})
	if !errors.Is(err, ErrHostBusy) {
		t.Errorf("err = %v", err)
	}
	// Dry run and measure do not conflict with a running campaign.
	if err := r.submitErr(SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeMeasure, Actor: alice}); err != nil {
		t.Errorf("measure: %v", err)
	}
	r.o.Wait()
}

func TestCampaignsOnOneHostRunOneAtATime(t *testing.T) {
	r := newRig(t, nil)
	var active, maxActive int32
	r.oa.fireHook = func() {
		n := atomic.AddInt32(&active, 1)
		for {
			m := atomic.LoadInt32(&maxActive)
			if n <= m || atomic.CompareAndSwapInt32(&maxActive, m, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	r.co.hook = func() { atomic.AddInt32(&active, -1) }
	// Created planned directly: Submit's own busy-check is not what is under test.
	for i := 0; i < 4; i++ {
		c := &storage.Campaign{TechniqueID: "T1059.001", InjectID: "low", TargetHost: "canary-01", Status: StatusPlanned,
			Mode: ModeExecute, InitiatedBy: "a", Metadata: map[string]any{}}
		_ = r.st.InsertCampaign(context.Background(), c)
		r.o.spawn(c.ID)
	}
	r.o.Wait()
	if maxActive != 1 {
		t.Errorf("max simultaneous campaigns on one host = %d, want 1", maxActive)
	}
	for _, c := range r.st.camps {
		if c.Status != StatusCompleted {
			t.Errorf("campaign %s ended %s (waiting for the host must not abort)", c.ID, c.Status)
		}
	}
}

func TestMaxConcurrentAcrossHosts(t *testing.T) {
	r := newRig(t, func(o *Options) { o.MaxConcurrent = 1 })
	var active, maxActive int32
	r.oa.fireHook = func() {
		n := atomic.AddInt32(&active, 1)
		for {
			m := atomic.LoadInt32(&maxActive)
			if n <= m || atomic.CompareAndSwapInt32(&maxActive, m, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	r.co.hook = func() { atomic.AddInt32(&active, -1) }
	for _, h := range []string{"canary-01", "canary-02", "canary-01", "canary-02"} {
		c := &storage.Campaign{TechniqueID: "T1059.001", InjectID: "low", TargetHost: h, Status: StatusPlanned,
			Mode: ModeExecute, InitiatedBy: "a", Metadata: map[string]any{}}
		_ = r.st.InsertCampaign(context.Background(), c)
		r.o.spawn(c.ID)
	}
	r.o.Wait()
	if maxActive != 1 {
		t.Errorf("max concurrent = %d, want 1", maxActive)
	}
}

func TestRunWhileWaitingForHostHonoursCancellation(t *testing.T) {
	r := newRig(t, nil)
	rel, err := r.o.acquireHost(context.Background(), "canary-01") // occupy the host
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	c := &storage.Campaign{TechniqueID: "T1059.001", InjectID: "low", TargetHost: "canary-01", Status: StatusPlanned,
		Mode: ModeExecute, InitiatedBy: "a", Metadata: map[string]any{}}
	_ = r.st.InsertCampaign(context.Background(), c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := r.o.Run(ctx, c.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
	if r.st.get(c.ID).Status != StatusPlanned || r.log.count("fire") != 0 {
		t.Error("campaign must stay planned if it never got its turn")
	}
}

// ---- recovery, queue, misc ----

func TestRecoverOrphans(t *testing.T) {
	r := newRig(t, nil)
	mk := func(updated time.Time, status string) uuid.UUID {
		c := &storage.Campaign{TechniqueID: "T1", InjectID: "low", TargetHost: "h", Status: StatusPlanned,
			Mode: ModeExecute, InitiatedBy: "x", Metadata: map[string]any{}}
		_ = r.st.InsertCampaign(context.Background(), c)
		r.st.setStatus(c.ID, status, updated)
		return c.ID
	}
	stale := mk(fixedNow.Add(-2*time.Hour), StatusRunning)
	fresh := mk(fixedNow.Add(-time.Minute), StatusRunning)
	done := mk(fixedNow.Add(-5*time.Hour), StatusCompleted)
	n, err := r.o.RecoverOrphans(context.Background(), 30*time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if r.st.get(stale).Status != StatusError || r.st.get(fresh).Status != StatusRunning || r.st.get(done).Status != StatusCompleted {
		t.Errorf("statuses: %s %s %s", r.st.get(stale).Status, r.st.get(fresh).Status, r.st.get(done).Status)
	}
	if !r.au.has("campaign_error") {
		t.Error("not audited")
	}
}

func TestQueueItemMarkedConsumed(t *testing.T) {
	r := newRig(t, nil)
	id := uuid.New()
	r.submit(t, func(q *SubmitRequest) { q.QueueItemID = &id })
	r.o.Wait()
	if r.st.items[id] != "consumed" {
		t.Errorf("items = %v", r.st.items)
	}
}

func TestStoreInsertErrorSurfaces(t *testing.T) {
	r := newRig(t, nil)
	r.st.insErr = errors.New("db")
	if err := r.submitErr(SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice}); err == nil {
		t.Error("insert error swallowed")
	}
	r.o.Wait()
	if r.log.count("fire") != 0 {
		t.Error("fired without a stored campaign")
	}
}

func TestNilPublisherAndDefaults(t *testing.T) {
	r := newRig(t, nil)
	r.o.d.Publisher = nil
	r.submit(t, nil)
	r.o.Wait()
	o := New(r.o.d, Options{})
	if o.opt.ExecutionTimeout != defaultExecWait || o.opt.PollInterval != defaultPoll || o.opt.MaxConcurrent != defaultMaxConc ||
		o.opt.MeasureMargin <= o.opt.IngestionGrace || time.Since(o.opt.Now()) > time.Second {
		t.Errorf("defaults = %+v", o.opt)
	}
	if err := o.opt.Sleep(context.Background(), time.Millisecond); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := o.opt.Sleep(ctx, time.Hour); err == nil {
		t.Error("default Sleep ignores cancellation")
	}
	_ = o.Shutdown(context.Background())
}

// ---- coverage frontier ----

// fakeCoverage records what the orchestrator hands the frontier and the status
// the campaign had at that moment (it must still be "running").
type fakeCoverage struct {
	st       *fakeStore
	mu       sync.Mutex
	err      error
	verdicts []string
	spec     []string
	status   []string
}

func (f *fakeCoverage) Record(_ context.Context, v *storage.Verdict, spec catalog.InjectSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verdicts, f.spec = append(f.verdicts, v.Verdict), append(f.spec, spec.ID)
	f.status = append(f.status, f.st.get(v.CampaignID).Status)
	return f.err
}

func TestVerdictIsRecordedInTheFrontierBeforeTheCampaignCompletes(t *testing.T) {
	r := newRig(t, nil)
	r.co.verdict = "miss"
	res := r.submit(t, nil)
	r.o.Wait()
	if len(r.cov.verdicts) != 1 || r.cov.verdicts[0] != "miss" || r.cov.spec[0] != "low" {
		t.Fatalf("recorded = %v %v", r.cov.verdicts, r.cov.spec)
	}
	if r.cov.status[0] != StatusRunning {
		t.Errorf("campaign was %q when the frontier was updated: a mission polling for completion could re-plan on stale coverage", r.cov.status[0])
	}
	if r.st.get(res.Campaign.ID).Status != StatusCompleted {
		t.Error("campaign not completed")
	}
}

func TestFrontierFailureNeverUndoesTheVerdict(t *testing.T) {
	r := newRig(t, nil)
	r.co.verdict = "detected"
	r.cov.err = errors.New("db down")
	res := r.submit(t, nil)
	r.o.Wait()
	if c := r.st.get(res.Campaign.ID); c.Status != StatusCompleted || c.Verdict == nil || *c.Verdict != "detected" {
		t.Errorf("campaign = %+v", c)
	}
	if !r.au.has("coverage_failed") {
		t.Error("failure must be audited")
	}
}

func TestDryRunIsNotRecordedAsTested(t *testing.T) {
	r := newRig(t, nil)
	r.submit(t, func(q *SubmitRequest) { q.DryRun = true })
	r.o.Wait()
	if len(r.cov.verdicts) != 0 {
		t.Errorf("a dry run has no verdict, got %v", r.cov.verdicts)
	}
}

func TestImplantMarkerFromTheAtomicTestingReachesTheCorrelator(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireRaw = map[string]any{"atomic_testing_id": "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"}
	r.submit(t, nil)
	r.o.Wait()
	if got := r.co.reqs[0].Marker; got != "oaev-implant-6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95-agent-" {
		t.Errorf("marker = %q", got)
	}
}

func TestNoMarkerWhenTheAtomicIDIsMissingOrSuspicious(t *testing.T) {
	for _, raw := range []map[string]any{nil, {"atomic_testing_id": `x" OR 1=1`}, {"atomic_testing_id": 7}} {
		r := newRig(t, nil)
		r.oa.fireRaw = raw
		r.submit(t, nil)
		r.o.Wait()
		if got := r.co.reqs[0].Marker; got != "" {
			t.Errorf("raw %v produced marker %q", raw, got)
		}
	}
}

func TestMeasureModeHasNoMarker(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireRaw = map[string]any{"atomic_testing_id": "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"}
	r.submit(t, func(q *SubmitRequest) { q.Mode = ModeMeasure })
	r.o.Wait()
	if got := r.co.reqs[0].Marker; got != "" {
		t.Errorf("measure mode fires nothing, marker = %q", got)
	}
}

// ---- OpenAEV expectations write-back ----

type fakeExpectations struct {
	mu    sync.Mutex
	err   error
	n     int
	ids   []string
	verds []string
}

func (f *fakeExpectations) Report(_ context.Context, id string, v *storage.Verdict) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids, f.verds = append(f.ids, id), append(f.verds, v.Verdict)
	return f.n, f.err
}

func TestExecutedVerdictIsAnsweredInOpenAEV(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireRaw = map[string]any{"atomic_testing_id": "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"}
	r.co.verdict, r.exp.n = "detected", 2
	r.submit(t, nil)
	r.o.Wait()
	if len(r.exp.ids) != 1 || r.exp.ids[0] != "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95" || r.exp.verds[0] != "detected" {
		t.Fatalf("reported = %v %v", r.exp.ids, r.exp.verds)
	}
	if !r.au.has("expectations_answered") {
		t.Error("answer not audited")
	}
}

func TestExpectationFailureNeverUndoesTheVerdict(t *testing.T) {
	r := newRig(t, nil)
	r.oa.fireRaw = map[string]any{"atomic_testing_id": "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"}
	r.co.verdict, r.exp.err = "miss", errors.New("HTTP 403")
	res := r.submit(t, nil)
	r.o.Wait()
	if c := r.st.get(res.Campaign.ID); c.Status != StatusCompleted || *c.Verdict != "miss" {
		t.Errorf("campaign = %+v", c)
	}
	if !r.au.has("expectations_failed") {
		t.Error("failure not audited")
	}
}

func TestNothingIsReportedWithoutAnAtomicTestingOrAVerdict(t *testing.T) {
	r := newRig(t, nil) // no atomic id returned
	r.submit(t, nil)
	r.o.Wait()
	r2 := newRig(t, nil)
	r2.oa.fireRaw = map[string]any{"atomic_testing_id": "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"}
	r2.submit(t, func(q *SubmitRequest) { q.DryRun = true })
	r2.o.Wait()
	r3 := newRig(t, nil)
	r3.submit(t, func(q *SubmitRequest) { q.Mode = ModeMeasure })
	r3.o.Wait()
	if len(r.exp.ids)+len(r2.exp.ids)+len(r3.exp.ids) != 0 {
		t.Errorf("reported %v %v %v", r.exp.ids, r2.exp.ids, r3.exp.ids)
	}
}

// ---- SOC governor ----

type fakeGovernor struct {
	mu       sync.Mutex
	admitErr error
	winErr   error
	admits   []string
	windows  []bool
}

func (f *fakeGovernor) Admit(_ context.Context, host, mode string, dry bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.admits = append(f.admits, fmt.Sprintf("%s/%s/%v", host, mode, dry))
	return f.admitErr
}
func (f *fakeGovernor) CheckWindow(real bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.windows = append(f.windows, real)
	return f.winErr
}

func TestGovernorRefusalCreatesNoCampaignAndIsAudited(t *testing.T) {
	r := newRig(t, nil)
	r.gov.admitErr = fmt.Errorf("%w: 30 of 30", governor.ErrRateLimited)
	err := r.submitErr(SubmitRequest{InjectID: "low", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice})
	if !errors.Is(err, governor.ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
	if len(r.st.camps) != 0 || len(r.oa.fires) != 0 {
		t.Errorf("a refused submission left state: campaigns=%d fired=%d", len(r.st.camps), len(r.oa.fires))
	}
	if !r.au.has("submit_refused") {
		t.Errorf("refusal not audited: %v", r.au.entries)
	}
	if len(r.gov.admits) != 1 || r.gov.admits[0] != "canary-01/execute/false" {
		t.Errorf("admits = %v", r.gov.admits)
	}
}

func TestWindowIsCheckedAgainBeforeStartingAndCampaignStaysPlanned(t *testing.T) {
	r := newRig(t, nil)
	r.gate.needs = func(catalog.InjectSpec, string, bool) bool { return true } // the decision can come much later
	res := r.submit(t, func(q *SubmitRequest) { q.InjectID = "high" })
	r.gov.winErr = fmt.Errorf("%w (now Sat 03:00 UTC)", governor.ErrOutsideWindow)
	err := r.o.Run(context.Background(), res.Campaign.ID)
	if !errors.Is(err, governor.ErrOutsideWindow) {
		t.Fatalf("Run err = %v", err)
	}
	if c := r.st.get(res.Campaign.ID); c.Status != StatusPlanned || len(r.oa.fires) != 0 {
		t.Errorf("status=%s fired=%d: a campaign outside the window must wait, untouched", c.Status, len(r.oa.fires))
	}
	r.gov.winErr = nil
	if err := r.o.Run(context.Background(), res.Campaign.ID); err != nil {
		t.Fatalf("inside the window it must run: %v", err)
	}
	if last := r.gov.windows[len(r.gov.windows)-1]; !last {
		t.Error("a real execution must be checked as real")
	}
}

func TestDryRunAndMeasureAreNotCheckedAsReal(t *testing.T) {
	r := newRig(t, nil)
	r.submit(t, func(q *SubmitRequest) { q.DryRun = true })
	r.o.Wait()
	for _, w := range r.gov.windows {
		if w {
			t.Error("a dry run was checked as a real execution")
		}
	}
}

// TestSubmitBudgetHoldsUnderConcurrentSubmissions drives the governor's hourly
// budget from many goroutines at once. The budget check and the insert it counts
// must be atomic: otherwise all submissions read "budget left" before any has
// inserted its campaign, and all slip through (a TOCTOU race).
func TestSubmitBudgetHoldsUnderConcurrentSubmissions(t *testing.T) {
	r := newRig(t, nil)
	// A real governor with an hourly budget of 3, counting the fake store's
	// campaigns. The insert sleeps a little so a campaign stays invisible to the
	// governor's count for a while: without the lock every submit counts "0 so
	// far" and all slip through; with it, each insert is counted before the next
	// check runs.
	r.st.insertHook = func() { time.Sleep(5 * time.Millisecond) }
	r.o.d.Governor = governor.New(r.st, governor.Options{MaxPerHour: 3, Now: func() time.Time { return fixedNow }})

	// "high" needs approval, so an admitted submit stays planned and never spawns
	// a run: this isolates admission from execution.
	const n = 12
	var wg sync.WaitGroup
	var admitted, refused int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.o.Submit(context.Background(),
				SubmitRequest{InjectID: "high", TargetHost: "canary-01", Mode: ModeExecute, Actor: alice})
			switch {
			case err == nil:
				atomic.AddInt32(&admitted, 1)
			case errors.Is(err, governor.ErrRateLimited):
				atomic.AddInt32(&refused, 1)
			default:
				t.Errorf("unexpected submit error: %v", err)
			}
		}()
	}
	wg.Wait()
	r.o.Wait()

	if admitted != 3 || refused != n-3 {
		t.Fatalf("admitted=%d refused=%d, want 3 admitted and %d refused: the budget must hold under concurrency", admitted, refused, n-3)
	}
	if got := len(r.st.camps); got != 3 {
		t.Errorf("stored %d campaigns, want exactly the 3 admitted ones", got)
	}
}
