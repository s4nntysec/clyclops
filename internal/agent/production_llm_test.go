package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func profileServer(t *testing.T, status int, reply any, calls *atomic.Int32, seenKey *atomic.Value) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		if seenKey != nil {
			seenKey.Store(r.Header.Get("x-api-key"))
		}
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestLLMPoolFailsOverAndAggregatesUsageAndCost(t *testing.T) {
	var c1, c2 atomic.Int32
	var k1, k2 atomic.Value
	bad := map[string]any{"content": []any{}, "usage": map[string]any{"input_tokens": 10, "output_tokens": 5}}
	good := toolReply(map[string]any{"action": "run", "inject_id": "psh", "rationale": "ok"})
	good["usage"] = map[string]any{"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 20, "cache_creation_input_tokens": 10}
	u1 := profileServer(t, 200, bad, &c1, &k1)
	u2 := profileServer(t, 200, good, &c2, &k2)

	pool, err := NewLLMPool([]LLMProfile{
		{Name: "primary", APIKey: "key-one", Model: "m1", BaseURL: u1, InputCostPerMillionUSD: 10, OutputCostPerMillionUSD: 20},
		{Name: "local", APIKey: "key-two", Model: "m2", BaseURL: u2, InputCostPerMillionUSD: 3, OutputCostPerMillionUSD: 15},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pool.Name() != "llm:primary,local" || !pool.UsesLLM() || len(pool.ProfileNames()) != 2 {
		t.Errorf("pool metadata = %s %v", pool.Name(), pool.ProfileNames())
	}
	d, err := pool.Next(context.Background(), State{Goal: "g", Candidates: []Candidate{{ID: "psh"}}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Action != ActionRun || d.InjectID != "psh" || d.Profile != "local" || d.Model != "m2" || d.Planner != "llm" {
		t.Errorf("decision = %+v", d)
	}
	if d.Tokens.In != 140 || d.Tokens.Out != 55 { // failed primary 10/5 + good local 130/50
		t.Errorf("tokens = %+v", d.Tokens)
	}
	wantCost := (10*10 + 5*20 + 130*3 + 50*15) / 1e6
	if math.Abs(d.Tokens.CostUSD-wantCost) > 1e-12 {
		t.Errorf("cost = %.9f, want %.9f", d.Tokens.CostUSD, wantCost)
	}
	if len(d.Attempts) != 2 || d.Attempts[0].OK || d.Attempts[0].Profile != "primary" || !d.Attempts[1].OK || d.Attempts[1].Profile != "local" {
		t.Errorf("attempts = %+v", d.Attempts)
	}
	if c1.Load() != 1 || c2.Load() != 1 || k1.Load() != "key-one" || k2.Load() != "key-two" {
		t.Errorf("calls/keys = %d %d %v %v", c1.Load(), c2.Load(), k1.Load(), k2.Load())
	}
}

func TestLLMPoolAllFailReturnsSpendAndNeverLeaksKeys(t *testing.T) {
	var c1, c2 atomic.Int32
	bad1 := map[string]any{"content": []any{}, "usage": map[string]any{"input_tokens": 11, "output_tokens": 2}}
	bad2 := map[string]any{"error": "down"}
	u1 := profileServer(t, 200, bad1, &c1, nil)
	u2 := profileServer(t, 500, bad2, &c2, nil)
	pool, _ := NewLLMPool([]LLMProfile{
		{Name: "a", APIKey: "very-secret-a", Model: "m", BaseURL: u1},
		{Name: "b", APIKey: "very-secret-b", Model: "m", BaseURL: u2},
	})
	d, err := pool.Next(context.Background(), State{})
	if err == nil || !strings.Contains(err.Error(), "a:") || !strings.Contains(err.Error(), "b:") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "very-secret") {
		t.Errorf("key leaked: %v", err)
	}
	if d.Tokens.In != 11 || d.Tokens.Out != 2 || len(d.Attempts) != 2 || d.Attempts[0].OK || d.Attempts[1].OK {
		t.Errorf("decision = %+v", d)
	}
	if c1.Load() != 1 || c2.Load() != 1 {
		t.Errorf("calls = %d %d", c1.Load(), c2.Load())
	}
}

func TestLLMPoolDoesNotFailOverAfterContextCancel(t *testing.T) {
	var c1, c2 atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c1.Add(1)
		cancel() // the caller aborts while the first profile is answering
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{}, "usage": map[string]any{"input_tokens": 5, "output_tokens": 1}})
	}))
	defer srv1.Close()
	u2 := profileServer(t, 200, toolReply(map[string]any{"action": "stop", "rationale": "x"}), &c2, nil)
	pool, _ := NewLLMPool([]LLMProfile{
		{Name: "a", APIKey: "k", Model: "m", BaseURL: srv1.URL},
		{Name: "b", APIKey: "k", Model: "m", BaseURL: u2},
	})
	d, err := pool.Next(ctx, State{})
	if err == nil || len(d.Attempts) != 1 {
		t.Errorf("d=%+v err=%v", d, err)
	}
	if c1.Load() != 1 || c2.Load() != 0 {
		t.Errorf("after cancel calls = %d %d (want 1, 0)", c1.Load(), c2.Load())
	}
}

func TestLLMPoolValidation(t *testing.T) {
	if _, err := NewLLMPool(nil); err == nil {
		t.Error("empty pool accepted")
	}
	if _, err := NewLLMPool([]LLMProfile{{Name: "a", APIKey: "", BaseURL: "https://x"}}); err == nil {
		t.Error("missing key accepted")
	}
	if _, err := NewLLMPool([]LLMProfile{{Name: "a", APIKey: "k", InputCostPerMillionUSD: -1, BaseURL: "https://x"}}); err == nil {
		t.Error("negative cost accepted")
	}
}

func TestMissionStopsWithinCostBudget(t *testing.T) {
	tok := Tokens{In: 1000, Out: 500, CostUSD: 0.4}
	pl := &scripted{decisions: []Decision{
		{Action: ActionRun, InjectID: "psh", Tokens: tok},
		{Action: ActionRun, InjectID: "whoami", Tokens: tok},
	}}
	r := newRig(pl, defaultCat, Options{})
	mis, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 5; s.Budget.MaxCostUSD = 0.75 }))
	if err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if m.Status != StatusExhausted || m.StopReason == nil || !strings.Contains(*m.StopReason, "cost budget") || pl.calls != 1 {
		t.Fatalf("status=%s reason=%v calls=%d", m.Status, m.StopReason, pl.calls)
	}
	if got, _ := m.Usage["cost_usd"].(float64); math.Abs(got-0.4) > 1e-9 {
		t.Errorf("usage = %v", m.Usage)
	}
	for _, bad := range []float64{-0.1, HardMaxCostUSD + 1, math.NaN(), math.Inf(1)} {
		if _, err := NormalizeBudget(Budget{MaxCostUSD: bad}); !errors.Is(err, ErrInvalid) {
			t.Errorf("max_cost_usd=%v accepted: %v", bad, err)
		}
	}
}

func TestDailyTokenQuotaStopsBeforeAnotherCall(t *testing.T) {
	pl := &scripted{usesLLM: true, decisions: []Decision{
		{Action: ActionRun, InjectID: "psh", Tokens: Tokens{In: 500, Out: 100}},
		{Action: ActionRun, InjectID: "whoami", Tokens: Tokens{In: 500, Out: 100}},
	}}
	r := newRig(pl, defaultCat, Options{DailyTokenQuota: 1000})
	mis, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 5 }))
	if err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if m.Status != StatusExhausted || m.StopReason == nil || !strings.Contains(*m.StopReason, "daily LLM token quota") {
		t.Fatalf("status=%s reason=%v", m.Status, m.StopReason)
	}
	if pl.calls != 1 {
		t.Errorf("calls = %d, want 1", pl.calls)
	}
	if len(r.st.usage) != 1 || r.st.usage[0].TokensIn != 500 || r.st.usage[0].TokensOut != 100 {
		t.Errorf("usage rows = %+v", r.st.usage)
	}
}

func TestHistoryIsCompactedToWindowWithEarlierSummary(t *testing.T) {
	var hist []StepRecord
	for i := 0; i < HistoryWindow+4; i++ {
		hist = append(hist, StepRecord{Seq: i + 1, InjectID: "psh", Outcome: "miss", GapTypes: []string{"rule_gap"}})
	}
	recent, earlier := compactHistory(hist, HistoryWindow)
	if len(recent) != HistoryWindow || recent[0].Seq != 5 {
		t.Errorf("recent len=%d first=%d", len(recent), recent[0].Seq)
	}
	if !strings.Contains(earlier, "4 step(s)") || !strings.Contains(earlier, "4 miss") || !strings.Contains(earlier, "4 rule_gap") {
		t.Errorf("earlier = %q", earlier)
	}
	same, none := compactHistory(hist[:3], HistoryWindow)
	if len(same) != 3 || none != "" {
		t.Errorf("short history must not compact: %d %q", len(same), none)
	}
}

func TestPlannerFailureRecordsUsageAttemptsViaStore(t *testing.T) {
	pool, err := NewLLMPool([]LLMProfile{{Name: "a", APIKey: "k", Model: "m", BaseURL: "http://127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(&scripted{}, defaultCat, Options{})
	r.m.planner = pool
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxFailures = 1 }))
	m := final(t, r, mis.ID)
	if m.Status != StatusError || len(r.st.usage) == 0 {
		t.Errorf("status=%s usage=%+v", m.Status, r.st.usage)
	}
	if len(r.st.usage) > 0 && (r.st.usage[0].OK || r.st.usage[0].Profile != "a" || *r.st.usage[0].MissionID != mis.ID) {
		t.Errorf("row = %+v", r.st.usage[0])
	}
}

// perHostPlanner is a concurrency-safe planner for missions running in parallel.
type perHostPlanner struct {
	mu      sync.Mutex
	decides map[string][]Decision
}

func (p *perHostPlanner) Name() string { return "per-host" }
func (p *perHostPlanner) Next(_ context.Context, st State) (Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.decides[st.TargetHost]
	if len(q) == 0 {
		return Decision{Action: ActionStop}, nil
	}
	p.decides[st.TargetHost] = q[1:]
	return q[0], nil
}

func TestWorkerPoolRunsTwoHostsConcurrentlyAndClaimsOnce(t *testing.T) {
	r := newRig(&scripted{}, defaultCat, Options{})
	pl := &perHostPlanner{decides: map[string][]Decision{
		"canary-01": {{Action: ActionRun, InjectID: "psh", Rationale: "one"}, {Action: ActionStop}},
		"canary-02": {{Action: ActionRun, InjectID: "psh", Rationale: "two"}, {Action: ActionStop}},
	}}
	r.m = New(r.st, r.run, defaultCat, pl, r.au, Options{Scope: r.m.opt.Scope, PollInterval: time.Millisecond, Workers: 2, MaxMissions: 2})
	r.run.entered = make(chan struct{}, 2)
	r.run.release = make(chan struct{})
	ctx := context.Background()
	m1, err := r.m.Start(ctx, req(func(s *StartRequest) { s.TargetHost = "canary-01" }))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := r.m.Start(ctx, req(func(s *StartRequest) { s.TargetHost = "canary-02" }))
	if err != nil {
		t.Fatal(err)
	}
	// Both workers must enter Submit before either campaign completes; if
	// execution were serialised the second signal would never arrive.
	for i := 0; i < 2; i++ {
		select {
		case <-r.run.entered:
		case <-time.After(2 * time.Second):
			close(r.run.release)
			t.Fatalf("only %d host(s) reached the runner concurrently", i)
		}
	}
	close(r.run.release)
	r.m.Wait()
	for _, id := range []uuid.UUID{m1.ID, m2.ID} {
		m, _ := r.st.GetMission(ctx, id)
		if m.Status != StatusCompleted {
			t.Errorf("mission %s status=%s reason=%v", m.ID, m.Status, m.StopReason)
		}
		in := r.st.intentsOf(id)
		if len(in) != 1 || in[0].Status != "done" || in[0].CampaignID == nil || in[0].ClaimedBy == nil {
			t.Errorf("intents = %+v", in)
		}
	}
	if len(r.run.submits) != 2 {
		t.Errorf("submits = %d, want 2", len(r.run.submits))
	}
}
