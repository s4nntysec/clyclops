package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTokenBudgetStopsBeforeTheCallThatWouldCrossIt(t *testing.T) {
	// each call costs 400 tokens; the cap is 1000, so a third call (800+400 > 1000) must not happen
	tok := Tokens{In: 300, Out: 100}
	pl := &scripted{decisions: []Decision{
		{Action: ActionRun, InjectID: "psh", Tokens: tok}, {Action: ActionRun, InjectID: "whoami", Tokens: tok}, {Action: ActionRun, InjectID: "dll", Tokens: tok}}}
	r := newRig(pl, defaultCat, Options{})
	mis, err := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 5; s.Budget.MaxTokens = 1000 }))
	if err != nil {
		t.Fatal(err)
	}
	m := final(t, r, mis.ID)
	if m.Status != StatusExhausted || m.StopReason == nil || !strings.Contains(*m.StopReason, "token budget") || pl.calls != 2 {
		t.Fatalf("status=%s reason=%v calls=%d", m.Status, m.StopReason, pl.calls)
	}
	if num(m.Usage["tokens_in"]) != 600 || num(m.Usage["tokens_out"]) != 200 || num(m.Usage["tokens_total"]) != 800 {
		t.Errorf("usage = %v", m.Usage)
	}
}

func TestTokensAreCountedEvenWhenTheAnswerIsUnusable(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: "explode", Tokens: Tokens{In: 900, Out: 50}}}}
	r := newRig(pl, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxTokens = 1000 }))
	m := final(t, r, mis.ID)
	if num(m.Usage["tokens_total"]) != 950 || m.Status != StatusExhausted {
		t.Errorf("status=%s usage=%v", m.Status, m.Usage)
	}
}

func TestHeuristicPlannerIsNeverLimitedByTokens(t *testing.T) {
	r := newRig(&scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh"}}}, defaultCat, Options{})
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxTokens = 1000 }))
	if m := final(t, r, mis.ID); m.Status != StatusCompleted || num(m.Usage["tokens_total"]) != 0 {
		t.Errorf("status=%s usage=%v", m.Status, m.Usage)
	}
}

func TestMissionEndsWithAFactualSummary(t *testing.T) {
	pl := &scripted{decisions: []Decision{{Action: ActionRun, InjectID: "psh", Tokens: Tokens{In: 10, Out: 5}}, {Action: ActionRun, InjectID: "whoami"}}}
	r := newRig(pl, defaultCat, Options{})
	r.run.verdicts["whoami"] = "miss"
	mis, _ := r.m.Start(context.Background(), req(func(s *StartRequest) { s.Budget.MaxSteps = 2 }))
	m := final(t, r, mis.ID)
	s, _ := m.Usage["summary"].(string)
	for _, want := range []string{"2 step(s)", "1 detected", "1 miss", "15 LLM tokens", "Ended: step budget used"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
}

func TestSummarizeListsGapTypesSorted(t *testing.T) {
	s := summarize([]StepRecord{{Outcome: "miss", GapTypes: []string{"rule_gap", "telemetry_gap"}}, {Outcome: "miss", GapTypes: []string{"rule_gap"}}},
		usage{}, "planner stopped")
	if !strings.Contains(s, "2 miss") || !strings.Contains(s, "gaps found: 2 rule_gap, 1 telemetry_gap") || strings.Contains(s, "LLM tokens") {
		t.Errorf("summary = %q", s)
	}
	if got := summarize(nil, usage{}, "x"); !strings.HasPrefix(got, "0 step(s).") {
		t.Errorf("empty = %q", got)
	}
}

func TestBudgetTokensDefaultAndLimits(t *testing.T) {
	b, err := NormalizeBudget(Budget{})
	if err != nil || b.MaxTokens != DefaultMaxTokens {
		t.Fatalf("%+v %v", b, err)
	}
	for _, n := range []int{-1, 999, HardMaxTokens + 1} {
		if _, err := NormalizeBudget(Budget{MaxTokens: n}); !errors.Is(err, ErrInvalid) {
			t.Errorf("max_tokens=%d accepted: %v", n, err)
		}
	}
}

func TestOpenAICompatibleReportsTokenUsage(t *testing.T) {
	reply := toolReply(map[string]any{"action": "run", "inject_id": "psh", "rationale": "x"})
	reply["usage"] = map[string]any{"prompt_tokens": 1234, "completion_tokens": 56}
	a := llmServer(t, 200, reply, nil)
	d, err := a.Next(context.Background(), State{Candidates: []Candidate{{ID: "psh"}}})
	if err != nil || d.Tokens.In != 1234 || d.Tokens.Out != 56 {
		t.Fatalf("%+v %v", d, err)
	}
	// no tool call: the answer is an error but the spend is still reported
	bad := map[string]any{"choices": []any{}, "usage": map[string]any{"prompt_tokens": 700, "completion_tokens": 9}}
	a2 := llmServer(t, 200, bad, nil)
	d, err = a2.Next(context.Background(), State{Candidates: []Candidate{{ID: "psh"}}})
	if err == nil || d.Tokens.In != 700 {
		t.Fatalf("%+v %v", d, err)
	}
	// negative or missing usage never reduces the count
	neg := toolReply(map[string]any{"action": "stop", "rationale": "x"})
	neg["usage"] = map[string]any{"prompt_tokens": -5, "completion_tokens": -1}
	d, _ = llmServer(t, 200, neg, nil).Next(context.Background(), State{})
	if d.Tokens.In != 0 || d.Tokens.Out != 0 {
		t.Errorf("%+v", d.Tokens)
	}
}

// num reads a usage counter whether the store kept it as an int (fake) or a JSON number (Postgres).
func num(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	}
	return -1
}
