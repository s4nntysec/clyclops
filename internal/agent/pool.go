package agent

import (
	"context"
	"fmt"
	"strings"
)

// LLMPool is a Planner that tries configured LLM profiles in order until one
// answers. Failed profiles still report any tokens they spent, so budgets and
// llm_usage count every call (including failover attempts). It never retries
// a profile in the same round and never logs keys or prompts.
type LLMPool struct {
	profiles []*OpenAICompatible
}

// NewLLMPool builds a failover pool from profiles in priority order.
func NewLLMPool(profiles []LLMProfile) (*LLMPool, error) {
	if len(profiles) == 0 {
		return nil, fmt.Errorf("agent: at least one LLM profile is required")
	}
	p := &LLMPool{}
	for _, prof := range profiles {
		a, err := NewOpenAICompatibleProfile(prof)
		if err != nil {
			return nil, fmt.Errorf("agent: llm profile %q: %w", prof.Name, err)
		}
		p.profiles = append(p.profiles, a)
	}
	return p, nil
}

// Name implements Planner.
func (p *LLMPool) Name() string {
	names := make([]string, 0, len(p.profiles))
	for _, a := range p.profiles {
		names = append(names, a.profileName())
	}
	return "llm:" + strings.Join(names, ",")
}

// UsesLLM tells the mission loop that daily token quota and llm_usage apply.
func (p *LLMPool) UsesLLM() bool { return true }

// ProfileNames returns the configured chain in order (for logs/UI).
func (p *LLMPool) ProfileNames() []string {
	out := make([]string, 0, len(p.profiles))
	for _, a := range p.profiles {
		out = append(out, a.profileName())
	}
	return out
}

// Next implements Planner with ordered failover.
func (p *LLMPool) Next(ctx context.Context, s State) (Decision, error) {
	var total Tokens
	var attempts []UsageAttempt
	var errs []string
	var last *OpenAICompatible
	for _, a := range p.profiles {
		last = a
		d, err := a.Next(ctx, s)
		attempts = append(attempts, UsageAttempt{Profile: a.profileName(), Model: a.model, Tokens: d.Tokens, OK: err == nil})
		total.In += d.Tokens.In
		total.Out += d.Tokens.Out
		total.CostUSD += d.Tokens.CostUSD
		if err == nil {
			d.Tokens, d.Planner, d.Profile, d.Model, d.Attempts = total, "llm", a.profileName(), a.model, attempts
			return d, nil
		}
		errs = append(errs, a.profileName()+": "+err.Error())
		if ctx.Err() != nil {
			break // caller aborted: do not fail over to another provider
		}
	}
	out := Decision{Tokens: total, Planner: "llm", Attempts: attempts}
	if last != nil {
		out.Profile, out.Model = last.profileName(), last.model
	}
	return out, fmt.Errorf("agent: all LLM profiles failed: %s", strings.Join(errs, "; "))
}
