package agent

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/storage"
)

func startOfDayUTC(now time.Time) time.Time {
	t := now.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// dailyQuotaExhausted checks the cross-mission UTC-day LLM token quota,
// reserving the largest single call seen so far so a call cannot overshoot it.
func (m *Manager) dailyQuotaExhausted(ctx context.Context, reserve int) (bool, error) {
	if m.opt.DailyTokenQuota <= 0 {
		return false, nil
	}
	us, ok := m.st.(llmUsageStore)
	if !ok {
		return false, nil
	}
	sum, err := us.SumLLMUsageSince(context.WithoutCancel(ctx), startOfDayUTC(m.opt.Now()))
	if err != nil {
		return false, fmt.Errorf("agent: sum llm usage: %w", err)
	}
	spent := sum.TokensIn + sum.TokensOut
	return spent >= m.opt.DailyTokenQuota || (reserve > 0 && spent+reserve > m.opt.DailyTokenQuota), nil
}

// recordPlannerUsage persists one row per attempted LLM call (including failed
// profiles and calls whose answer was unusable). Never stores prompts or keys.
func (m *Manager) recordPlannerUsage(ctx context.Context, missionID uuid.UUID, d Decision, callErr error) {
	us, ok := m.st.(llmUsageStore)
	if !ok {
		return
	}
	attempts := d.Attempts
	if len(attempts) == 0 {
		if d.Tokens.In == 0 && d.Tokens.Out == 0 && d.Tokens.CostUSD == 0 && d.Planner == "" {
			return
		}
		profile := d.Profile
		if profile == "" {
			profile = d.Planner
		}
		attempts = []UsageAttempt{{Profile: profile, Model: d.Model, Tokens: d.Tokens, OK: callErr == nil}}
	}
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, a := range attempts {
		profile := a.Profile
		if profile == "" {
			profile = d.Planner
		}
		u := &storage.LLMUsage{MissionID: &missionID, Profile: profile, Model: a.Model,
			TokensIn: a.Tokens.In, TokensOut: a.Tokens.Out, CostUSD: a.Tokens.CostUSD, OK: a.OK}
		if err := us.RecordLLMUsage(bg, u); err != nil {
			slog.Warn("agent: record llm usage", "mission", missionID, "err", err)
		}
	}
}
