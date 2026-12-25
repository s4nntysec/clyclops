package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// outcomeThrottled marks a step the SOC governor refused before anything started.
const outcomeThrottled = "throttled"

var blastRank = map[string]int{"low": 1, "medium": 2, "high": 3}

type usage struct {
	Steps, Calls, Rejected, Failures int
	TokensIn, TokensOut, MaxCall     int     // LLM tokens; MaxCall is the largest single call so far
	CostUSD, MaxCallCost             float64 // estimated LLM cost; MaxCallCost is the largest single call so far
	Summary                          string  // deterministic end-of-mission report
}

func (u usage) m() map[string]any {
	out := map[string]any{"steps": u.Steps, "planner_calls": u.Calls, "rejected_decisions": u.Rejected, "consecutive_failures": u.Failures,
		"tokens_in": u.TokensIn, "tokens_out": u.TokensOut, "tokens_total": u.TokensIn + u.TokensOut}
	if u.CostUSD > 0 {
		out["cost_usd"] = u.CostUSD
	}
	if u.Summary != "" {
		out["summary"] = u.Summary
	}
	return out
}

// addTokens accounts one planner call (all profiles it tried).
func (u *usage) addTokens(t Tokens) {
	u.TokensIn += t.In
	u.TokensOut += t.Out
	u.CostUSD += t.CostUSD
	if n := t.In + t.Out; n > u.MaxCall {
		u.MaxCall = n
	}
	if t.CostUSD > u.MaxCallCost {
		u.MaxCallCost = t.CostUSD
	}
}

// tokensExhausted reports whether another planner call could cross the cap: the
// largest call so far is the reserve, so the budget is never overshot by a call
// the mission already knows is that big.
func (u usage) tokensExhausted(max int) bool {
	if max <= 0 {
		return false
	}
	spent := u.TokensIn + u.TokensOut
	return spent >= max || (u.MaxCall > 0 && spent+u.MaxCall > max)
}

// costExhausted is tokensExhausted for the optional USD budget.
func (u usage) costExhausted(max float64) bool {
	if max <= 0 {
		return false
	}
	return u.CostUSD >= max || (u.MaxCallCost > 0 && u.CostUSD+u.MaxCallCost > max)
}

// summarize writes the end-of-mission report from facts only (no LLM call, so
// it exists even when the token budget is spent).
func summarize(history []StepRecord, u usage, reason string) string {
	counts := map[string]int{}
	gaps := map[string]int{}
	for _, h := range history {
		counts[h.Outcome]++
		for _, g := range h.GapTypes {
			gaps[g]++
		}
	}
	parts := []string{}
	for _, k := range []string{"detected", "partial", "miss", "inconclusive", "dry_run", "skipped", "error"} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	s := fmt.Sprintf("%d step(s)", len(history))
	if len(parts) > 0 {
		s += ": " + strings.Join(parts, ", ")
	}
	if len(gaps) > 0 {
		keys := make([]string, 0, len(gaps))
		for k := range gaps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		g := make([]string, 0, len(keys))
		for _, k := range keys {
			g = append(g, fmt.Sprintf("%d %s", gaps[k], k))
		}
		s += "; gaps found: " + strings.Join(g, ", ")
	}
	if t := u.TokensIn + u.TokensOut; t > 0 {
		s += fmt.Sprintf("; %d LLM tokens", t)
	}
	if u.CostUSD > 0 {
		s += fmt.Sprintf(" ($%.4f)", u.CostUSD)
	}
	return s + ". Ended: " + truncate(reason, 160)
}

// compactHistory keeps the most recent window verbatim and folds older steps
// into a deterministic summary string, bounding planner prompt size.
func compactHistory(history []StepRecord, window int) ([]StepRecord, string) {
	if window <= 0 || len(history) <= window {
		return history, ""
	}
	older := history[:len(history)-window]
	recent := append([]StepRecord(nil), history[len(history)-window:]...)
	return recent, summarize(older, usage{}, "earlier steps compacted")
}

// eligible computes the only injects the planner may pick: approved, within the
// mission's blast ceiling (and never high), under the repeat cap.
func (m *Manager) eligible(b Budget, platform string, runs map[string]int, last map[string]string) []Candidate {
	ceil := blastRank[b.MaxBlast]
	var out []Candidate
	for _, in := range m.cat.ListApproved() {
		r := blastRank[strings.ToLower(in.BlastRadius)]
		if p := strings.ToLower(in.Platform); platform != "" && p != "" && p != "any" && p != platform {
			continue
		}
		if r == 0 || r > ceil || r >= blastRank["high"] || runs[in.ID] >= b.MaxRepeats {
			continue
		}
		out = append(out, Candidate{ID: in.ID, TechniqueID: in.TechniqueID, TechniqueName: in.TechniqueName,
			Tactic: in.Tactic, BlastRadius: in.BlastRadius, Description: in.Description,
			TimesRun: runs[in.ID], LastVerdict: last[in.ID]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// applyFrontier narrows and orders the eligible candidates by the open coverage
// cells of the target. An inject appears once, at its best cell. It returns the
// candidates (at most FrontierTop) and the number of open cells.
func (m *Manager) applyFrontier(ctx context.Context, mis *storage.Mission, platform string, eligible []Candidate) ([]Candidate, int, error) {
	cells, err := m.opt.Frontier.Frontier(ctx, mis.TargetHost, platform, mis.Goal, 0)
	if err != nil {
		return nil, 0, err
	}
	byID := make(map[string]Candidate, len(eligible))
	for _, c := range eligible {
		byID[c.ID] = c
	}
	out := make([]Candidate, 0, len(eligible))
	for _, cell := range cells {
		for _, id := range cell.InjectIDs {
			if c, ok := byID[id]; ok {
				c.Frontier = string(cell.State)
				out = append(out, c)
				delete(byID, id)
			}
		}
	}
	if len(out) > m.opt.FrontierTop {
		out = out[:m.opt.FrontierTop]
	}
	return out, len(cells), nil
}

// plannerUsesLLM reports whether p talks to an LLM (so the daily token quota
// applies). Deterministic planners are never limited by it.
func plannerUsesLLM(p Planner) bool {
	if lp, ok := p.(interface{ UsesLLM() bool }); ok {
		return lp.UsesLLM()
	}
	return false
}

func (m *Manager) loop(ctx context.Context, mis *storage.Mission, b Budget) {
	var (
		u       usage
		history []StepRecord
		runs    = map[string]int{}
		last    = map[string]string{}
		start   = m.opt.Now()
	)
	finish := func(status, reason string) {
		u.Summary = summarize(history, u, reason)
		// Use a fresh context: the mission context may already be cancelled.
		fctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		m.closeIntents(fctx, mis.ID, "mission "+status)
		err := m.st.FinishMission(fctx, mis.ID, status, reason, u.m())
		if err != nil && !errors.Is(err, storage.ErrNotPending) {
			slog.Warn("agent: finish mission", "mission", mis.ID, "err", err)
			return
		}
		if n := m.recordLessons(fctx, mis, history); n > 0 {
			m.audit(fctx, mis.ID, "lessons_recorded", mis.InitiatedBy, map[string]any{"count": n})
		}
		m.audit(fctx, mis.ID, "mission_"+status, mis.InitiatedBy, map[string]any{"reason": reason, "usage": u.m()})
	}
	platform := ""
	if m.opt.HostPlatform != nil {
		if p, err := m.opt.HostPlatform(ctx, mis.TargetHost); err != nil {
			slog.Warn("agent: could not determine host platform; offering every inject", "mission", mis.ID, "err", err)
		} else {
			platform = strings.ToLower(p)
		}
	}
	deadline := start.Add(time.Duration(b.MaxDurationSecs) * time.Second)

	for seq := 1; ; {
		switch {
		case ctx.Err() != nil:
			finish(StatusAborted, "aborted")
			return
		case u.Steps >= b.MaxSteps:
			finish(StatusExhausted, "step budget used")
			return
		case !m.opt.Now().Before(deadline):
			finish(StatusExhausted, "time budget used")
			return
		case u.Calls >= b.MaxPlannerCalls:
			finish(StatusExhausted, "planner call budget used")
			return
		case u.tokensExhausted(b.MaxTokens):
			finish(StatusExhausted, "token budget used")
			return
		case u.costExhausted(b.MaxCostUSD):
			finish(StatusExhausted, "cost budget used")
			return
		case u.Failures >= b.MaxFailures:
			finish(StatusError, "too many consecutive failures")
			return
		}
		if m.opt.DailyTokenQuota > 0 && plannerUsesLLM(m.planner) {
			exceeded, err := m.dailyQuotaExhausted(ctx, u.MaxCall)
			if err != nil {
				finish(StatusError, "daily LLM quota check failed: "+truncate(err.Error(), 160))
				return
			}
			if exceeded {
				finish(StatusExhausted, "daily LLM token quota used")
				return
			}
		}
		cands := m.eligible(b, platform, runs, last)
		openCells, frontierOn := 0, false
		if m.opt.Frontier != nil {
			if fc, n, err := m.applyFrontier(ctx, mis, platform, cands); err != nil {
				// Advisory only: without the frontier the mission falls back to the full eligible list.
				slog.Warn("agent: coverage frontier unavailable; planning over the full catalog", "mission", mis.ID, "err", err)
			} else {
				cands, openCells, frontierOn = fc, n, true
			}
		}
		if len(cands) == 0 {
			why := "no eligible inject left within the budget"
			if frontierOn && openCells == 0 {
				why = "coverage frontier is closed: no open cell left on this host"
			}
			m.recordStop(ctx, mis, seq, why)
			finish(StatusCompleted, why)
			return
		}
		stateHist, earlier := compactHistory(history, HistoryWindow)
		st := State{Goal: mis.Goal, TargetHost: mis.TargetHost, Mode: mis.Mode, StepsLeft: b.MaxSteps - u.Steps,
			CallsLeft: b.MaxPlannerCalls - u.Calls, SecondsLeft: int(deadline.Sub(m.opt.Now()).Seconds()),
			OpenCells: openCells, Candidates: cands, History: stateHist, EarlierSteps: earlier}
		if m.opt.Lessons != nil {
			if ls, err := m.opt.Lessons.ListLessons(ctx, mis.TargetHost, 10); err != nil {
				slog.Warn("agent: lessons unavailable for planning", "mission", mis.ID, "err", err)
			} else {
				st.Lessons = lessonViews(ls, 10)
			}
		}
		d, err := m.planner.Next(ctx, st)
		u.Calls++
		u.addTokens(d.Tokens) // spent even when the answer is unusable
		m.recordPlannerUsage(ctx, mis.ID, d, err)
		if ctx.Err() != nil {
			continue // handled at the top
		}
		if err != nil {
			u.Failures++
			slog.Warn("agent: planner failed", "mission", mis.ID, "err", err)
			m.persist(ctx, mis, u)
			continue
		}
		switch d.Action {
		case ActionStop:
			m.recordStop(ctx, mis, seq, d.Rationale)
			finish(StatusCompleted, "planner stopped: "+truncate(d.Rationale, 200))
			return
		case ActionRun:
		default:
			u.Rejected++
			u.Failures++
			m.persist(ctx, mis, u)
			continue
		}
		var pick *Candidate
		for i := range cands {
			if cands[i].ID == d.InjectID {
				pick = &cands[i]
			}
		}
		if pick == nil { // not in the code-computed list: refuse, never run
			u.Rejected++
			u.Failures++
			m.audit(ctx, mis.ID, "mission_decision_rejected", "agent", map[string]any{"inject_id": truncate(d.InjectID, 80)})
			m.persist(ctx, mis, u)
			continue
		}

		// Admission: the decision becomes a ledger row before anything runs. A
		// duplicate (another active intent for this host+inject) or a ledger
		// failure means "do not run": the audit trail is not optional.
		ch := m.registerPending(mis.ID)
		in := &storage.Intent{MissionID: mis.ID, Seq: seq, InjectID: pick.ID, TechniqueID: pick.TechniqueID,
			TargetHost: mis.TargetHost, Rationale: truncate(d.Rationale, 500)}
		if err := m.st.InsertIntent(ctx, in); err != nil {
			m.removePending(mis.ID, ch)
			u.Rejected++
			u.Failures++
			act := "mission_intent_failed"
			if errors.Is(err, storage.ErrDuplicate) {
				act = "mission_intent_duplicate"
			}
			slog.Warn("agent: intent not admitted", "mission", mis.ID, "inject", pick.ID, "err", err)
			m.audit(ctx, mis.ID, act, "agent", map[string]any{"inject_id": pick.ID})
			m.persist(ctx, mis, u)
			continue
		}
		m.signalWork()

		var rec StepRecord
		select {
		case rec = <-ch:
			m.removePending(mis.ID, ch)
		case <-ctx.Done():
			// Give the worker a short moment to abort the in-flight campaign
			// before the mission is marked finished.
			select {
			case rec = <-ch:
			case <-time.After(5 * time.Second):
			}
			m.removePending(mis.ID, ch)
			_ = m.st.FinishIntent(context.WithoutCancel(ctx), in.ID, "cancelled", "mission aborted")
			finish(StatusAborted, "aborted")
			return
		}
		if rec.Outcome == outcomeThrottled {
			// The SOC noise limit or window refused the run: nothing started, so
			// the intent is cancelled and the mission ends instead of hammering the governor.
			m.recordStop(ctx, mis, seq, rec.Why)
			finish(StatusExhausted, "SOC execution limit: "+truncate(rec.Why, 160))
			return
		}
		u.Steps++
		seq++
		runs[pick.ID]++
		last[pick.ID] = rec.Outcome
		history = append(history, rec)
		if rec.Outcome == "error" || rec.Outcome == "skipped" {
			u.Failures++
		} else {
			u.Failures = 0
		}
		m.persist(ctx, mis, u)
		m.debounce(ctx)
	}
}

// debounce waits the planner quiet period (coalescing bursts of events) or
// until the mission is cancelled.
func (m *Manager) debounce(ctx context.Context) {
	d := m.opt.PlannerDebounce
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (m *Manager) persist(ctx context.Context, mis *storage.Mission, u usage) {
	if err := m.st.UpdateMissionUsage(context.WithoutCancel(ctx), mis.ID, u.m()); err != nil {
		slog.Warn("agent: update usage", "mission", mis.ID, "err", err)
	}
}

func (m *Manager) recordStop(ctx context.Context, mis *storage.Mission, seq int, why string) {
	if err := m.st.InsertMissionStep(context.WithoutCancel(ctx), &storage.MissionStep{MissionID: mis.ID, Seq: seq,
		Action: ActionStop, Rationale: truncate(why, 500)}); err != nil {
		slog.Warn("agent: record stop", "mission", mis.ID, "err", err)
	}
}

// runStep submits one campaign and waits for its end. Called by a worker.
func (m *Manager) runStep(ctx context.Context, mis *storage.Mission, actor orchestrator.Actor, seq int, c Candidate, why string, intentID uuid.UUID) StepRecord {
	rec := StepRecord{Seq: seq, InjectID: c.ID, Technique: c.TechniqueID, Outcome: "error"}
	inj := c.ID
	step := &storage.MissionStep{MissionID: mis.ID, Seq: seq, Action: ActionRun, InjectID: &inj, Rationale: truncate(why, 500)}
	bg := context.WithoutCancel(ctx)

	res, err := m.run.Submit(ctx, orchestrator.SubmitRequest{InjectID: c.ID, TargetHost: mis.TargetHost, Mode: mis.Mode,
		DryRun: mis.DryRun, Actor: actor})
	if err != nil {
		if errors.Is(err, governor.ErrRateLimited) || errors.Is(err, governor.ErrOutsideWindow) {
			rec.Outcome, rec.Why = outcomeThrottled, err.Error()
			return rec // no step row: nothing was decided to run; the caller records the stop
		}
		out := "error: " + truncate(err.Error(), 200)
		step.Outcome = &out
		_ = m.st.InsertMissionStep(bg, step)
		return rec
	}
	step.CampaignID = &res.Campaign.ID
	if err := m.st.AttachIntentCampaign(bg, intentID, res.Campaign.ID); err != nil {
		slog.Warn("agent: attach campaign to intent", "mission", mis.ID, "err", err)
	}
	if err := m.st.InsertMissionStep(bg, step); err != nil {
		slog.Warn("agent: record step", "mission", mis.ID, "err", err)
	}

	final, err := m.waitCampaign(ctx, res.Campaign.ID, actor)
	outcome := "error"
	switch {
	case err != nil && errors.Is(err, errApprovalTimeout):
		outcome = "skipped"
	case err != nil:
		outcome = "error"
	case final.Status == "aborted":
		outcome = "skipped"
	case final.Status == "error":
		outcome = "error"
	case mis.DryRun || (final.Metadata != nil && final.Metadata["dry_run"] == true):
		outcome = "dry_run"
	case final.Verdict != nil:
		outcome = *final.Verdict
	}
	rec.Outcome = outcome
	if gaps, err := m.st.ListGapsByCampaign(bg, res.Campaign.ID); err == nil {
		for _, g := range gaps {
			rec.GapTypes = append(rec.GapTypes, g.GapType)
		}
	}
	text := outcome
	if len(rec.GapTypes) > 0 {
		text += " [" + strings.Join(rec.GapTypes, ",") + "]"
	}
	if step.ID != uuid.Nil {
		_ = m.st.UpdateMissionStepOutcome(bg, step.ID, text)
	}
	return rec
}

var errApprovalTimeout = errors.New("agent: campaign did not finish in time (waiting for approval?)")

// waitCampaign polls until the campaign is terminal. On timeout or mission
// abort it aborts the campaign so nothing keeps running unattended.
func (m *Manager) waitCampaign(ctx context.Context, cid uuid.UUID, actor orchestrator.Actor) (*storage.Campaign, error) {
	deadline := time.NewTimer(m.opt.CampaignTimeout)
	defer deadline.Stop()
	wake, unsubscribe := m.subscribe(cid) // registered before the first read: no event can slip through
	defer unsubscribe()
	tick := time.NewTicker(m.opt.PollInterval)
	defer tick.Stop()
	abort := func() {
		actx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := m.run.Abort(actx, cid, actor); err != nil && !errors.Is(err, orchestrator.ErrNotAbortable) {
			slog.Warn("agent: abort campaign", "campaign", cid, "err", err)
		}
	}
	for {
		c, err := m.st.GetCampaign(context.WithoutCancel(ctx), cid)
		if err != nil {
			return nil, fmt.Errorf("agent: read campaign: %w", err)
		}
		switch c.Status {
		case "completed", "aborted", "error":
			return c, nil
		}
		select {
		case <-ctx.Done():
			abort()
			c2, err := m.st.GetCampaign(context.Background(), cid)
			if err != nil {
				return nil, err
			}
			return c2, ctx.Err()
		case <-deadline.C:
			abort()
			return nil, errApprovalTimeout
		case <-tick.C:
		case <-wake:
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
