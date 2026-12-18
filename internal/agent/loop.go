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
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var blastRank = map[string]int{"low": 1, "medium": 2, "high": 3}

type usage struct {
	Steps, Calls, Rejected, Failures int
}

func (u usage) m() map[string]any {
	return map[string]any{"steps": u.Steps, "planner_calls": u.Calls, "rejected_decisions": u.Rejected, "consecutive_failures": u.Failures}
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

func (m *Manager) loop(ctx context.Context, mis *storage.Mission, b Budget) {
	var (
		u       usage
		history []StepRecord
		runs    = map[string]int{}
		last    = map[string]string{}
		start   = m.opt.Now()
		actor   = orchestrator.Actor{Username: "agent:" + mis.ID.String()[:8], Role: "operator"}
	)
	finish := func(status, reason string) {
		// Use a fresh context: the mission context may already be cancelled.
		fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := m.st.FinishMission(fctx, mis.ID, status, reason, u.m())
		if err != nil && !errors.Is(err, storage.ErrNotPending) {
			slog.Warn("agent: finish mission", "mission", mis.ID, "err", err)
			return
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
		case u.Failures >= b.MaxFailures:
			finish(StatusError, "too many consecutive failures")
			return
		}
		cands := m.eligible(b, platform, runs, last)
		if len(cands) == 0 {
			m.recordStop(ctx, mis, seq, "no eligible inject left within the budget")
			finish(StatusCompleted, "no eligible inject left")
			return
		}
		st := State{Goal: mis.Goal, TargetHost: mis.TargetHost, Mode: mis.Mode, StepsLeft: b.MaxSteps - u.Steps,
			CallsLeft: b.MaxPlannerCalls - u.Calls, SecondsLeft: int(deadline.Sub(m.opt.Now()).Seconds()),
			Candidates: cands, History: history}
		d, err := m.planner.Next(ctx, st)
		u.Calls++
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

		rec := m.runStep(ctx, mis, actor, seq, *pick, d.Rationale)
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

// runStep submits one campaign and waits for its end.
func (m *Manager) runStep(ctx context.Context, mis *storage.Mission, actor orchestrator.Actor, seq int, c Candidate, why string) StepRecord {
	rec := StepRecord{Seq: seq, InjectID: c.ID, Technique: c.TechniqueID, Outcome: "error"}
	inj := c.ID
	step := &storage.MissionStep{MissionID: mis.ID, Seq: seq, Action: ActionRun, InjectID: &inj, Rationale: truncate(why, 500)}
	bg := context.WithoutCancel(ctx)

	res, err := m.run.Submit(ctx, orchestrator.SubmitRequest{InjectID: c.ID, TargetHost: mis.TargetHost, Mode: mis.Mode,
		DryRun: mis.DryRun, Actor: actor})
	if err != nil {
		out := "error: " + truncate(err.Error(), 200)
		step.Outcome = &out
		_ = m.st.InsertMissionStep(bg, step)
		return rec
	}
	step.CampaignID = &res.Campaign.ID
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
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
