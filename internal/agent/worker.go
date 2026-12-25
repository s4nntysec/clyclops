package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// worker is one intent executer. It claims the next queued intent of any
// mission (FOR UPDATE SKIP LOCKED), runs its campaign to completion, closes the
// intent and hands the StepRecord back to the mission's planner. It never makes
// planning decisions: scope, approval, catalog, budget and the frontier are
// still enforced by Submit and by the planner's candidate list.
func (m *Manager) worker(n int) {
	name := fmt.Sprintf("agent:worker-%d", n)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-m.base.Done():
			return
		default:
		}
		active := m.activeMissions()
		if len(active) == 0 {
			select {
			case <-m.base.Done():
				return
			case <-m.workCh:
			case <-tick.C:
			}
			continue
		}
		in, err := m.st.ClaimNextIntent(m.base, active, name)
		if err == nil {
			m.execIntent(in)
			m.signalWork() // there may be more queued intents
			continue
		}
		if !errors.Is(err, storage.ErrNotFound) && m.base.Err() == nil {
			slog.Warn("agent: claim next intent", "worker", name, "err", err)
		}
		select {
		case <-m.base.Done():
			return
		case <-m.workCh:
		case <-tick.C:
		}
	}
}

// signalWork wakes one idle worker without blocking.
func (m *Manager) signalWork() {
	select {
	case m.workCh <- struct{}{}:
	default:
	}
}

// missionCtx returns the cancellation context of an active mission.
func (m *Manager) missionCtx(id uuid.UUID) (context.Context, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, ok := m.ctxs[id]
	return ctx, ok
}

// activeMissions snapshots the missions owned by this Manager.
func (m *Manager) activeMissions() []uuid.UUID {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]uuid.UUID, 0, len(m.ctxs))
	for id := range m.ctxs {
		out = append(out, id)
	}
	return out
}

// registerPending installs the result channel for a mission's next step before
// its intent can be claimed, so a fast worker can never race the planner.
func (m *Manager) registerPending(mid uuid.UUID) chan StepRecord {
	ch := make(chan StepRecord, 1)
	m.resMu.Lock()
	m.pend[mid] = ch
	m.resMu.Unlock()
	return ch
}

func (m *Manager) removePending(mid uuid.UUID, ch chan StepRecord) {
	m.resMu.Lock()
	if m.pend[mid] == ch {
		delete(m.pend, mid)
	}
	m.resMu.Unlock()
}

func (m *Manager) deliverResult(mid uuid.UUID, rec StepRecord) {
	m.resMu.Lock()
	ch := m.pend[mid]
	m.resMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- rec:
	default:
	}
}

func (m *Manager) execIntent(in *storage.Intent) {
	ctx, ok := m.missionCtx(in.MissionID)
	if !ok {
		// An intent of a mission that is not active in this process is an
		// orphan (crash/restart); it is closed, never re-run.
		_ = m.st.FinishIntent(context.Background(), in.ID, "cancelled", "orphan intent: mission not active in this process")
		return
	}
	bg := context.WithoutCancel(ctx)
	if ctx.Err() != nil {
		_ = m.st.FinishIntent(bg, in.ID, "cancelled", "mission aborted")
		return
	}
	mis, err := m.st.GetMission(bg, in.MissionID)
	if err != nil {
		_ = m.st.FinishIntent(bg, in.ID, "failed", "mission not found")
		m.deliverResult(in.MissionID, StepRecord{Seq: in.Seq, InjectID: in.InjectID, Technique: in.TechniqueID, Outcome: "error"})
		return
	}
	actor := orchestrator.Actor{Username: "agent:" + mis.ID.String()[:8], Role: "operator"}
	rec := m.runStep(ctx, mis, actor, in.Seq, Candidate{ID: in.InjectID, TechniqueID: in.TechniqueID}, in.Rationale, in.ID)
	status := "done"
	switch {
	case rec.Outcome == outcomeThrottled:
		status = "cancelled"
	case rec.Outcome == "error" || rec.Outcome == "skipped":
		status = "failed"
	}
	if err := m.st.FinishIntent(bg, in.ID, status, rec.Outcome); err != nil && !errors.Is(err, storage.ErrNotPending) {
		slog.Warn("agent: finish intent", "mission", in.MissionID, "intent", in.ID, "err", err)
	}
	m.deliverResult(in.MissionID, rec)
}
