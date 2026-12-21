package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/soow-sigma/cyclops/internal/coverage"
)

type fakeFrontier struct {
	mu    sync.Mutex
	cells []coverage.Cell
	err   error
	asked []string // "host|platform|goal"
}

func (f *fakeFrontier) Frontier(_ context.Context, host, platform, goal string, _ int) ([]coverage.Cell, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, host+"|"+platform+"|"+goal)
	return f.cells, f.err
}

func cell(state coverage.State, injects ...string) coverage.Cell {
	return coverage.Cell{State: state, InjectIDs: injects, Open: true}
}

func candIDs(s State) string {
	var ids []string
	for _, c := range s.Candidates {
		ids = append(ids, c.ID+":"+c.Frontier)
	}
	return strings.Join(ids, ",")
}

func TestFrontierNarrowsAndOrdersCandidates(t *testing.T) {
	// psh has two open cells: it must appear once, at its best (first) cell.
	fr := &fakeFrontier{cells: []coverage.Cell{
		cell(coverage.Untested, "dll", "psh"), cell(coverage.Stale, "psh"), cell(coverage.TestedGap, "whoami")}}
	pl := &scripted{}
	r := newRig(pl, defaultCat, Options{Frontier: fr, HostPlatform: func(context.Context, string) (string, error) { return "Windows", nil }})
	mis, err := r.m.Start(context.Background(), req(func(r *StartRequest) { r.Budget.MaxBlast = "medium" })) // dll is medium
	if err != nil {
		t.Fatal(err)
	}
	final(t, r, mis.ID)
	got := pl.seen[0]
	if want := "dll:untested,psh:untested,whoami:tested_gap"; candIDs(got) != want {
		t.Errorf("candidates = %s; want %s", candIDs(got), want)
	}
	if got.OpenCells != 3 {
		t.Errorf("OpenCells = %d", got.OpenCells)
	}
	if fr.asked[0] != "canary-01|windows|cobrir execution" {
		t.Errorf("frontier asked %q", fr.asked[0])
	}
}

// The frontier can only narrow the list the code computed: it can never put a
// high-blast inject, an unknown id or an inject over the repeat cap in front of the planner.
func TestFrontierCannotWidenTheEligibleSet(t *testing.T) {
	fr := &fakeFrontier{cells: []coverage.Cell{cell(coverage.Untested, "wipe", "ghost", "psh")}}
	pl := &scripted{}
	r := newRig(pl, defaultCat, Options{Frontier: fr})
	mis, _ := r.m.Start(context.Background(), req(nil))
	final(t, r, mis.ID)
	if got := candIDs(pl.seen[0]); got != "psh:untested" {
		t.Errorf("candidates = %s", got)
	}
}

func TestFrontierTopCapsWhatThePlannerSees(t *testing.T) {
	fr := &fakeFrontier{cells: []coverage.Cell{cell(coverage.Untested, "psh", "dll", "whoami")}}
	pl := &scripted{}
	r := newRig(pl, defaultCat, Options{Frontier: fr, FrontierTop: 2})
	mis, _ := r.m.Start(context.Background(), req(func(r *StartRequest) { r.Budget.MaxBlast = "medium" }))
	final(t, r, mis.ID)
	if len(pl.seen[0].Candidates) != 2 || pl.seen[0].OpenCells != 1 {
		t.Errorf("candidates = %s, open = %d", candIDs(pl.seen[0]), pl.seen[0].OpenCells)
	}
}

func TestEmptyFrontierCompletesWithoutCallingThePlanner(t *testing.T) {
	pl := &scripted{}
	r := newRig(pl, defaultCat, Options{Frontier: &fakeFrontier{}})
	mis, _ := r.m.Start(context.Background(), req(nil))
	m := final(t, r, mis.ID)
	if m.Status != StatusCompleted || m.StopReason == nil || !strings.Contains(*m.StopReason, "frontier is closed") {
		t.Errorf("status=%s reason=%v", m.Status, m.StopReason)
	}
	if pl.calls != 0 || len(r.run.submits) != 0 {
		t.Errorf("planner calls=%d, submits=%d", pl.calls, len(r.run.submits))
	}
}

func TestFrontierErrorFallsBackToFullCatalog(t *testing.T) {
	pl := &scripted{}
	r := newRig(pl, defaultCat, Options{Frontier: &fakeFrontier{err: errors.New("db down")}})
	mis, _ := r.m.Start(context.Background(), req(nil))
	m := final(t, r, mis.ID)
	if m.Status != StatusCompleted {
		t.Fatalf("status = %s", m.Status)
	}
	if got := candIDs(pl.seen[0]); !strings.Contains(got, "psh:") || strings.Contains(got, "wipe") || pl.seen[0].OpenCells != 0 {
		t.Errorf("fallback candidates = %s", got)
	}
}

func TestHeuristicTakesTheFrontierHead(t *testing.T) {
	d, err := Heuristic{}.Next(context.Background(), State{Goal: "x", Candidates: []Candidate{
		{ID: "late", Tactic: "impact", Frontier: "untested"}, {ID: "early", Tactic: "execution", Frontier: "untested"}}})
	if err != nil || d.Action != ActionRun || d.InjectID != "late" {
		t.Errorf("heuristic must trust the frontier order: %+v %v", d, err)
	}
	// Without a frontier the old behaviour is unchanged (kill-chain order).
	d, _ = Heuristic{}.Next(context.Background(), State{Goal: "x", Candidates: []Candidate{
		{ID: "late", Tactic: "impact"}, {ID: "early", Tactic: "execution"}}})
	if d.InjectID != "early" {
		t.Errorf("legacy order broken: %+v", d)
	}
}
