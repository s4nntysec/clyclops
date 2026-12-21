package storage

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func newMission(t *testing.T, s *Store, host string) *Mission {
	t.Helper()
	m := &Mission{Goal: "g", TargetHost: host, Mode: "execute", Planner: "heuristic", Budget: map[string]any{}, InitiatedBy: "alice"}
	if err := s.InsertMission(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	return m
}

func intent(m *Mission, seq int, inject string) *Intent {
	return &Intent{MissionID: m.ID, Seq: seq, InjectID: inject, TechniqueID: "T1", TargetHost: m.TargetHost}
}

func TestIntentDedupIsPerActiveHostAndInject(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	a, b := newMission(t, s, "Canary-01"), newMission(t, s, "canary-01") // same host, different case
	first := intent(a, 1, "psh")
	if err := s.InsertIntent(ctx, first); err != nil || first.Status != "queued" || first.Priority != 5 {
		t.Fatalf("%+v %v", first, err)
	}
	if err := s.InsertIntent(ctx, intent(b, 1, "psh")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same host+inject across missions must be a duplicate, got %v", err)
	}
	if err := s.InsertIntent(ctx, intent(a, 1, "whoami")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same (mission, seq) must be a duplicate, got %v", err)
	}
	if err := s.InsertIntent(ctx, intent(b, 1, "whoami")); err != nil {
		t.Fatalf("another inject is fine: %v", err)
	}
	// Once finished the pair is free again (a retest is a new, legitimate intent).
	if err := s.FinishIntent(ctx, first.ID, "done", "detected"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertIntent(ctx, intent(b, 2, "psh")); err != nil {
		t.Fatalf("finished intent still blocks: %v", err)
	}
}

func TestClaimOrdersByPriorityThenAgeAndLifecycle(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	m := newMission(t, s, "canary-01")
	low, high, mid := intent(m, 1, "a"), intent(m, 2, "b"), intent(m, 3, "c")
	low.Priority, high.Priority, mid.Priority = 2, 9, 5
	for _, i := range []*Intent{low, high, mid} {
		if err := s.InsertIntent(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	var order []string
	for range 3 {
		i, err := s.ClaimIntent(ctx, m.ID, "w1")
		if err != nil || i.Status != "claimed" || i.ClaimedBy == nil || *i.ClaimedBy != "w1" || i.ClaimedAt == nil {
			t.Fatalf("%+v %v", i, err)
		}
		order = append(order, i.InjectID)
	}
	if order[0] != "b" || order[1] != "c" || order[2] != "a" {
		t.Errorf("claim order = %v", order)
	}
	if _, err := s.ClaimIntent(ctx, m.ID, "w1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty queue: %v", err)
	}
	camp := newCampaign(t, s)
	if err := s.AttachIntentCampaign(ctx, high.ID, camp.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIntent(ctx, high.ID, "done", "miss"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIntent(ctx, high.ID, "failed", "again"); !errors.Is(err, ErrNotPending) {
		t.Errorf("a terminal intent must not change: %v", err)
	}
	if err := s.AttachIntentCampaign(ctx, high.ID, camp.ID); !errors.Is(err, ErrNotPending) {
		t.Errorf("attach after finish: %v", err)
	}
	if err := s.FinishIntent(ctx, high.ID, "bogus", ""); err == nil {
		t.Error("invalid status accepted")
	}
	list, _ := s.ListIntents(ctx, m.ID)
	if len(list) != 3 || list[1].Status != "done" || list[1].CampaignID == nil || *list[1].CampaignID != camp.ID ||
		list[1].Outcome == nil || *list[1].Outcome != "miss" || list[1].FinishedAt == nil {
		t.Errorf("list = %+v", list)
	}
}

// Concurrent workers on one queue must never be handed the same intent.
func TestConcurrentClaimsNeverShareAnIntent(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	m := newMission(t, s, "canary-01")
	const n = 12
	for i := 1; i <= n; i++ {
		in := intent(m, i, "inj-"+uuid.NewString()[:8])
		if err := s.InsertIntent(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	got := map[uuid.UUID]int{}
	var wg sync.WaitGroup
	for w := 0; w < 24; w++ { // more workers than intents
		wg.Add(1)
		go func() {
			defer wg.Done()
			i, err := s.ClaimIntent(ctx, m.ID, "w")
			if errors.Is(err, ErrNotFound) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			got[i.ID]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(got) != n {
		t.Fatalf("claimed %d distinct intents, want %d", len(got), n)
	}
	for id, c := range got {
		if c != 1 {
			t.Errorf("intent %s claimed %d times", id, c)
		}
	}
}

func TestCancelMissionIntentsOnlyTouchesActiveOnes(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	m, other := newMission(t, s, "canary-01"), newMission(t, s, "canary-02")
	done, queued, claimed, foreign := intent(m, 1, "a"), intent(m, 2, "b"), intent(m, 3, "c"), intent(other, 1, "a")
	for _, i := range []*Intent{done, queued, claimed, foreign} {
		if err := s.InsertIntent(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.FinishIntent(ctx, done.ID, "done", "detected")
	if _, err := s.ClaimIntent(ctx, m.ID, "w"); err != nil { // claims "b" (oldest queued)
		t.Fatal(err)
	}
	n, err := s.CancelMissionIntents(ctx, m.ID, "orphaned")
	if err != nil || n != 2 {
		t.Fatalf("cancelled %d, %v", n, err)
	}
	for _, i := range func() []Intent { l, _ := s.ListIntents(ctx, m.ID); return l }() {
		if i.ID == done.ID && (i.Status != "done" || *i.Outcome != "detected") {
			t.Errorf("a finished intent was rewritten: %+v", i)
		}
		if i.ID != done.ID && (i.Status != "cancelled" || *i.Outcome != "orphaned") {
			t.Errorf("%+v", i)
		}
	}
	if l, _ := s.ListIntents(ctx, other.ID); l[0].Status != "queued" {
		t.Error("another mission's intent was cancelled")
	}
}
