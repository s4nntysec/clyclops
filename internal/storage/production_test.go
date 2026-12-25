package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestClaimNextIntentOnlySeesActiveMissions(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	active, idle := newMission(t, s, "canary-01"), newMission(t, s, "canary-02")
	a1, a2, i1 := intent(active, 1, "a1"), intent(active, 2, "a2"), intent(idle, 1, "i1")
	a1.Priority, a2.Priority, i1.Priority = 1, 9, 10
	for _, i := range []*Intent{i1, a1, a2} {
		if err := s.InsertIntent(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	// i1 has higher priority but belongs to a mission not active in this manager.
	got, err := s.ClaimNextIntent(ctx, []uuid.UUID{active.ID}, "w1")
	if err != nil || got.ID != a2.ID || got.Status != "claimed" || *got.ClaimedBy != "w1" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	got, err = s.ClaimNextIntent(ctx, []uuid.UUID{active.ID}, "w2")
	if err != nil || got.ID != a1.ID || *got.ClaimedBy != "w2" {
		t.Fatalf("second got=%+v err=%v", got, err)
	}
	if _, err := s.ClaimNextIntent(ctx, []uuid.UUID{active.ID}, "w3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("active queue should be empty: %v", err)
	}
	if l, _ := s.ListIntents(ctx, idle.ID); l[0].Status != "queued" {
		t.Errorf("foreign intent was touched: %+v", l[0])
	}
	if _, err := s.ClaimNextIntent(ctx, []uuid.UUID{idle.ID}, "w3"); err != nil {
		t.Errorf("idle mission becomes claimable when active: %v", err)
	}
	if _, err := s.ClaimNextIntent(ctx, nil, "w"); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty active set = %v", err)
	}
}

func TestConcurrentGlobalClaimsNeverShareAnIntent(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	var ids []uuid.UUID
	all := map[uuid.UUID]int{}
	const missions, perMission = 3, 5
	for m := 0; m < missions; m++ {
		mi := newMission(t, s, "canary-0"+string(rune('1'+m)))
		ids = append(ids, mi.ID)
		for i := 1; i <= perMission; i++ {
			in := intent(mi, i, "inj-"+uuid.NewString())
			if err := s.InsertIntent(ctx, in); err != nil {
				t.Fatal(err)
			}
			all[in.ID] = 0
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < 20; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i, err := s.ClaimNextIntent(ctx, ids, "w")
				if errors.Is(err, ErrNotFound) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				all[i.ID]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	for id, c := range all {
		if c != 1 {
			t.Errorf("intent %s claimed %d times", id, c)
		}
	}
}

func TestLLMUsageAndLessonsRoundTrip(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	m := newMission(t, s, "canary-01")
	cut := time.Now().UTC().Add(-time.Minute)
	for _, u := range []*LLMUsage{
		{MissionID: &m.ID, Profile: "primary", Model: "m1", TokensIn: 100, TokensOut: 40, CostUSD: 0.0125, OK: false},
		{MissionID: &m.ID, Profile: "backup", Model: "m2", TokensIn: 200, TokensOut: 60, CostUSD: 0.003, OK: true},
		{MissionID: nil, Profile: "primary", Model: "m1", TokensIn: 1, TokensOut: 1, OK: true}, // no mission FK
	} {
		if err := s.RecordLLMUsage(ctx, u); err != nil {
			t.Fatal(err)
		}
		if u.ID == uuid.Nil || u.CreatedAt.IsZero() {
			t.Errorf("not filled: %+v", u)
		}
	}
	sum, err := s.SumLLMUsageSince(ctx, cut)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Calls != 3 || sum.TokensIn != 301 || sum.TokensOut != 101 || sum.CostUSD < 0.01549 || sum.CostUSD > 0.01551 {
		t.Errorf("summary = %+v", sum)
	}
	future, err := s.SumLLMUsageSince(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || future.Calls != 0 || future.CostUSD != 0 {
		t.Errorf("future summary = %+v, %v", future, err)
	}
	rows, err := s.ListLLMUsage(ctx, 2)
	if err != nil || len(rows) != 2 || rows[0].MissionID != nil {
		t.Errorf("recent rows (newest first): %+v %v", rows, err)
	}
	if rows, _ := s.ListLLMUsage(ctx, 10); len(rows) != 3 || rows[0].TokensIn != 1 {
		t.Errorf("all rows = %+v", rows)
	}
	src := m.ID
	l := &Lesson{Host: "Canary-01", TechniqueID: "T1059.001", InjectID: "psh", Kind: "gap",
		Text: "Inject psh (T1059.001) left a gap", Confidence: 60, SourceID: &src,
		Evidence: map[string]any{"outcomes": map[string]any{"miss": 1.0}}}
	if err := s.UpsertLesson(ctx, l); err != nil {
		t.Fatal(err)
	}
	if l.Host != "canary-01" || l.Observations != 1 || l.SourceType != "mission" || l.ID == uuid.Nil {
		t.Errorf("lesson = %+v", l)
	}
	firstID, firstCreated := l.ID, l.CreatedAt
	l2 := *l
	l2.Host = "canary-01"
	l2.Confidence = 75
	l2.Evidence = map[string]any{"outcomes": map[string]any{"miss": 2.0}}
	if err := s.UpsertLesson(ctx, &l2); err != nil {
		t.Fatal(err)
	}
	if l2.ID != firstID || !l2.CreatedAt.Equal(firstCreated) || l2.Observations != 2 || l2.Confidence != 75 {
		t.Errorf("upsert = %+v (first id=%s)", l2, firstID)
	}
	other := &Lesson{Host: "canary-02", TechniqueID: "T1059.001", InjectID: "psh", Kind: "gap", Text: "other", Confidence: 90}
	if err := s.UpsertLesson(ctx, other); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListLessons(ctx, "Canary-01", 10)
	if err != nil || len(list) != 1 || list[0].ID != firstID || list[0].Observations != 2 {
		t.Errorf("filtered lessons = %+v %v", list, err)
	}
	all, err := s.ListLessons(ctx, "", 10)
	if err != nil || len(all) != 2 || all[0].Host != "canary-02" { // higher confidence first
		t.Errorf("all lessons = %+v %v", all, err)
	}
	if _, err := s.ListLessons(ctx, "", 1); err != nil {
		t.Errorf("limit: %v", err)
	}
	if err := s.UpsertLesson(ctx, &Lesson{Host: "", Kind: "gap", Text: "x"}); err == nil {
		t.Error("empty host accepted")
	}
	if err := s.UpsertLesson(ctx, &Lesson{Host: "h", Kind: "", Text: "x"}); err == nil {
		t.Error("empty kind accepted")
	}
}

func TestUpdateUserPasswordHash(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	u := &User{Username: "alice", PasswordHash: "old-hash", Role: "operator"}
	if err := s.InsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUserPasswordHash(ctx, u.ID, "new-hash"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUserByUsername(ctx, "alice")
	if err != nil || got.PasswordHash != "new-hash" {
		t.Errorf("got = %+v %v", got, err)
	}
	if err := s.UpdateUserPasswordHash(ctx, uuid.New(), "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user = %v", err)
	}
}
