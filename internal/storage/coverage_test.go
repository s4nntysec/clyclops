package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestAssetsUpsertIsCaseInsensitiveAndKeepsPlatform(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	a, err := s.UpsertAsset(ctx, "DC01", "windows", "scope")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.UpsertAsset(ctx, "dc01", "", "scope") // empty platform must not erase it
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != b.ID || b.Platform != "windows" {
		t.Fatalf("not merged: %+v %+v", a, b)
	}
	if _, err := s.UpsertAsset(ctx, "  ", "", ""); err == nil {
		t.Error("empty name accepted")
	}
	if l, _ := s.ListAssets(ctx); len(l) != 1 {
		t.Errorf("assets = %d", len(l))
	}
}

func TestApplyCoverageCreatesUpdatesAndFilters(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	c := newCampaign(t, s)
	a, _ := s.UpsertAsset(ctx, "canary-01", "windows", "scope")
	other, _ := s.UpsertAsset(ctx, "canary-02", "", "scope")

	now := time.Now().UTC().Truncate(time.Microsecond)
	miss, due := "miss", now.Add(time.Hour)
	got, err := s.ApplyCoverage(ctx, a.ID, "T1059.001", "process_creation", func(cur CoverageCell) CoverageCell {
		if cur.State != "untested" || cur.Attempts != 0 {
			t.Errorf("first call must see an untested cell: %+v", cur)
		}
		cur.State, cur.LastVerdict, cur.LastCampaignID, cur.LastTested, cur.NextDue, cur.Attempts = "tested_gap", &miss, &c.ID, &now, &due, 1
		return cur
	})
	if err != nil || got.State != "tested_gap" || got.AssetName != "canary-01" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := s.ApplyCoverage(ctx, other.ID, "T1033", "process_creation", func(cur CoverageCell) CoverageCell { return cur }); err != nil {
		t.Fatal(err)
	}

	cells, err := s.ListCoverageCells(ctx, "CANARY-01")
	if err != nil || len(cells) != 1 {
		t.Fatalf("filtered list: %d %v", len(cells), err)
	}
	if g := cells[0]; g.State != "tested_gap" || g.LastVerdict == nil || *g.LastVerdict != "miss" || g.Attempts != 1 ||
		g.LastCampaignID == nil || *g.LastCampaignID != c.ID || g.LastTested == nil || !g.LastTested.Equal(now) {
		t.Errorf("round trip lost data: %+v", g)
	}
	if all, _ := s.ListCoverageCells(ctx, ""); len(all) != 2 {
		t.Errorf("all = %d", len(all))
	}
}

func TestApplyCoverageRejectsInvalidState(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	a, _ := s.UpsertAsset(ctx, "h", "", "scope")
	_, err := s.ApplyCoverage(ctx, a.ID, "T1", "ds", func(cur CoverageCell) CoverageCell { cur.State = "stale"; return cur })
	if err == nil {
		t.Fatal("stale is derived and must not be storable")
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong error: %v", err)
	}
	// The failed tx rolled back the placeholder row too.
	if cells, _ := s.ListCoverageCells(ctx, "h"); len(cells) != 0 {
		t.Errorf("rollback left %d rows", len(cells))
	}
}

// Concurrent verdicts for one cell must serialize: every increment survives.
func TestApplyCoverageConcurrentNoLostUpdates(t *testing.T) {
	s, ctx := newStore(t), context.Background()
	a, _ := s.UpsertAsset(ctx, "h", "", "scope")
	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ApplyCoverage(ctx, a.ID, "T1", "ds", func(cur CoverageCell) CoverageCell {
				cur.State, cur.Attempts = "tested_gap", cur.Attempts+1
				return cur
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	cells, _ := s.ListCoverageCells(ctx, "h")
	if len(cells) != 1 || cells[0].Attempts != n {
		t.Fatalf("lost updates: %+v", cells)
	}
}
