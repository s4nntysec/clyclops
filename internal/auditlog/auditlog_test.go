package auditlog

import (
	"context"
	"sync"
	"testing"
)

// memStore is an in-memory Store for tests. It mimics a database that assigns
// sequences 1..N and is safe for concurrent use.
type memStore struct {
	mu      sync.Mutex
	entries []Entry
}

func (m *memStore) LastEntry(_ context.Context) (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) == 0 {
		return nil, nil
	}
	cp := m.entries[len(m.entries)-1]
	return &cp, nil
}

func (m *memStore) Append(_ context.Context, e *Entry) (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := *e
	stored.Seq = int64(len(m.entries) + 1)
	m.entries = append(m.entries, stored)
	cp := stored
	return &cp, nil
}

func (m *memStore) Range(_ context.Context, from, to int64) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Entry
	for _, e := range m.entries {
		if e.Seq >= from && e.Seq <= to {
			out = append(out, e)
		}
	}
	return out, nil
}

// tamper rewrites the action of the entry at the given 1-based sequence,
// simulating a direct database modification.
func (m *memStore) tamper(seq int64, newAction string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[seq-1].Action = newAction
}

func (m *memStore) len() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.entries))
}

func TestFirstEntryUsesGenesisHash(t *testing.T) {
	l := New(&memStore{})
	e, err := l.Log(context.Background(), "campaign", "c1", "created", "alice", nil)
	if err != nil {
		t.Fatalf("Log: %v", err)
	}
	if e.PrevHash != GenesisHash {
		t.Errorf("first entry PrevHash = %q, want %q", e.PrevHash, GenesisHash)
	}
	if e.EventHash == "" || e.Seq != 1 {
		t.Errorf("unexpected first entry: hash=%q seq=%d", e.EventHash, e.Seq)
	}
}

func TestChainLinksCorrectly(t *testing.T) {
	store := &memStore{}
	l := New(store)
	ctx := context.Background()

	var prev *Entry
	for i := 0; i < 5; i++ {
		e, err := l.Log(ctx, "campaign", "c1", "step", "alice",
			map[string]any{"i": i, "nested": map[string]any{"b": 2, "a": 1}})
		if err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
		if prev != nil && e.PrevHash != prev.EventHash {
			t.Errorf("entry %d PrevHash = %q, want predecessor hash %q", i, e.PrevHash, prev.EventHash)
		}
		prev = e
	}

	res, err := l.Verify(ctx, 1, store.len())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.EntriesChecked != 5 {
		t.Errorf("Verify = %+v, want valid with 5 entries", res)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	store := &memStore{}
	l := New(store)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if _, err := l.Log(ctx, "sigma_rule", "r1", "created", "bob", map[string]any{"i": i}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}

	// Tamper with the action of entry 2 after the fact.
	store.tamper(2, "approved")

	res, err := l.Verify(ctx, 1, store.len())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("Verify reported valid despite tampering")
	}
	if res.BrokenAtSeq == nil || *res.BrokenAtSeq != 2 {
		t.Errorf("BrokenAtSeq = %v, want 2", res.BrokenAtSeq)
	}
}

func TestVerifyEmptyLogReturnsValid(t *testing.T) {
	l := New(&memStore{})
	res, err := l.Verify(context.Background(), 1, 0)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.EntriesChecked != 0 || res.BrokenAtSeq != nil {
		t.Errorf("empty-log Verify = %+v, want valid/0/nil", res)
	}
}

func TestConcurrentLogNoPanic(t *testing.T) {
	store := &memStore{}
	l := New(store)
	ctx := context.Background()

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			if _, err := l.Log(ctx, "campaign", "c1", "concurrent", "worker", map[string]any{"i": i}); err != nil {
				t.Errorf("concurrent Log: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if store.len() != n {
		t.Fatalf("stored %d entries, want %d", store.len(), n)
	}
	// Despite concurrency, the serialized logger must produce an intact chain.
	res, err := l.Verify(ctx, 1, store.len())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.EntriesChecked != n {
		t.Errorf("Verify after concurrent writes = %+v, want valid with %d entries", res, n)
	}
}

func TestVerifySubRange(t *testing.T) {
	store := &memStore{}
	l := New(store)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		if _, err := l.Log(ctx, "campaign", "c1", "step", "alice", map[string]any{"i": i}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	// Verifying a mid-chain window should succeed on untampered data.
	res, err := l.Verify(ctx, 4, 8)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.EntriesChecked != 5 {
		t.Errorf("sub-range Verify = %+v, want valid with 5 entries", res)
	}
}
