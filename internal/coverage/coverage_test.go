package coverage

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func TestNext(t *testing.T) {
	cases := []struct {
		prev    State
		verdict string
		want    State
		changed bool
	}{
		{Untested, "detected", TestedDetected, true},
		{Untested, "miss", TestedGap, true},
		{Untested, "partial", TestedGap, true},
		{Untested, "inconclusive", Untested, false},
		{TestedGap, "detected", Fixed, true},
		{TestedGap, "miss", TestedGap, true},
		{TestedDetected, "miss", TestedGap, true}, // regression
		{Fixed, "miss", TestedGap, true},
		{Fixed, "detected", Fixed, true},
		{Stale, "detected", TestedDetected, true},
		{TestedDetected, "inconclusive", TestedDetected, false},
		{TestedGap, "bogus", TestedGap, false},
	}
	for _, c := range cases {
		got, ch := Next(c.prev, c.verdict)
		if got != c.want || ch != c.changed {
			t.Errorf("Next(%s,%s) = %s,%v; want %s,%v", c.prev, c.verdict, got, ch, c.want, c.changed)
		}
	}
}

func TestEffectiveStale(t *testing.T) {
	due := t0.Add(time.Hour)
	if got := Effective(TestedDetected, &due, t0); got != TestedDetected {
		t.Errorf("fresh = %s", got)
	}
	if got := Effective(TestedDetected, &due, t0.Add(2*time.Hour)); got != Stale {
		t.Errorf("expired detected = %s", got)
	}
	if got := Effective(Fixed, &due, t0.Add(2*time.Hour)); got != Stale {
		t.Errorf("expired fixed = %s", got)
	}
	if got := Effective(TestedGap, &due, t0.Add(2*time.Hour)); got != TestedGap {
		t.Errorf("a gap never goes stale, got %s", got)
	}
	if got := Effective(Untested, nil, t0); got != Untested {
		t.Errorf("untested = %s", got)
	}
}

func inj(id, tech, tactic, plat string, ds ...string) catalog.InjectSpec {
	return catalog.InjectSpec{ID: id, TechniqueID: tech, TechniqueName: tech, Tactic: tactic, Platform: plat,
		DataSources: ds, Approved: true, BlastRadius: "low"}
}

func TestBuildMergesCatalogAndStoredAndFiltersPlatform(t *testing.T) {
	injects := []catalog.InjectSpec{
		inj("psh", "T1059.001", "execution", "windows", "process_creation", "script_block_logging"),
		inj("who", "T1033", "discovery", "windows", "process_creation"),
		inj("lin", "T1033", "discovery", "linux", "process_creation"), // other OS: dropped for a windows host
		inj("any", "T1082", "discovery", "any"),                       // no data source
	}
	miss := "miss"
	stored := []storage.CoverageCell{
		{TechniqueID: "T1059.001", DataSource: "process_creation", State: "tested_gap", LastVerdict: &miss, Attempts: 1, LastTested: &t0},
		{TechniqueID: "T9999", DataSource: "x", State: "tested_detected"}, // inject gone: ignored
	}
	cells := Build("DC01", "windows", injects, stored, Options{Now: func() time.Time { return t0.Add(time.Hour) }})
	if len(cells) != 4 { // psh x2, who x1, any x1
		t.Fatalf("got %d cells: %+v", len(cells), cells)
	}
	byID := map[string]Cell{}
	for _, c := range cells {
		byID[c.TechniqueID+"/"+c.DataSource] = c
	}
	if c := byID["T1059.001/process_creation"]; c.State != TestedGap || c.Open || c.LastVerdict != "miss" {
		t.Errorf("gap inside cooldown must be closed: %+v", c)
	}
	if c := byID["T1059.001/script_block_logging"]; c.State != Untested || !c.Open {
		t.Errorf("untested: %+v", c)
	}
	if c := byID["T1033/process_creation"]; len(c.InjectIDs) != 1 || c.InjectIDs[0] != "who" {
		t.Errorf("linux inject leaked into windows host: %+v", c)
	}
	if _, ok := byID["T1082/"+UnspecifiedSource]; !ok {
		t.Error("inject without data sources must still create a cell")
	}
	// Order: execution before discovery.
	if cells[0].Tactic != "execution" {
		t.Errorf("not in kill-chain order: %s first", cells[0].Tactic)
	}
}

func TestGapOpensAfterCooldownAndClosesAfterMaxAttempts(t *testing.T) {
	injects := []catalog.InjectSpec{inj("a", "T1003", "credential_access", "any", "ds")}
	miss := "miss"
	tested := t0
	mk := func(attempts int, now time.Time) Cell {
		st := []storage.CoverageCell{{TechniqueID: "T1003", DataSource: "ds", State: "tested_gap", LastVerdict: &miss, LastTested: &tested, Attempts: attempts}}
		return Build("h", "", injects, st, Options{Now: func() time.Time { return now }})[0]
	}
	if mk(1, t0.Add(time.Hour)).Open {
		t.Error("gap retested inside the cooldown")
	}
	if !mk(1, t0.Add(25*time.Hour)).Open {
		t.Error("gap must reopen after the cooldown")
	}
	if mk(3, t0.Add(48*time.Hour)).Open {
		t.Error("gap retested beyond MaxGapAttempts")
	}
}

func TestRankGoalThenStateThenKillChain(t *testing.T) {
	cells := []Cell{
		{TechniqueID: "T1033", Tactic: "discovery", State: Untested},
		{TechniqueID: "T1059.001", Tactic: "execution", State: TestedGap},
		{TechniqueID: "T1547", Tactic: "persistence", State: Stale},
		{TechniqueID: "T1087", Tactic: "discovery", State: Untested},
		{TechniqueID: "T1003", Tactic: "credential_access", State: Untested},
	}
	got := ids(Rank(cells, ""))
	want := "T1003,T1033,T1087,T1547,T1059.001" // untested (kill-chain), stale, gap
	if got != want {
		t.Errorf("no goal: %s; want %s", got, want)
	}
	got = ids(Rank(cells, "cobrir persistence e T1087"))
	if !strings.HasPrefix(got, "T1087,T1547,") { // both match; the untested one leads
		t.Errorf("goal match must lead: %s", got)
	}
}

func ids(cs []Cell) string {
	var s []string
	for _, c := range cs {
		s = append(s, c.TechniqueID)
	}
	return strings.Join(s, ",")
}

func TestSummarize(t *testing.T) {
	s := Summarize([]Cell{{State: Untested, Open: true}, {State: TestedDetected}, {State: Fixed}, {State: TestedGap}, {State: Stale, Open: true}})
	if s.Total != 5 || s.Untested != 1 || s.Detected != 1 || s.Fixed != 1 || s.Gap != 1 || s.Stale != 1 || s.Open != 2 || s.CoveragePct != 40 {
		t.Errorf("%+v", s)
	}
	if Summarize(nil).CoveragePct != 0 {
		t.Error("empty must be 0%")
	}
}

// ---- service with an in-memory store ----

type memStore struct {
	mu     sync.Mutex
	assets map[string]*storage.Asset
	cells  map[string]*storage.CoverageCell
}

func newMem() *memStore {
	return &memStore{assets: map[string]*storage.Asset{}, cells: map[string]*storage.CoverageCell{}}
}
func (m *memStore) UpsertAsset(_ context.Context, name, platform, source string) (*storage.Asset, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := strings.ToLower(name)
	a := m.assets[k]
	if a == nil {
		a = &storage.Asset{ID: uuid.New(), Name: name, Source: source}
		m.assets[k] = a
	}
	if platform != "" {
		a.Platform = platform
	}
	cp := *a
	return &cp, nil
}
func (m *memStore) ListAssets(context.Context) ([]storage.Asset, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []storage.Asset
	for _, a := range m.assets {
		out = append(out, *a)
	}
	return out, nil
}
func (m *memStore) ListCoverageCells(_ context.Context, host string) ([]storage.CoverageCell, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []storage.CoverageCell
	for _, c := range m.cells {
		if strings.EqualFold(c.AssetName, host) {
			out = append(out, *c)
		}
	}
	return out, nil
}
func (m *memStore) ApplyCoverage(_ context.Context, assetID uuid.UUID, tech, ds string, fn func(storage.CoverageCell) storage.CoverageCell) (*storage.CoverageCell, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := fmt.Sprintf("%s|%s|%s", assetID, tech, ds)
	cur := m.cells[k]
	if cur == nil {
		name := ""
		for _, a := range m.assets {
			if a.ID == assetID {
				name = a.Name
			}
		}
		cur = &storage.CoverageCell{ID: uuid.New(), AssetID: assetID, AssetName: name, TechniqueID: tech, DataSource: ds, State: "untested"}
	}
	next := fn(*cur)
	m.cells[k] = &next
	return &next, nil
}

type fakeCat struct{ injects []catalog.InjectSpec }

func (f fakeCat) ListApproved() []catalog.InjectSpec { return f.injects }

func verdict(host, tech, v string) *storage.Verdict {
	return &storage.Verdict{CampaignID: uuid.New(), TechniqueID: tech, TargetHost: host, Verdict: v, T0: t0}
}

func TestRecordClosesCellsAndFrontierShrinks(t *testing.T) {
	cat := fakeCat{[]catalog.InjectSpec{
		inj("psh", "T1059.001", "execution", "windows", "process_creation", "script_block_logging"),
		inj("who", "T1033", "discovery", "windows", "process_creation"),
	}}
	now := t0.Add(time.Hour)
	svc := New(newMem(), cat, Options{Now: func() time.Time { return now }})
	ctx := context.Background()

	open, err := svc.Frontier(ctx, "DC01", "windows", "", 0)
	if err != nil || len(open) != 3 {
		t.Fatalf("initial frontier = %d, %v", len(open), err)
	}
	// psh detected: both of its data-source cells close.
	if err := svc.Record(ctx, verdict("DC01", "T1059.001", "detected"), cat.injects[0]); err != nil {
		t.Fatal(err)
	}
	open, _ = svc.Frontier(ctx, "dc01", "windows", "", 0) // host match is case-insensitive
	if len(open) != 1 || open[0].TechniqueID != "T1033" {
		t.Fatalf("after detected: %+v", open)
	}
	// who missed: the gap is inside its cooldown, so the frontier is empty (nothing repeats without reason).
	if err := svc.Record(ctx, verdict("DC01", "T1033", "miss"), cat.injects[1]); err != nil {
		t.Fatal(err)
	}
	if open, _ = svc.Frontier(ctx, "DC01", "windows", "", 0); len(open) != 0 {
		t.Fatalf("a fresh gap must not be offered again: %+v", open)
	}
	// Inconclusive changes nothing.
	if err := svc.Record(ctx, verdict("DC01", "T1033", "inconclusive"), cat.injects[1]); err != nil {
		t.Fatal(err)
	}
	// 25h later the gap reopens; a detection then marks it fixed.
	now = t0.Add(26 * time.Hour)
	if open, _ = svc.Frontier(ctx, "DC01", "windows", "", 0); len(open) != 1 || open[0].State != TestedGap {
		t.Fatalf("gap should reopen: %+v", open)
	}
	if err := svc.Record(ctx, verdict("DC01", "T1033", "detected"), cat.injects[1]); err != nil {
		t.Fatal(err)
	}
	m, _ := svc.Matrix(ctx, "")
	if len(m) != 1 || m[0].Summary.Fixed != 1 || m[0].Summary.Detected != 2 || m[0].Summary.Open != 0 {
		t.Fatalf("matrix = %+v", m)
	}
}

func TestFrontierTopNAndStaleReopens(t *testing.T) {
	cat := fakeCat{[]catalog.InjectSpec{
		inj("a", "T1003", "credential_access", "any", "x"), inj("b", "T1033", "discovery", "any", "x"),
		inj("c", "T1087", "discovery", "any", "x"),
	}}
	now := t0
	svc := New(newMem(), cat, Options{TTL: time.Hour, Now: func() time.Time { return now }})
	ctx := context.Background()
	top, _ := svc.Frontier(ctx, "h", "", "", 2)
	if len(top) != 2 || top[0].TechniqueID != "T1003" {
		t.Fatalf("top-2 = %+v", top)
	}
	_ = svc.Record(ctx, verdict("h", "T1003", "detected"), cat.injects[0])
	if o, _ := svc.Frontier(ctx, "h", "", "", 0); len(o) != 2 {
		t.Fatalf("after close: %d", len(o))
	}
	now = t0.Add(2 * time.Hour) // TTL passed
	o, _ := svc.Frontier(ctx, "h", "", "", 0)
	if len(o) != 3 {
		t.Fatalf("stale cell must reopen: %+v", o)
	}
	for _, c := range o {
		if c.TechniqueID == "T1003" && c.State != Stale {
			t.Errorf("T1003 state = %s", c.State)
		}
	}
}

func TestMatrixIncludesScopeHostsWithoutWriting(t *testing.T) {
	cat := fakeCat{[]catalog.InjectSpec{inj("a", "T1003", "credential_access", "any", "x")}}
	st := newMem()
	svc := New(st, cat, Options{Hosts: []string{"canary-02", "canary-01"}})
	m, err := svc.Matrix(context.Background(), "")
	if err != nil || len(m) != 2 || m[0].Host != "canary-01" || m[0].Summary.Untested != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	if len(st.assets) != 0 {
		t.Error("Matrix must not write")
	}
	if one, _ := svc.Matrix(context.Background(), "CANARY-02"); len(one) != 1 || one[0].Host != "canary-02" {
		t.Errorf("host filter: %+v", one)
	}
}
