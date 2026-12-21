package coverage

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// realStore wipes the database named by CYCLOPS_TEST_DB_URL (its name must
// contain "test"), migrates it and returns a Store; it skips when unset.
func realStore(t *testing.T) *storage.Store {
	t.Helper()
	dbURL := os.Getenv("CYCLOPS_TEST_DB_URL")
	if dbURL == "" {
		t.Skip("CYCLOPS_TEST_DB_URL not set; skipping PostgreSQL integration test")
	}
	u, err := url.Parse(dbURL)
	if err != nil || !strings.Contains(strings.TrimPrefix(u.Path, "/"), "test") {
		t.Fatalf("refusing to wipe database %q: name must contain \"test\"", u.Path)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if err := storage.Migrate(dbURL); err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(ctx, dbURL, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// The whole loop against real SQL: verdicts close cells, the frontier shrinks,
// a regression reopens, expiry reopens, and the matrix reports it.
func TestFrontierLifecycleAgainstPostgres(t *testing.T) {
	st, ctx := realStore(t), context.Background()
	c := &storage.Campaign{TechniqueID: "T1033", InjectID: "who", TargetHost: "DC01", Status: "planned", Mode: "execute", InitiatedBy: "alice"}
	if err := st.InsertCampaign(ctx, c); err != nil { // verdict rows reference a campaign
		t.Fatal(err)
	}
	cat := fakeCat{[]catalog.InjectSpec{
		inj("psh", "T1059.001", "execution", "windows", "process_creation", "script_block_logging"),
		inj("who", "T1033", "discovery", "windows", "process_creation"),
	}}
	now := t0
	svc := New(st, cat, Options{TTL: 48 * time.Hour, Now: func() time.Time { return now }, Hosts: []string{"DC01"}})
	rec := func(tech, v string) {
		vd := verdict("DC01", tech, v)
		vd.CampaignID = c.ID
		if err := svc.Record(ctx, vd, map[string]catalog.InjectSpec{"T1059.001": cat.injects[0], "T1033": cat.injects[1]}[tech]); err != nil {
			t.Fatal(err)
		}
	}
	if open, err := svc.Frontier(ctx, "DC01", "windows", "", 0); err != nil || len(open) != 3 {
		t.Fatalf("initial = %d %v", len(open), err)
	}
	rec("T1059.001", "detected")
	rec("T1033", "miss")
	rec("T1033", "inconclusive")
	if open, _ := svc.Frontier(ctx, "dc01", "windows", "", 0); len(open) != 0 {
		t.Fatalf("detected cells and a fresh gap must all be closed: %+v", open)
	}
	m, err := svc.Matrix(ctx, "")
	if err != nil || len(m) != 1 || m[0].Platform != "windows" || m[0].Summary.Detected != 2 || m[0].Summary.Gap != 1 {
		t.Fatalf("matrix = %+v %v", m, err)
	}
	// Gap reopens after the cooldown, is fixed by a detection; Attempts reset.
	now = t0.Add(25 * time.Hour)
	if open, _ := svc.Frontier(ctx, "DC01", "windows", "", 0); len(open) != 1 || open[0].Attempts != 1 {
		t.Fatalf("gap should reopen with attempts=1: %+v", open)
	}
	rec("T1033", "detected")
	cells, _ := st.ListCoverageCells(ctx, "DC01")
	for _, sc := range cells {
		if sc.TechniqueID == "T1033" && (sc.State != "fixed" || sc.Attempts != 0) {
			t.Errorf("T1033 = %+v", sc)
		}
	}
	// TTL (48h after the T0 of each verdict) passes: everything is stale and open again.
	now = t0.Add(80 * time.Hour)
	if open, _ := svc.Frontier(ctx, "DC01", "windows", "", 0); len(open) != 3 {
		t.Fatalf("expired cells must reopen: %d", len(open))
	}
	// Regression: a miss on a fixed cell is a gap again.
	rec("T1033", "miss")
	cells, _ = st.ListCoverageCells(ctx, "DC01")
	for _, sc := range cells {
		if sc.TechniqueID == "T1033" && sc.State != "tested_gap" {
			t.Errorf("regression not recorded: %+v", sc)
		}
	}
}
