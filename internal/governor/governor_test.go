package governor

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeCounter struct {
	all, host int
	err       error
	calls     []string
}

func (f *fakeCounter) CountExecutions(_ context.Context, _ time.Time, host string) (int, error) {
	f.calls = append(f.calls, host)
	if f.err != nil {
		return 0, f.err
	}
	if host == "" {
		return f.all, nil
	}
	return f.host, nil
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse("2006-01-02 15:04", s) // 2026-12-21 is a Monday
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestParseWindows(t *testing.T) {
	w, err := ParseWindows("mon-fri 09:00-17:00; sat 10:00-12:00;daily 22:00-06:00; sat-mon 01:00-02:00; mon,wed 08:00-09:00;")
	if err != nil || len(w) != 5 {
		t.Fatalf("%v %v", w, err)
	}
	if !w[0].Days[1] || !w[0].Days[5] || w[0].Days[0] || w[0].Days[6] || w[0].Start != 540 || w[0].End != 1020 {
		t.Errorf("mon-fri = %+v", w[0])
	}
	if !w[3].Days[6] || !w[3].Days[0] || !w[3].Days[1] || w[3].Days[2] {
		t.Errorf("sat-mon must wrap the week: %+v", w[3].Days)
	}
	if !w[4].Days[1] || !w[4].Days[3] || w[4].Days[2] {
		t.Errorf("mon,wed = %+v", w[4].Days)
	}
	if w, err := ParseWindows("  "); err != nil || len(w) != 0 {
		t.Errorf("blank = %v %v", w, err)
	}
	for _, bad := range []string{"mon 9-17", "mon", "funday 09:00-10:00", "mon 09:00-09:00", "mon 25:00-26:00", "mon 09:00", "mon 9:5-10:00", "mon 24:30-25:00"} {
		if _, err := ParseWindows(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInWindowSameDayAndOvernight(t *testing.T) {
	w, _ := ParseWindows("mon-fri 09:00-17:00; fri 22:00-06:00")
	g := New(&fakeCounter{}, Options{Windows: w})
	for s, want := range map[string]bool{
		"2026-12-21 09:00": true, "2026-12-21 16:59": true, "2026-12-21 17:00": false, "2026-12-21 08:59": false, // Monday
		"2026-12-25 23:30": true,  // Friday night, inside the overnight window
		"2026-12-26 03:00": true,  // Saturday small hours still belong to Friday's window
		"2026-12-26 06:00": false, // window ended
		"2026-12-26 12:00": false, // Saturday noon
		"2026-12-27 03:00": false, // Sunday small hours: Saturday has no window
	} {
		err := g.InWindow(at(t, s))
		if (err == nil) != want {
			t.Errorf("%s: err=%v want allowed=%v", s, err, want)
		}
		if err != nil && !errors.Is(err, ErrOutsideWindow) {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := New(&fakeCounter{}, Options{}).InWindow(at(t, "2026-12-26 03:00")); err != nil {
		t.Errorf("no windows must always allow: %v", err)
	}
}

func TestWindowsUseTheConfiguredZone(t *testing.T) {
	loc, err := time.LoadLocation("America/Sao_Paulo") // UTC-3
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	w, _ := ParseWindows("mon 09:00-10:00")
	g := New(&fakeCounter{}, Options{Windows: w, Location: loc})
	if g.InWindow(at(t, "2026-12-21 12:30")) != nil { // 09:30 in São Paulo
		t.Error("09:30 local must be allowed")
	}
	if g.InWindow(at(t, "2026-12-21 09:30")) == nil { // 06:30 in São Paulo
		t.Error("06:30 local must be refused")
	}
}

func TestAdmitOnlyLimitsRealExecutions(t *testing.T) {
	c := &fakeCounter{all: 999, host: 999}
	w, _ := ParseWindows("sat 10:00-11:00")
	g := New(c, Options{MaxPerHour: 1, MaxPerHostPerHour: 1, Windows: w, Now: func() time.Time { return at(t, "2026-12-21 12:00") }})
	for _, x := range []struct {
		mode string
		dry  bool
	}{{"execute", true}, {"measure", false}, {"measure", true}} {
		if err := g.Admit(context.Background(), "h", x.mode, x.dry); err != nil {
			t.Errorf("%+v must never be limited: %v", x, err)
		}
	}
	if len(c.calls) != 0 {
		t.Error("the store was consulted for a non-noisy run")
	}
	if err := g.Admit(context.Background(), "h", "execute", false); !errors.Is(err, ErrOutsideWindow) {
		t.Errorf("real execution outside the window: %v", err)
	}
}

func TestAdmitBudgetGlobalAndPerHost(t *testing.T) {
	now := func() time.Time { return at(t, "2026-12-21 12:00") }
	c := &fakeCounter{all: 2, host: 0}
	g := New(c, Options{MaxPerHour: 3, MaxPerHostPerHour: 2, Now: now})
	if err := g.Admit(context.Background(), "canary-01", "execute", false); err != nil {
		t.Fatal(err)
	}
	c.all = 3
	if err := g.Admit(context.Background(), "canary-01", "execute", false); !errors.Is(err, ErrRateLimited) {
		t.Errorf("global: %v", err)
	}
	c.all, c.host = 0, 2
	if err := g.Admit(context.Background(), "canary-01", "execute", false); !errors.Is(err, ErrRateLimited) {
		t.Errorf("per host: %v", err)
	}
	// a limit of 0 is off
	c.all, c.host = 100, 100
	if err := New(c, Options{Now: now}).Admit(context.Background(), "h", "execute", false); err != nil {
		t.Errorf("disabled limits refused: %v", err)
	}
}

func TestAdmitFailsClosedWhenTheCountFails(t *testing.T) {
	g := New(&fakeCounter{err: errors.New("db down")}, Options{MaxPerHour: 5, Now: func() time.Time { return at(t, "2026-12-21 12:00") }})
	err := g.Admit(context.Background(), "h", "execute", false)
	if err == nil || errors.Is(err, ErrRateLimited) {
		t.Errorf("a store failure must refuse (not look like a limit): %v", err)
	}
}

func TestCheckWindowOnlyForRealRuns(t *testing.T) {
	w, _ := ParseWindows("sat 10:00-11:00")
	g := New(&fakeCounter{}, Options{Windows: w, Now: func() time.Time { return at(t, "2026-12-21 12:00") }})
	if g.CheckWindow(false) != nil {
		t.Error("non-real run was blocked")
	}
	if !errors.Is(g.CheckWindow(true), ErrOutsideWindow) {
		t.Error("real run outside the window was allowed")
	}
}
