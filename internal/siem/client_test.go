package siem

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/config"
)

var (
	t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	t1 = t0.Add(5 * time.Minute)
)

func fixture(t *testing.T, cfg config.SIEMConfig, h http.HandlerFunc) (*Client, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	cfg.BaseURL = srv.URL
	if cfg.Username == "" {
		cfg.Username, cfg.Password = "cyclops_ro", "siem-pw"
	}
	return New(cfg, WithRetryWait(time.Millisecond)), &calls
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func ev(id, ts string) map[string]any {
	return map[string]any{"event_id": id, "event_type": "proc", "host": "canary-01", "user": "synthetic-01", "timestamp": ts}
}

func TestQueryEventsRequestAndParsing(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != pathQuery || !ok || u != "cyclops_ro" || p != "siem-pw" {
			t.Errorf("bad request %s %s auth=%v/%s", r.Method, r.URL.Path, ok, u)
		}
		var b queryBody
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Host != "canary-01" || len(b.EventIDs) != 2 || b.Limit != 100 ||
			b.From != "2026-12-17T10:00:00Z" || b.To != "2026-12-17T10:05:00Z" {
			t.Errorf("body = %+v", b)
		}
		reply(w, 200, map[string]any{"total": 2, "events": []any{
			ev("4104", "2026-12-17T10:01:27Z"),
			map[string]any{"event_id": "4688", "timestamp": "2026-12-17T07:02:00-03:00"},
		}})
	})
	res, err := c.QueryEvents(context.Background(), "canary-01", []string{"4104", "4688"}, t0, t1, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 || res.TotalFound != 2 || res.Truncated {
		t.Fatalf("res = %+v", res)
	}
	e := res.Events[0]
	if e.EventID != "4104" || e.User == nil || *e.User != "synthetic-01" || !e.Timestamp.Equal(t0.Add(87*time.Second)) {
		t.Errorf("event = %+v", e)
	}
	if res.Events[1].User != nil || res.Events[1].Timestamp.Location() != time.UTC || res.Events[1].Timestamp.Hour() != 10 {
		t.Errorf("tz/user normalisation wrong: %+v", res.Events[1])
	}
	if !strings.Contains(res.Query, `"host":"canary-01"`) {
		t.Errorf("Query not rendered for audit: %q", res.Query)
	}
}

func TestQueryEventsRejectsInvalidInputWithoutSending(t *testing.T) {
	c, calls := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]any{}) })
	ids := []string{"4688"}
	long := make([]string, 51)
	for i := range long {
		long[i] = "1"
	}
	cases := []struct {
		name     string
		host     string
		ids      []string
		from, to time.Time
		max      int
	}{
		{"host injection quote", `x" OR 1=1 --`, ids, t0, t1, 10},
		{"host with space", "canary 01", ids, t0, t1, 10},
		{"host with wildcard", "canary-*", ids, t0, t1, 10},
		{"host with slash", "a/b", ids, t0, t1, 10},
		{"empty host", "", ids, t0, t1, 10},
		{"host leading dash", "-canary", ids, t0, t1, 10},
		{"host newline", "canary\n01", ids, t0, t1, 10},
		{"id injection", "canary-01", []string{`4688" OR "1"="1`}, t0, t1, 10},
		{"id with comma", "canary-01", []string{"4688,4104"}, t0, t1, 10},
		{"empty id", "canary-01", []string{""}, t0, t1, 10},
		{"no ids", "canary-01", nil, t0, t1, 10},
		{"too many ids", "canary-01", long, t0, t1, 10},
		{"zero from", "canary-01", ids, time.Time{}, t1, 10},
		{"to before from", "canary-01", ids, t1, t0, 10},
		{"empty window", "canary-01", ids, t0, t0, 10},
		{"window too large", "canary-01", ids, t0, t0.Add(25 * time.Hour), 10},
		{"zero max", "canary-01", ids, t0, t1, 0},
		{"negative max", "canary-01", ids, t0, t1, -1},
		{"max too big", "canary-01", ids, t0, t1, 10001},
	}
	for _, tc := range cases {
		_, err := c.QueryEvents(context.Background(), tc.host, tc.ids, tc.from, tc.to, tc.max)
		if !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("%s: err = %v, want ErrInvalidQuery", tc.name, err)
		}
	}
	if *calls != 0 {
		t.Errorf("%d invalid queries reached the server", *calls)
	}
}

func TestQueryEventsAcceptsRealisticValues(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]any{"events": []any{}}) })
	for _, h := range []string{"canary-01", "CANARY_01", "host.corp.example.com", "a", "10.0.0.5"} {
		if _, err := c.QueryEvents(context.Background(), h, []string{"4688", "Sysmon-10", "7"}, t0, t1, 10); err != nil {
			t.Errorf("host %q rejected: %v", h, err)
		}
	}
}

func TestTruncationAndServerOverrun(t *testing.T) {
	// Server reports more matches than returned.
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"total": 500, "events": []any{ev("1", "2026-12-17T10:01:00Z")}})
	})
	res, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10)
	if err != nil || !res.Truncated || res.TotalFound != 500 || len(res.Events) != 1 {
		t.Errorf("res=%+v err=%v", res, err)
	}
	// Server ignores the limit and returns too many: client cuts it.
	c, _ = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"events": []any{ev("1", "2026-12-17T10:01:00Z"), ev("1", "2026-12-17T10:02:00Z"), ev("1", "2026-12-17T10:03:00Z")}})
	})
	res, err = c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 2)
	if err != nil || len(res.Events) != 2 || !res.Truncated || res.TotalFound != 3 {
		t.Errorf("overrun not capped: res=%+v err=%v", res, err)
	}
}

func TestMalformedEventsAreErrorsNotSilentlyDropped(t *testing.T) {
	for name, e := range map[string]map[string]any{
		"no timestamp":  {"event_id": "1"},
		"bad timestamp": {"event_id": "1", "timestamp": "yesterday"},
		"no event_id":   {"timestamp": "2026-12-17T10:01:00Z"},
	} {
		c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]any{"events": []any{e}}) })
		if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("nope")) })
	if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err == nil {
		t.Error("bad JSON accepted")
	}
}

func TestRetryPolicy(t *testing.T) {
	var n int32
	c, calls := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) < 3 {
			w.WriteHeader(503)
			return
		}
		reply(w, 200, map[string]any{"events": []any{}})
	})
	if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err != nil || *calls != 3 {
		t.Errorf("err=%v calls=%d, want success after 3", err, *calls)
	}
	c, calls = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err == nil || *calls != 1 {
		t.Errorf("err=%v calls=%d; 401 must not be retried", err, *calls)
	}
	c, calls = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err == nil || *calls != 3 {
		t.Errorf("err=%v calls=%d, want 1 try + 2 retries", err, *calls)
	}
}

func TestRateLimiting(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{RateLimitRPS: 50}, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]any{"events": []any{}}) })
	start := time.Now()
	for i := 0; i < 6; i++ {
		if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10); err != nil {
			t.Fatal(err)
		}
	}
	// burst of 1 at 50 rps: 5 waits of ~20ms.
	if d := time.Since(start); d < 80*time.Millisecond {
		t.Errorf("6 calls took %v; rate limit not applied", d)
	}
}

func TestRateLimiterHonoursContext(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{RateLimitRPS: 0.01}, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]any{"events": []any{}}) })
	_, _ = c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10) // consumes the burst
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.QueryEvents(ctx, "h", []string{"1"}, t0, t1, 10); err == nil {
		t.Error("expected error when context expires while rate limited")
	}
}

func TestCheckConnectivity(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != pathHealth {
			t.Errorf("path = %s", r.URL.Path)
		}
		w.WriteHeader(200)
	})
	if err := c.CheckConnectivity(context.Background()); err != nil {
		t.Errorf("err = %v", err)
	}
	c, _ = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	if err := c.CheckConnectivity(context.Background()); err == nil {
		t.Error("401 treated as connected")
	}
}

func TestGetRuleInventory(t *testing.T) {
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, []map[string]any{{"name": "PS EncodedCommand"}})
	})
	got, err := c.GetRuleInventory(context.Background())
	if err != nil || len(got) != 1 || got[0]["name"] != "PS EncodedCommand" {
		t.Errorf("got %v, %v", got, err)
	}
	c, _ = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	if _, err := c.GetRuleInventory(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
	c, _ = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{")) })
	if _, err := c.GetRuleInventory(context.Background()); err == nil {
		t.Error("bad JSON accepted")
	}
}

func TestErrorsDoNotLeakCredentialsAndRedirectsBlocked(t *testing.T) {
	var leaked int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&leaked, 1) }))
	defer evil.Close()
	c, _ := fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, evil.URL, http.StatusFound) })
	if err := c.CheckConnectivity(context.Background()); err == nil {
		t.Error("redirect accepted")
	}
	if atomic.LoadInt32(&leaked) != 0 {
		t.Error("redirect followed; credentials could leak")
	}
	c, _ = fixture(t, config.SIEMConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(strings.Repeat("y", 1000)))
	})
	err := c.CheckConnectivity(context.Background())
	if err == nil || strings.Contains(err.Error(), "siem-pw") || len(err.Error()) > 400 {
		t.Errorf("err = %v", err)
	}
}

func TestInvalidBaseURL(t *testing.T) {
	for _, base := range []string{"", "nope", "ftp://x", "http://"} {
		c := New(config.SIEMConfig{BaseURL: base})
		if err := c.CheckConnectivity(context.Background()); err == nil {
			t.Errorf("base %q: CheckConnectivity accepted", base)
		}
		if _, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 1); err == nil {
			t.Errorf("base %q: QueryEvents accepted", base)
		}
		if _, err := c.GetRuleInventory(context.Background()); err == nil {
			t.Errorf("base %q: GetRuleInventory accepted", base)
		}
	}
}
