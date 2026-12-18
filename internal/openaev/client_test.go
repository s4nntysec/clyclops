package openaev

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/config"
)

var testScope = config.ScopeConfig{
	CanaryHosts: []string{"canary-01", "Canary-02"},
	CanaryUsers: []string{"synthetic-01"},
}

// fixture starts an httptest server counting requests and returns a client
// pointed at it with fast retries.
func fixture(t *testing.T, retries int, h http.HandlerFunc) (*Client, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "secret-key", TimeoutSeconds: 5, MaxRetries: retries},
		testScope, WithRetryWait(time.Millisecond))
	return c, &calls
}

func jsonReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func str(s string) *string { return &s }

func TestListInjectsSendsAuthAndDecodes(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != pathListInjects {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer secret-key" {
			t.Errorf("Authorization = %q", got)
		}
		jsonReply(w, 200, []map[string]any{{"id": "a"}, {"id": "b"}})
	})
	got, err := c.ListInjects(context.Background())
	if err != nil || len(got) != 2 || got[0]["id"] != "a" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestReadsRetryOn5xxThenSucceed(t *testing.T) {
	var n int32
	c, calls := fixture(t, 3, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) < 3 {
			w.WriteHeader(503)
			return
		}
		jsonReply(w, 200, []map[string]any{})
	})
	if _, err := c.ListInjects(context.Background()); err != nil {
		t.Fatalf("err = %v", err)
	}
	if *calls != 3 {
		t.Errorf("calls = %d, want 3", *calls)
	}
}

func TestReadsGiveUpAfterMaxRetries(t *testing.T) {
	c, calls := fixture(t, 2, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	if _, err := c.ListInjects(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if *calls != 3 { // 1 try + 2 retries
		t.Errorf("calls = %d, want 3", *calls)
	}
}

func TestReadsDoNotRetryOn4xx(t *testing.T) {
	c, calls := fixture(t, 3, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	if _, err := c.ListInjects(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if *calls != 1 {
		t.Errorf("calls = %d, want 1", *calls)
	}
}

func TestFireInjectOutOfScopeSendsNothing(t *testing.T) {
	c, calls := fixture(t, 3, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "queued"}) })
	cases := []struct {
		name string
		host string
		user *string
	}{
		{"host not listed", "prod-db-01", nil},
		{"empty host", "", nil},
		{"whitespace host", "   ", nil},
		{"substring of listed host", "canary", nil},
		{"user not listed", "canary-01", str("domain-admin")},
		{"empty user", "canary-01", str("")},
	}
	for _, tc := range cases {
		_, err := c.FireInject(context.Background(), "psh-encodedcmd", tc.host, tc.user, "camp-1", false)
		if !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: err = %v, want ErrOutOfScope", tc.name, err)
		}
	}
	if *calls != 0 {
		t.Errorf("%d request(s) reached the server; out-of-scope must send none", *calls)
	}
}

func TestFireInjectUserDeniedWhenNoCanaryUsersConfigured(t *testing.T) {
	c := New(config.OpenAEVConfig{BaseURL: "http://127.0.0.1:1"}, config.ScopeConfig{CanaryHosts: []string{"h"}})
	if _, err := c.FireInject(context.Background(), "i", "h", str("anyone"), "c", false); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("err = %v, want ErrOutOfScope (deny by default)", err)
	}
}

func TestFireInjectScopeIsCaseInsensitive(t *testing.T) {
	c, calls := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "queued"}) })
	if _, err := c.FireInject(context.Background(), "i", "CANARY-02", nil, "c", false); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Errorf("calls = %d", *calls)
	}
}

func TestFireInjectDryRunNeverContactsServer(t *testing.T) {
	c, calls := fixture(t, 3, func(w http.ResponseWriter, r *http.Request) { t.Error("server contacted during dry run") })
	res, err := c.FireInject(context.Background(), "psh-encodedcmd", "canary-01", nil, "camp-1", true)
	if err != nil || !res.DryRun || res.Status != StatusCompleted {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if *calls != 0 {
		t.Errorf("calls = %d, want 0", *calls)
	}
	// A dry run is still scope-checked.
	if _, err := c.FireInject(context.Background(), "i", "prod-01", nil, "c", true); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("dry run out of scope = %v", err)
	}
}

func TestFireInjectRequestShape(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/injects/psh%2Fencoded/fire" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
		}
		if r.Header.Get("Idempotency-Key") != "camp-9" {
			t.Errorf("Idempotency-Key = %q", r.Header.Get("Idempotency-Key"))
		}
		var b map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		if b["campaign_id"] != "camp-9" || b["target_host"] != "canary-01" || b["target_user"] != "synthetic-01" {
			t.Errorf("body = %s", raw)
		}
		jsonReply(w, 202, map[string]any{"status": "Queued", "started_at": "2026-12-17T10:00:00Z"})
	})
	res, err := c.FireInject(context.Background(), "psh/encoded", "canary-01", str("synthetic-01"), "camp-9", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusQueued || res.TargetHost != "canary-01" || res.CampaignID != "camp-9" ||
		res.StartedAt == nil || res.StartedAt.Hour() != 10 {
		t.Errorf("res = %+v", res)
	}
}

func TestFireInjectIsNeverRetried(t *testing.T) {
	c, calls := fixture(t, 5, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) })
	if _, err := c.FireInject(context.Background(), "i", "canary-01", nil, "c", false); err == nil {
		t.Fatal("expected error")
	}
	if *calls != 1 {
		t.Errorf("calls = %d; a write must be sent exactly once", *calls)
	}
}

func TestFireInjectRequiresIDs(t *testing.T) {
	c, calls := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {})
	if _, err := c.FireInject(context.Background(), "", "canary-01", nil, "c", false); err == nil {
		t.Error("empty injectID accepted")
	}
	if _, err := c.FireInject(context.Background(), "i", "canary-01", nil, " ", false); err == nil {
		t.Error("empty campaignID accepted")
	}
	if *calls != 0 {
		t.Error("request sent despite invalid input")
	}
}

func TestErrorsNeverLeakAPIKeyAndTruncateBody(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(strings.Repeat("x", 1000)))
	})
	_, err := c.ListInjects(context.Background())
	if err == nil || strings.Contains(err.Error(), "secret-key") || len(err.Error()) > 400 {
		t.Errorf("err = %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&leaked, 1) }))
	defer evil.Close()
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, evil.URL, http.StatusFound) })
	if _, err := c.ListInjects(context.Background()); err == nil {
		t.Error("expected error on redirect")
	}
	if atomic.LoadInt32(&leaked) != 0 {
		t.Error("redirect was followed; API key could leak")
	}
}

func TestGetCampaignStatusMappingAndNotFound(t *testing.T) {
	cases := map[string]string{"pending": StatusQueued, "IN_PROGRESS": StatusRunning,
		"success": StatusCompleted, "error": StatusFailed, "cancelled": StatusFailed}
	for raw, want := range cases {
		c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {
			jsonReply(w, 200, map[string]any{"status": raw, "completed_at": "2026-12-17T10:01:00Z", "inject_id": "psh"})
		})
		res, err := c.GetCampaignStatus(context.Background(), "camp")
		if err != nil || res.Status != want || res.InjectID != "psh" || res.CompletedAt == nil {
			t.Errorf("%s: res=%+v err=%v, want %s", raw, res, err, want)
		}
	}
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	if _, err := c.GetCampaignStatus(context.Background(), "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestUnknownStatusAndBadJSONAreErrors(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "weird"}) })
	if _, err := c.GetCampaignStatus(context.Background(), "x"); err == nil {
		t.Error("unknown status accepted")
	}
	c, _ = fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not json")) })
	if _, err := c.GetCampaignStatus(context.Background(), "x"); err == nil {
		t.Error("bad JSON accepted")
	}
	if _, err := c.ListInjects(context.Background()); err == nil {
		t.Error("bad JSON accepted by ListInjects")
	}
}

func TestWaitForCompletionPollsUntilDone(t *testing.T) {
	var n int32
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) {
		st := "running"
		if atomic.AddInt32(&n, 1) >= 3 {
			st = "completed"
		}
		jsonReply(w, 200, map[string]any{"status": st})
	})
	res, err := c.WaitForCompletion(context.Background(), "camp", 5*time.Second, 5*time.Millisecond)
	if err != nil || res.Status != StatusCompleted || n != 3 {
		t.Errorf("res=%+v err=%v polls=%d", res, err, n)
	}
}

func TestWaitForCompletionReturnsFailedResultWithoutError(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "failed"}) })
	res, err := c.WaitForCompletion(context.Background(), "camp", time.Second, time.Millisecond)
	if err != nil || res.Status != StatusFailed {
		t.Errorf("res=%+v err=%v", res, err)
	}
}

func TestWaitForCompletionTimeout(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "running"}) })
	res, err := c.WaitForCompletion(context.Background(), "camp", 60*time.Millisecond, 10*time.Millisecond)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if res == nil || res.Status != StatusRunning {
		t.Errorf("last result not returned: %+v", res)
	}
}

func TestWaitForCompletionContextCancelled(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, map[string]any{"status": "running"}) })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	_, err := c.WaitForCompletion(ctx, "camp", 10*time.Second, 10*time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestWaitForCompletionPropagatesHardErrors(t *testing.T) {
	c, _ := fixture(t, 0, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	if _, err := c.WaitForCompletion(context.Background(), "camp", time.Second, time.Millisecond); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestInvalidBaseURLFailsEveryCall(t *testing.T) {
	for _, base := range []string{"", "not a url", "ftp://x", "http://"} {
		c := New(config.OpenAEVConfig{BaseURL: base}, testScope)
		if _, err := c.ListInjects(context.Background()); err == nil {
			t.Errorf("base %q: ListInjects accepted", base)
		}
		if _, err := c.FireInject(context.Background(), "i", "canary-01", nil, "c", false); err == nil {
			t.Errorf("base %q: FireInject accepted", base)
		}
		if _, err := c.GetCampaignStatus(context.Background(), "c"); err == nil {
			t.Errorf("base %q: GetCampaignStatus accepted", base)
		}
	}
}

func TestTransportErrorSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing listening
	c := New(config.OpenAEVConfig{BaseURL: url, MaxRetries: 1, TimeoutSeconds: 1}, testScope, WithRetryWait(time.Millisecond))
	if _, err := c.ListInjects(context.Background()); err == nil {
		t.Error("expected transport error")
	}
}
