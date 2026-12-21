package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type hook struct {
	mu     sync.Mutex
	bodies []map[string]any
	status int
	block  chan struct{}
}

func newHook(t *testing.T, status int) (*hook, *httptest.Server) {
	h := &hook{status: status}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.block != nil {
			<-h.block
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		h.mu.Lock()
		h.bodies = append(h.bodies, m)
		h.mu.Unlock()
		w.WriteHeader(h.status)
	}))
	t.Cleanup(srv.Close)
	return h, srv
}

func (h *hook) got() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any(nil), h.bodies...)
}

func drain(n *Notifier) { n.Close(context.Background()) }

func TestNewValidation(t *testing.T) {
	for _, u := range []string{"", "ftp://x/y", "http://example.com/hook", "https://user:pw@example.com/h", "https:///nohost", "not a url"} {
		if _, err := New(Options{URL: u}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := New(Options{URL: "https://hooks.example.com/T/B/x", Format: "carrier-pigeon"}); err == nil {
		t.Error("unknown format accepted")
	}
	n, err := New(Options{URL: "http://127.0.0.1:9/h"})
	if err != nil {
		t.Fatalf("loopback http must be allowed: %v", err)
	}
	drain(n)
}

func TestMissIsSentAsSlackTextWithOnlyAllowListedFields(t *testing.T) {
	h, srv := newHook(t, 200)
	n, _ := New(Options{URL: srv.URL})
	n.Notify("campaign", "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95", "verdict_recorded", "correlator", map[string]any{
		"verdict": "miss", "technique_id": "T1059.001", "inject_id": "psh", "target_host": "canary-01", "reason": "no 4104 in window",
		"events": []any{"RAW-SIEM-EVENT-SECRET"}, "password": "hunter2"})
	drain(n)
	b := h.got()
	if len(b) != 1 {
		t.Fatalf("sent %d", len(b))
	}
	text := b[0]["text"].(string)
	for _, want := range []string{"Detection verdict", "campaign 6027c0a6", "verdict=miss", "technique_id=T1059.001", "target_host=canary-01"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
	if strings.Contains(text, "SECRET") || strings.Contains(text, "hunter2") || len(b[0]) != 1 {
		t.Errorf("non-allow-listed data leaked: %v", b[0])
	}
}

func TestGenericFormatCarriesStructure(t *testing.T) {
	h, srv := newHook(t, 200)
	n, _ := New(Options{URL: srv.URL, Format: FormatGeneric})
	n.Notify("approval", "abcdef123456", "approval_requested", "alice", map[string]any{"inject_id": "dump", "target_host": "canary-02"})
	drain(n)
	b := h.got()
	if len(b) != 1 || b[0]["event"] != "approval_requested" || b[0]["actor"] != "alice" || b[0]["entity_type"] != "approval" || b[0]["entity_id"] != "abcdef123456" {
		t.Errorf("%v", b)
	}
}

func TestOnlyEventsThatNeedAHumanAreSent(t *testing.T) {
	cases := []struct {
		action  string
		payload map[string]any
		want    bool
	}{
		{"verdict_recorded", map[string]any{"verdict": "detected"}, false},
		{"verdict_recorded", map[string]any{"verdict": "inconclusive"}, false},
		{"verdict_recorded", map[string]any{"verdict": "partial"}, true},
		{"gaps_recorded", map[string]any{"gap_types": []string{"rule_gap"}}, true},
		{"sigma_generated", map[string]any{"reused": true}, false},
		{"sigma_generated", map[string]any{"reused": false}, true},
		{"sigma_promoted", map[string]any{"pr_url": "https://git/pr/1"}, true},
		{"retest_fixed", nil, true},
		{"retest_pending", nil, false}, // an intermediate retry is not news
		{"campaign_created", nil, false},
		{"campaign_started", nil, false},
		{"mission_completed", nil, false},
		{"mission_error", map[string]any{"reason": "too many consecutive failures"}, true},
		{"submit_refused", map[string]any{"reason": "budget"}, true},
		{"session_login", nil, false},
	}
	for _, c := range cases {
		if _, ok := Describe("x", "id", c.action, c.payload); ok != c.want {
			t.Errorf("%s %v: ok=%v want %v", c.action, c.payload, ok, c.want)
		}
	}
}

func TestChatMarkupAndControlCharsAreNeutralized(t *testing.T) {
	text, _ := Describe("campaign", "id", "verdict_recorded", map[string]any{"verdict": "miss",
		"reason": "<!channel> click <https://evil.example|here> @everyone `x` *bold*\nnew line\x00\x07" + strings.Repeat("A", 500)})
	for _, bad := range []string{"<!channel>", "<https", "@everyone", "`", "*bold*", "\n", "\x00", "|"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q survived in %q", bad, text)
		}
	}
	if len(text) > 400 {
		t.Errorf("message not bounded: %d bytes", len(text))
	}
}

func TestIdenticalMessagesAreThrottledThenAllowedAgain(t *testing.T) {
	h, srv := newHook(t, 200)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	n, _ := New(Options{URL: srv.URL, Throttle: time.Minute, Now: func() time.Time { return now }})
	p := map[string]any{"verdict": "miss", "technique_id": "T1"}
	n.Notify("campaign", "same", "verdict_recorded", "a", p)
	n.Notify("campaign", "same", "verdict_recorded", "a", p)
	now = now.Add(2 * time.Minute)
	n.Notify("campaign", "same", "verdict_recorded", "a", p)
	drain(n)
	if got := len(h.got()); got != 2 {
		t.Errorf("sent %d, want 2 (one throttled)", got)
	}
}

func TestSlowOrFailingWebhookNeverBlocksAndIsCounted(t *testing.T) {
	h, srv := newHook(t, 200)
	h.block = make(chan struct{})
	n, _ := New(Options{URL: srv.URL, Queue: 2, Timeout: 200 * time.Millisecond})
	start := time.Now()
	for i := 0; i < 50; i++ {
		n.Notify("campaign", string(rune('a'+i%26))+strings.Repeat("x", i), "gaps_recorded", "a", map[string]any{"technique_id": "T" + strings.Repeat("1", i%7)})
	}
	if time.Since(start) > time.Second {
		t.Fatal("Notify blocked the caller")
	}
	if n.Dropped() == 0 {
		t.Error("overflow not counted")
	}
	close(h.block)
	drain(n)

	_, bad := newHook(t, 500)
	n2, _ := New(Options{URL: bad.URL})
	n2.Notify("campaign", "x", "gaps_recorded", "a", map[string]any{"technique_id": "T1"})
	drain(n2)
	if n2.Dropped() != 1 {
		t.Errorf("a failed delivery must be counted: %d", n2.Dropped())
	}
}

func TestErrorsNeverContainTheSecretURL(t *testing.T) {
	n, _ := New(Options{URL: "http://127.0.0.1:1/services/T000/B000/SECRETTOKEN", Timeout: 200 * time.Millisecond})
	err := n.send(message{text: "x"})
	if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") || strings.Contains(err.Error(), "127.0.0.1:1/services") {
		t.Errorf("err = %v", err)
	}
	drain(n)
}

func TestRedirectsAreNotFollowedAndNotifyAfterCloseIsSafe(t *testing.T) {
	target, tsrv := newHook(t, 200)
	redir := httptest.NewServer(http.RedirectHandler(tsrv.URL, http.StatusFound))
	defer redir.Close()
	n, _ := New(Options{URL: redir.URL})
	n.Notify("campaign", "x", "gaps_recorded", "a", map[string]any{"technique_id": "T1"})
	drain(n)
	if len(target.got()) != 0 {
		t.Error("a redirect was followed")
	}
	n.Notify("campaign", "y", "gaps_recorded", "a", map[string]any{"technique_id": "T2"}) // must not panic
}
