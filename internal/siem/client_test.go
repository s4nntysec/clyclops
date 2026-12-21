package siem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/config"
)

var (
	t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(5 * time.Minute)
)

// fakeSIEM implements the FortiSIEM async flow.
type fakeSIEM struct {
	mu         sync.Mutex
	submitted  []string
	progress   []string // successive progress answers
	events     string
	pages      []string // paths of event page requests
	user, pw   string
	submitBody string
	submitCode int
}

func (f *fakeSIEM) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != f.user || p != f.pw {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == pathQuery:
			b := make([]byte, 1<<16)
			n, _ := r.Body.Read(b)
			f.submitted = append(f.submitted, string(b[:n]))
			if f.submitCode != 0 {
				w.WriteHeader(f.submitCode)
				return
			}
			fmt.Fprint(w, f.submitBody)
		case strings.HasPrefix(r.URL.Path, pathProgress):
			a := "100"
			if len(f.progress) > 0 {
				a, f.progress = f.progress[0], f.progress[1:]
			}
			fmt.Fprint(w, a)
		case strings.HasPrefix(r.URL.Path, pathEvents):
			f.pages = append(f.pages, r.URL.Path)
			fmt.Fprint(w, f.events)
		default:
			w.WriteHeader(404)
		}
	})
}

func xmlEvents(total int, evs ...string) string {
	return fmt.Sprintf(`<response requestId="1"><result><error code="0"/><queryResult queryId="1" start="0" totalCount="%d"><events>%s</events></queryResult></result></response>`, total, strings.Join(evs, ""))
}

func xmlEvent(attrs map[string]string) string {
	var b strings.Builder
	b.WriteString("<event><attributes>")
	for k, v := range attrs {
		fmt.Fprintf(&b, `<attribute name="%s">%s</attribute>`, k, v)
	}
	b.WriteString("</attributes></event>")
	return b.String()
}

func newFake(t *testing.T) (*fakeSIEM, *Client) {
	t.Helper()
	f := &fakeSIEM{user: "super/svc", pw: "s3cr3t", submitBody: "1234,1700000000"}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	c := New(config.SIEMConfig{BaseURL: srv.URL, Username: f.user, Password: f.pw}, WithRetries(0), WithPolling(time.Millisecond, 200*time.Millisecond))
	return f, c
}

func query(c *Client) (*QueryResult, error) {
	return c.QueryEvents(context.Background(), "canary-01", []string{"4104", "4688"}, t0, t1, 100)
}

func TestQueryFlowSubmitPollFetchAndNormalise(t *testing.T) {
	f, c := newFake(t)
	f.progress = []string{"10", "55", "100"}
	f.events = xmlEvents(2,
		xmlEvent(map[string]string{"eventType": "Win-PowerShell-4104", "hostName": "canary-01", "eventTime": "2026-12-18T12:01:30Z", "user": "svc"}),
		xmlEvent(map[string]string{"eventType": "Win-Security-4688", "reptDevName": "canary-01", "phRecvTime": "1766059320", "winEventId": "4688"}))
	res, err := query(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 || res.TotalFound != 2 || res.Truncated {
		t.Fatalf("res = %+v", res)
	}
	a, b := res.Events[0], res.Events[1]
	if a.EventID != "4104" || a.Host != "canary-01" || !a.Timestamp.Equal(time.Date(2026, 12, 18, 12, 1, 30, 0, time.UTC)) || a.User == nil || *a.User != "svc" {
		t.Errorf("event0 = %+v", a)
	}
	if b.EventID != "4688" || b.Host != "canary-01" || b.Timestamp.Unix() != 1766059320 {
		t.Errorf("event1 = %+v", b)
	}
	if len(f.submitted) != 1 || f.pages[0] != pathEvents+"1234,1700000000/0/101" {
		t.Errorf("submitted=%d pages=%v", len(f.submitted), f.pages)
	}
	q := f.submitted[0]
	for _, want := range []string{fmt.Sprintf("<Low>%d</Low>", t0.Unix()), fmt.Sprintf("<High>%d</High>", t1.Unix()), `window="300"`,
		"hostName = &#34;canary-01&#34;", "eventType CONTAIN &#34;4104&#34;", "winEventId = &#34;4688&#34;"} {
		if !strings.Contains(q, want) {
			t.Errorf("query lacks %q:\n%s", want, q)
		}
	}
	if res.Query != q {
		t.Error("stored query must equal the submitted query")
	}
}

func TestQueryIDFormats(t *testing.T) {
	for body, want := range map[string]string{
		"1234,1700000000": "1234,1700000000",
		"  Q-77  \n":      "Q-77",
		`<response><result>555,99</result></response>`:  "555,99",
		`<response><queryId>abc.1</queryId></response>`: "abc.1",
		`<?xml version="1.0"?><response requestId="13140100" timestamp="1"><result><error code="0"/><expireTime>1797641712655</expireTime></result></response>`: "13140100,1797641712655",
	} {
		got, err := queryIDFrom([]byte(body))
		if err != nil || got != want {
			t.Errorf("%q => %q, %v", body, got, err)
		}
	}
	for _, bad := range []string{"", "<html>login</html>", "a b", "../../etc", strings.Repeat("1", 200), "<response><result></result></response>"} {
		if _, err := queryIDFrom([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProgressParsing(t *testing.T) {
	for in, want := range map[string]int{"0": 0, " 100 ": 100, "55%": 55, "<r>42</r>": 42,
		`<response requestId="1"><result><error code="0"/><expireTime>9</expireTime><progress>49</progress></result></response>`: 49} {
		if got, err := parseProgress([]byte(in)); err != nil || got != want {
			t.Errorf("%q => %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", "101", "-1"} {
		if _, err := parseProgress([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInvalidInputIsRejectedBeforeAnythingIsSent(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	cases := []struct {
		name     string
		host     string
		ids      []string
		from, to time.Time
		max      int
	}{
		{"quote in host", `a" OR 1=1 --`, []string{"4104"}, t0, t1, 10},
		{"xml in host", `a</SingleEvtConstr>`, []string{"4104"}, t0, t1, 10},
		{"space in host", "a b", []string{"4104"}, t0, t1, 10},
		{"empty host", "", []string{"4104"}, t0, t1, 10},
		{"quote in id", "h", []string{`4104" OR "1"="1`}, t0, t1, 10},
		{"no ids", "h", nil, t0, t1, 10},
		{"too many ids", "h", make([]string, 51), t0, t1, 10},
		{"inverted window", "h", []string{"1"}, t1, t0, 10},
		{"zero time", "h", []string{"1"}, time.Time{}, t1, 10},
		{"window > 24h", "h", []string{"1"}, t0, t0.Add(25 * time.Hour), 10},
		{"limit 0", "h", []string{"1"}, t0, t1, 0},
		{"limit huge", "h", []string{"1"}, t0, t1, 10001},
	}
	for _, tc := range cases {
		if tc.name == "too many ids" {
			for i := range tc.ids {
				tc.ids[i] = "1"
			}
		}
		if _, err := c.QueryEvents(ctx, tc.host, tc.ids, tc.from, tc.to, tc.max); !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	if len(f.submitted) != 0 {
		t.Errorf("%d queries reached the SIEM", len(f.submitted))
	}
}

func TestPaginationTruncationAndCap(t *testing.T) {
	f, c := newFake(t)
	var evs []string
	for i := 0; i < 4; i++ {
		evs = append(evs, xmlEvent(map[string]string{"eventType": "Win-4104", "hostName": "canary-01", "eventTime": "2026-12-18T12:00:01Z"}))
	}
	f.events = xmlEvents(40, evs...) // server ignores the limit and says there are 40
	res, err := c.QueryEvents(context.Background(), "canary-01", []string{"4104"}, t0, t1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 || res.TotalFound != 40 || !res.Truncated {
		t.Errorf("events=%d total=%d truncated=%v", len(res.Events), res.TotalFound, res.Truncated)
	}
}

func TestMalformedEventsAreErrorsNotSilentlyDropped(t *testing.T) {
	for name, attrs := range map[string]map[string]string{
		"no timestamp":  {"eventType": "Win-4104", "hostName": "h"},
		"bad timestamp": {"eventType": "Win-4104", "hostName": "h", "eventTime": "yesterday"},
	} {
		f, c := newFake(t)
		f.events = xmlEvents(1, xmlEvent(attrs))
		if _, err := c.QueryEvents(context.Background(), "h", []string{"4104"}, t0, t1, 10); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	f, c := newFake(t)
	f.events = "<not-xml"
	if _, err := query(c); err == nil {
		t.Error("garbage events body accepted")
	}
}

// FortiSIEM's CONTAIN is a substring match: asking for Sysmon id "1" also
// returns "Win-Sysmon-10-..." and "Win-Sysmon-11-...". Those are noise, never
// evidence, and must not fail the query or count toward truncation.
func TestShortSysmonIDsMatchWholeTokensOnly(t *testing.T) {
	f, c := newFake(t)
	f.events = xmlEvents(4,
		xmlEvent(map[string]string{"eventType": "Win-Sysmon-1-ProcessCreate", "hostName": "h", "eventTime": "2026-12-18T12:00:01Z"}),
		xmlEvent(map[string]string{"eventType": "Win-Sysmon-10-ProcessAccess", "hostName": "h", "eventTime": "2026-12-18T12:00:02Z"}),
		xmlEvent(map[string]string{"eventType": "Win-Sysmon-11-FileCreate", "hostName": "h", "eventTime": "2026-12-18T12:00:03Z"}),
		xmlEvent(map[string]string{"eventType": "Something-else", "hostName": "h", "eventTime": "2026-12-18T12:00:04Z"}))
	res, err := c.QueryEvents(context.Background(), "h", []string{"1"}, t0, t1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || res.Events[0].EventID != "1" || res.Truncated {
		t.Errorf("events=%d truncated=%v: %+v", len(res.Events), res.Truncated, res.Events)
	}
}

func TestEventTypeHasID(t *testing.T) {
	for _, c := range []struct {
		typ, id string
		want    bool
	}{
		{"Win-Sysmon-1-ProcessCreate", "1", true}, {"Win-Sysmon-10-ProcessAccess", "1", false}, {"Win-Sysmon-10-ProcessAccess", "10", true},
		{"Win-Security-4688", "4688", true}, {"Win-Security-46880", "4688", false}, {"4688", "4688", true}, {"x4688", "4688", false},
		{"Win-Sysmon-11-1-X", "1", true}, {"", "1", false}, {"abc", "", false},
	} {
		if got := eventTypeHasID(c.typ, c.id); got != c.want {
			t.Errorf("eventTypeHasID(%q,%q) = %v", c.typ, c.id, got)
		}
	}
}

func TestAuthAndHTTPErrors(t *testing.T) {
	f, _ := newFake(t)
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	bad := New(config.SIEMConfig{BaseURL: srv.URL, Username: "super/svc", Password: "wrong"}, WithRetries(0))
	if _, err := query(bad); !errors.Is(err, ErrAuth) {
		t.Errorf("err = %v", err)
	}
	if err := bad.CheckConnectivity(context.Background()); !errors.Is(err, ErrAuth) {
		t.Errorf("connectivity = %v", err)
	}
	for _, code := range []int{500, 404, 400} {
		f2, c2 := newFake(t)
		f2.submitCode = code
		_, err := query(c2)
		if err == nil || (code == 404 && !errors.Is(err, ErrNotFound)) {
			t.Errorf("code %d => %v", code, err)
		}
		if strings.Contains(fmt.Sprint(err), "s3cr3t") {
			t.Error("error leaks the password")
		}
	}
}

func TestQueryTimeoutAndContextCancellation(t *testing.T) {
	f, c := newFake(t)
	f.progress = make([]string, 100000)
	for i := range f.progress {
		f.progress[i] = "1"
	}
	if _, err := query(c); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("err = %v", err)
	}
	f.progress = []string{"1", "1", "1"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.QueryEvents(ctx, "canary-01", []string{"4104"}, t0, t1, 10); err == nil {
		t.Error("cancelled context ignored")
	}
}

func TestSubmitWithUnreadableIDFails(t *testing.T) {
	f, c := newFake(t)
	f.submitBody = "<html>please log in</html>"
	if _, err := query(c); err == nil {
		t.Error("login page accepted as query id")
	}
}

func TestConnectivityAndRuleInventory(t *testing.T) {
	_, c := newFake(t)
	if err := c.CheckConnectivity(context.Background()); err != nil {
		t.Errorf("connectivity = %v", err)
	}
	if _, err := c.GetRuleInventory(context.Background()); !errors.Is(err, ErrNotSupported) {
		t.Errorf("inventory = %v", err)
	}
	down := New(config.SIEMConfig{BaseURL: "http://127.0.0.1:1", Username: "u", Password: "p"}, WithRetries(0))
	if err := down.CheckConnectivity(context.Background()); err == nil {
		t.Error("unreachable host reported healthy")
	}
}

func TestInvalidBaseURLReportedOnUse(t *testing.T) {
	c := New(config.SIEMConfig{BaseURL: "ftp://x"})
	if _, err := query(c); err == nil {
		t.Error("bad base URL accepted")
	}
	if err := c.CheckConnectivity(context.Background()); err == nil {
		t.Error("bad base URL accepted by CheckConnectivity")
	}
}

func TestRateLimiterAppliesToEveryRequest(t *testing.T) {
	f, _ := newFake(t)
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	f.events = xmlEvents(0)
	c := New(config.SIEMConfig{BaseURL: srv.URL, Username: f.user, Password: f.pw, RateLimitRPS: 20}, WithRetries(0), WithPolling(time.Millisecond, time.Second))
	start := time.Now()
	if _, err := query(c); err != nil {
		t.Fatal(err)
	}
	// submit + progress + events = 3 requests at 20 rps, burst 1 => >= ~100ms
	if time.Since(start) < 90*time.Millisecond {
		t.Errorf("limiter not applied: %v", time.Since(start))
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, evil.URL, 302) }))
	defer srv.Close()
	c := New(config.SIEMConfig{BaseURL: srv.URL, Username: "u", Password: "p"}, WithRetries(0))
	if _, err := query(c); err == nil || atomic.LoadInt32(&hits) != 0 {
		t.Errorf("err=%v hits=%d", err, hits)
	}
}

// ---- TLS ----

func tlsServer(t *testing.T, f *fakeSIEM) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(f.handler())
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	return srv, strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestTLSIsVerifiedByDefaultPinOrCAFile(t *testing.T) {
	f := &fakeSIEM{user: "u", pw: "p", submitBody: "1", events: xmlEvents(0)}
	srv, pin := tlsServer(t, f)
	cfg := config.SIEMConfig{BaseURL: srv.URL, Username: "u", Password: "p"}

	// 1. Untrusted certificate: refused (the secure default).
	if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err == nil {
		t.Fatal("self-signed certificate accepted without pin or CA")
	}
	// 2. Correct pin (with colons) works.
	withColons := strings.Join(splitN(pin, 2), ":")
	cfg.TLSPinSHA256 = withColons
	if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err != nil {
		t.Errorf("pinned cert rejected: %v", err)
	}
	// 3. Wrong pin is refused even though the connection itself works.
	cfg.TLSPinSHA256 = strings.Repeat("00", 32)
	if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err == nil {
		t.Error("wrong pin accepted")
	}
	// 4. Malformed pin is a configuration error, never silently ignored.
	for _, bad := range []string{"xyz", "abcd", strings.Repeat("0", 63)} {
		cfg.TLSPinSHA256 = bad
		if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err == nil {
			t.Errorf("malformed pin %q accepted", bad)
		}
	}
	// 5. CA file trusting the server cert works; garbage or missing file fails.
	cfg.TLSPinSHA256 = ""
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	cfg.CAFile = ca
	if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err != nil {
		t.Errorf("CA file rejected: %v", err)
	}
	junk := filepath.Join(dir, "junk.pem")
	_ = os.WriteFile(junk, []byte("not a cert"), 0o600)
	for _, p := range []string{junk, filepath.Join(dir, "missing.pem")} {
		cfg.CAFile = p
		if err := New(cfg, WithRetries(0)).CheckConnectivity(context.Background()); err == nil {
			t.Errorf("CA file %q accepted", p)
		}
	}
}

func splitN(s string, n int) []string {
	var out []string
	for i := 0; i < len(s); i += n {
		out = append(out, s[i:i+n])
	}
	return out
}

func TestParseTimeFormats(t *testing.T) {
	want := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, in := range []string{"2026-12-18T12:00:00Z", "2026-12-18T12:00:00", "2026-12-18 12:00:00", fmt.Sprint(want.Unix()), fmt.Sprint(want.UnixMilli())} {
		got, err := parseTime("", in)
		if err != nil || !got.Equal(want) {
			t.Errorf("%q => %v, %v", in, got, err)
		}
	}
	if got, _ := parseTime("2026-12-18T12:00:00Z", "2020-01-01T00:00:00Z"); !got.Equal(want) {
		t.Error("event time must win over receive time")
	}
	if _, err := parseTime("", "garbage"); err == nil {
		t.Error("garbage accepted")
	}
}
