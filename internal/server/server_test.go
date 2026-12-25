package server

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/storage"
)

const testSecret = "0123456789abcdef0123456789abcdef-secret"

type fakeUsers struct {
	mu     sync.Mutex
	users  map[string]*storage.User
	insErr error
	cntErr error
}

func (f *fakeUsers) GetUserByUsername(_ context.Context, n string) (*storage.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[n]; ok {
		cp := *u
		return &cp, nil
	}
	return nil, storage.ErrNotFound
}
func (f *fakeUsers) InsertUser(_ context.Context, u *storage.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.insErr != nil {
		return f.insErr
	}
	u.ID = uuid.New()
	cp := *u
	f.users[u.Username] = &cp
	return nil
}
func (f *fakeUsers) UpdateUserPasswordHash(_ context.Context, id uuid.UUID, hash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.ID == id {
			u.PasswordHash = hash
			return nil
		}
	}
	return storage.ErrNotFound
}
func (f *fakeUsers) CountUsers(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users), f.cntErr
}

type env struct {
	s       *Server
	users   *fakeUsers
	h       http.Handler
	clock   *time.Time
	auditMu sync.Mutex
	audit   []string
}

func (e *env) auditLog() []string {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()
	return append([]string(nil), e.audit...)
}

func hashed(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func newEnv(t *testing.T, ui fstest.MapFS) *env {
	t.Helper()
	e := &env{users: &fakeUsers{users: map[string]*storage.User{}}}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	e.clock = &now
	for name, role := range map[string]string{"op": RoleOperator, "rev": RoleReviewer, "adm": RoleAdmin} {
		e.users.users[name] = &storage.User{ID: uuid.New(), Username: name, PasswordHash: hashed(t, "correct-horse-"+name), Role: role}
	}
	cfg := &config.Config{Server: config.ServerConfig{Port: 0, JWTSecret: testSecret, SessionTTLHours: 1},
		Auth: config.AuthConfig{InitialAdminUser: "root", InitialAdminPassword: "a-long-bootstrap-pw"}}
	opt := Options{BcryptCost: bcrypt.MinCost, Config: cfg, Users: e.users, Now: func() time.Time { return *e.clock },
		Audit: func(_ context.Context, a, actor string) {
			e.auditMu.Lock()
			e.audit = append(e.audit, a+":"+actor)
			e.auditMu.Unlock()
		}}
	if ui != nil {
		opt.UI = ui
	}
	s, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	ping := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		WriteJSON(w, 200, map[string]string{"who": p.Username, "role": p.Role})
	})
	s.MountAPI("/ping", ping)
	s.MountAPI("/settings", ping, RoleAdmin)
	s.MountAPI("/review", ping, RoleReviewer)
	r := chi.NewRouter()
	r.Get("/{id}/stream", s.broker.ServeHTTP)
	s.MountAPI("/campaigns", r)
	e.h = s.Handler()
	return e
}

func (e *env) do(method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:5555"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) login(t *testing.T, user string) (token string, rec *httptest.ResponseRecorder) {
	t.Helper()
	rec = e.do("POST", "/api/v1/auth/login", `{"username":"`+user+`","password":"correct-horse-`+user+`"}`, nil)
	if rec.Code != 200 {
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	var out struct {
		Token string
		User  UserView
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &struct {
		Token *string `json:"token"`
	}{&out.Token})
	return out.Token, rec
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

// ---- auth ----

func TestLoginReturnsJWTAndSecureCookie(t *testing.T) {
	e := newEnv(t, nil)
	tok, rec := e.login(t, "rev")
	if strings.Contains(rec.Body.String(), "password") {
		t.Error("response leaks password material")
	}
	c, err := e.s.validateJWT(tok)
	if err != nil || c.Role != RoleReviewer || c.Username != "rev" || c.ExpiresAt.Time.Sub(*e.clock) != time.Hour {
		t.Fatalf("claims=%+v err=%v", c, err)
	}
	ck := rec.Result().Cookies()[0]
	if ck.Name != CookieName || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Value != tok {
		t.Errorf("cookie = %+v", ck)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("auth responses must not be cached")
	}
	if len(e.audit) == 0 || e.audit[0] != "login:rev" {
		t.Errorf("audit = %v", e.audit)
	}
}

func TestLoginFailuresAreUniformAndNeverRevealUsers(t *testing.T) {
	e := newEnv(t, nil)
	a := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"wrong-password"}`, nil)
	b := e.do("POST", "/api/v1/auth/login", `{"username":"ghost","password":"wrong-password"}`, nil)
	if a.Code != 401 || b.Code != 401 || a.Body.String() != b.Body.String() {
		t.Errorf("known=%d %q unknown=%d %q", a.Code, a.Body, b.Code, b.Body)
	}
	for _, body := range []string{`{}`, `{"username":"op"}`, `not json`, `{"username":"op","password":"x","extra":1}`,
		`{"username":"op","password":"` + strings.Repeat("a", 73) + `"}`, `{"username":"op","password":"x"} {}`} {
		if rec := e.do("POST", "/api/v1/auth/login", body, nil); rec.Code != 400 && rec.Code != 401 {
			t.Errorf("%q => %d", body, rec.Code)
		}
	}
	big := `{"username":"` + strings.Repeat("a", 2<<20) + `"}`
	if rec := e.do("POST", "/api/v1/auth/login", big, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("big body => %d", rec.Code)
	}
}

func TestLoginThrottlesAfterRepeatedFailuresThenRecovers(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < maxFailures; i++ {
		if rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"bad"}`, nil); rec.Code != 401 {
			t.Fatalf("attempt %d => %d", i, rec.Code)
		}
	}
	// even the correct password is refused while throttled
	rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"correct-horse-op"}`, nil)
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("throttled => %d %v", rec.Code, rec.Header())
	}
	*e.clock = e.clock.Add(failureWin + time.Second)
	if rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"correct-horse-op"}`, nil); rec.Code != 200 {
		t.Errorf("after window => %d", rec.Code)
	}
}

func TestThrottleBoundsMemory(t *testing.T) {
	th := newThrottle()
	now := time.Now()
	for i := 0; i < maxTrackedLF+50; i++ {
		th.record(now, "u:"+uuid.NewString())
	}
	if len(th.fail) > maxTrackedLF+1 {
		t.Errorf("tracked %d keys", len(th.fail))
	}
}

func TestSuccessfulLoginResetsUsernameCounter(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < maxFailures-1; i++ {
		e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"bad"}`, nil)
	}
	e.login(t, "op")
	if blocked, _ := e.s.throttle.blocked(e.s.now(), "u:op"); blocked {
		t.Error("counter not reset")
	}
}

func TestProtectedRouteRequiresJWT(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.do("GET", "/api/v1/ping", "", nil); rec.Code != 401 {
		t.Errorf("no token => %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/auth/me", "", nil); rec.Code != 401 {
		t.Errorf("me no token => %d", rec.Code)
	}
	tok, _ := e.login(t, "op")
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"op"`) {
		t.Errorf("valid => %d %s", rec.Code, rec.Body)
	}
	rec := e.do("GET", "/api/v1/auth/me", "", bearer(tok))
	var me UserView
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if me.Username != "op" || me.Role != RoleOperator || strings.Contains(rec.Body.String(), "hash") {
		t.Errorf("me = %s", rec.Body)
	}
	if rec := e.do("GET", "/api/v1/ping", "", map[string]string{"Cookie": CookieName + "=" + tok}); rec.Code != 200 {
		t.Errorf("cookie => %d", rec.Code)
	}
	// a malformed Authorization header must not fall back to a valid cookie
	if rec := e.do("GET", "/api/v1/ping", "", map[string]string{"Authorization": "Basic abc", "Cookie": CookieName + "=" + tok}); rec.Code != 401 {
		t.Errorf("basic+cookie => %d", rec.Code)
	}
}

func TestTokenValidationRejectsForgeriesAndExpiry(t *testing.T) {
	e := newEnv(t, nil)
	uid := uuid.NewString()
	sign := func(m jwt.SigningMethod, key any, c Claims) string {
		s, err := jwt.NewWithClaims(m, c).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	good := func() Claims {
		return Claims{Username: "x", Role: RoleAdmin, RegisteredClaims: jwt.RegisteredClaims{Issuer: issuer, Subject: uid, ID: "j",
			ExpiresAt: jwt.NewNumericDate(e.clock.Add(time.Hour))}}
	}
	expired := good()
	expired.ExpiresAt = jwt.NewNumericDate(e.clock.Add(-time.Minute))
	noExp := good()
	noExp.ExpiresAt = nil
	badIss := good()
	badIss.Issuer = "evil"
	badRole := good()
	badRole.Role = "root"
	noJTI := good()
	noJTI.ID = ""
	badSub := good()
	badSub.Subject = "not-a-uuid"
	cases := map[string]string{
		"wrong secret": sign(jwt.SigningMethodHS256, []byte("another-secret-another-secret-xx"), good()),
		"alg none":     sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, good()),
		"hs512":        sign(jwt.SigningMethodHS512, []byte(testSecret), good()),
		"expired":      sign(jwt.SigningMethodHS256, []byte(testSecret), expired),
		"no exp":       sign(jwt.SigningMethodHS256, []byte(testSecret), noExp),
		"bad issuer":   sign(jwt.SigningMethodHS256, []byte(testSecret), badIss),
		"bad role":     sign(jwt.SigningMethodHS256, []byte(testSecret), badRole),
		"no jti":       sign(jwt.SigningMethodHS256, []byte(testSecret), noJTI),
		"bad subject":  sign(jwt.SigningMethodHS256, []byte(testSecret), badSub),
		"garbage":      "a.b.c",
	}
	for name, tok := range cases {
		if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 401 {
			t.Errorf("%s accepted: %d", name, rec.Code)
		}
	}
	if _, err := e.s.validateJWT(sign(jwt.SigningMethodHS256, []byte(testSecret), good())); err != nil {
		t.Errorf("control token rejected: %v", err)
	}
}

func TestTokenExpiresWithClock(t *testing.T) {
	e := newEnv(t, nil)
	tok, _ := e.login(t, "op")
	*e.clock = e.clock.Add(2 * time.Hour)
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 401 {
		t.Errorf("expired => %d", rec.Code)
	}
}

func TestLogoutRevokesTokenAndClearsCookie(t *testing.T) {
	e := newEnv(t, nil)
	tok, _ := e.login(t, "op")
	rec := e.do("POST", "/api/v1/auth/logout", "", bearer(tok))
	if rec.Code != 204 {
		t.Fatalf("logout => %d", rec.Code)
	}
	if ck := rec.Result().Cookies()[0]; ck.MaxAge >= 0 || ck.Value != "" {
		t.Errorf("cookie not cleared: %+v", ck)
	}
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 401 {
		t.Errorf("revoked token still valid: %d", rec.Code)
	}
	tok2, _ := e.login(t, "op") // other sessions unaffected
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok2)); rec.Code != 200 {
		t.Errorf("new session => %d", rec.Code)
	}
	// revocation entries are pruned once expired
	*e.clock = e.clock.Add(3 * time.Hour)
	e.s.revoked.revoke("other", e.clock.Add(time.Hour), *e.clock)
	if len(e.s.revoked.m) != 1 {
		t.Errorf("revocations not pruned: %d", len(e.s.revoked.m))
	}
}

func TestAdminRouteRequiresAdminRole(t *testing.T) {
	e := newEnv(t, nil)
	op, _ := e.login(t, "op")
	rev, _ := e.login(t, "rev")
	adm, _ := e.login(t, "adm")
	for path, want := range map[string]map[string]int{
		"/api/v1/settings": {op: 403, rev: 403, adm: 200},
		"/api/v1/review":   {op: 403, rev: 200, adm: 200},
	} {
		for tok, code := range want {
			if rec := e.do("GET", path, "", bearer(tok)); rec.Code != code {
				t.Errorf("%s => %d, want %d", path, rec.Code, code)
			}
		}
	}
	if _, err := e.s.validateJWT(op); err != nil {
		t.Fatal(err)
	}
}

func TestIssueJWTRejectsUnknownRole(t *testing.T) {
	e := newEnv(t, nil)
	if _, _, err := e.s.issueJWT(uuid.New(), "x", "superuser"); err == nil {
		t.Error("unknown role accepted")
	}
}

func TestCookieSessionsRejectCrossOriginWrites(t *testing.T) {
	e := newEnv(t, nil)
	tok, _ := e.login(t, "op")
	ck := map[string]string{"Cookie": CookieName + "=" + tok}
	with := func(k, v string) map[string]string {
		m := map[string]string{"Cookie": ck["Cookie"]}
		m[k] = v
		return m
	}
	if rec := e.do("POST", "/api/v1/auth/logout", "", with("Origin", "https://evil.example")); rec.Code != 403 {
		t.Errorf("cross-origin => %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/logout", "", with("Sec-Fetch-Site", "cross-site")); rec.Code != 403 {
		t.Errorf("cross-site => %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/ping", "", with("Origin", "https://evil.example")); rec.Code != 200 {
		t.Errorf("safe method must pass: %d", rec.Code)
	}
	// Bearer is not ambient, so it is not subject to the check.
	if rec := e.do("POST", "/api/v1/auth/logout", "", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}); rec.Code != 204 {
		t.Errorf("bearer => %d", rec.Code)
	}
	tok2, _ := e.login(t, "op")
	if rec := e.do("POST", "/api/v1/auth/logout", "", map[string]string{"Cookie": CookieName + "=" + tok2, "Origin": "http://example.com"}); rec.Code != 204 {
		t.Errorf("same-origin (Host example.com) => %d", rec.Code)
	}
}

// ---- first run ----

func TestEnsureAdmin(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.s.EnsureAdmin(context.Background()); err != nil || len(e.users.users) != 3 {
		t.Fatalf("existing users must be left alone: %v", err)
	}
	e.users.users = map[string]*storage.User{}
	if err := e.s.EnsureAdmin(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := e.users.users["root"]
	if u == nil || u.Role != RoleAdmin || u.PasswordHash == "a-long-bootstrap-pw" ||
		bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("a-long-bootstrap-pw")) != nil {
		t.Errorf("admin = %+v", u)
	}
	// duplicate from a concurrent instance is fine
	e.users.users = map[string]*storage.User{}
	e.users.insErr = storage.ErrDuplicate
	if err := e.s.EnsureAdmin(context.Background()); err != nil {
		t.Errorf("duplicate: %v", err)
	}
	e.users.insErr = errors.New("db")
	if err := e.s.EnsureAdmin(context.Background()); err == nil {
		t.Error("insert error swallowed")
	}
	e.users.insErr, e.users.cntErr = nil, errors.New("db")
	if err := e.s.EnsureAdmin(context.Background()); err == nil {
		t.Error("count error swallowed")
	}
	e.users.cntErr = nil
	for _, a := range []config.AuthConfig{{}, {InitialAdminUser: "r", InitialAdminPassword: "short"},
		{InitialAdminUser: "r", InitialAdminPassword: strings.Repeat("x", 73)}} {
		e.s.cfg.Auth = a
		if err := e.s.EnsureAdmin(context.Background()); err == nil {
			t.Errorf("weak bootstrap %+v accepted", a)
		}
	}
}

func TestNewValidatesOptions(t *testing.T) {
	good := &config.Config{Server: config.ServerConfig{JWTSecret: testSecret}}
	if _, err := New(Options{}); err == nil {
		t.Error("nil options")
	}
	if _, err := New(Options{Config: &config.Config{Server: config.ServerConfig{JWTSecret: "short"}}, Users: &fakeUsers{}}); err == nil {
		t.Error("short secret accepted")
	}
	s, err := New(Options{Config: good, Users: &fakeUsers{}, BcryptCost: 99})
	if err != nil || s.cost != bcryptCost || s.sessionTTL != 8*time.Hour || s.Broker() == nil {
		t.Errorf("defaults: %v %v", err, s)
	}
}

// ---- SSE ----

func TestBrokerPublishSubscribeAndLagging(t *testing.T) {
	b := NewBroker()
	ch, cancel, ok := b.Subscribe("c1")
	if !ok {
		t.Fatal("subscribe")
	}
	b.Publish("c1", Event{Type: "status"})
	b.Publish("other", Event{Type: "status"})
	if e := <-ch; e.Type != "status" {
		t.Error(e)
	}
	select {
	case <-ch:
		t.Error("event for another campaign delivered")
	default:
	}
	cancel()
	cancel() // idempotent
	if _, open := <-ch; open {
		t.Error("channel not closed")
	}
	// a subscriber that never reads is dropped without blocking the publisher
	slow, _, _ := b.Subscribe("c2")
	done := make(chan struct{})
	go func() {
		for i := 0; i < subBuffer+10; i++ {
			b.Publish("c2", Event{Type: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publisher blocked by slow subscriber")
	}
	n := 0
	for range slow {
		n++
	}
	if n != subBuffer {
		t.Errorf("drained %d", n)
	}
	if len(b.subs) != 0 {
		t.Errorf("subs leaked: %v", b.subs)
	}
	for i := 0; i < maxSubsPerCamp; i++ {
		if _, _, ok := b.Subscribe("c3"); !ok {
			t.Fatal("under cap refused")
		}
	}
	if _, _, ok := b.Subscribe("c3"); ok {
		t.Error("cap not enforced")
	}
	b.Close()
	b.Close()
	if _, _, ok := b.Subscribe("c4"); ok {
		t.Error("closed broker accepts subscribers")
	}
}

func readEvents(t *testing.T, r io.Reader, n int) []string {
	t.Helper()
	sc := bufio.NewScanner(r)
	var out []string
	var cur []string
	for sc.Scan() && len(out) < n {
		l := sc.Text()
		if l == "" {
			if len(cur) > 0 {
				out = append(out, strings.Join(cur, "|"))
			}
			cur = nil
			continue
		}
		if !strings.HasPrefix(l, ":") {
			cur = append(cur, l)
		}
	}
	return out
}

func TestSSEEmitsEvents(t *testing.T) {
	e := newEnv(t, nil)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	tok, _ := e.login(t, "op")
	id := uuid.NewString()

	if resp, _ := http.Get(srv.URL + "/api/v1/campaigns/" + id + "/stream"); resp.StatusCode != 401 {
		t.Errorf("stream without auth => %d", resp.StatusCode)
	}
	if rec := e.do("GET", "/api/v1/campaigns/not-a-uuid/stream", "", bearer(tok)); rec.Code != 400 {
		t.Errorf("bad id => %d", rec.Code)
	}

	e.s.broker.Snapshot = func(_ context.Context, cid string) ([]Event, bool, error) {
		return []Event{{Type: "status", Data: map[string]any{"status": "running"}}}, false, nil
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/campaigns/"+id+"/stream", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", resp.Header)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		e.s.broker.Publish(id, Event{Type: "gap", Data: map[string]any{"gap_type": "rule_gap"}})
		e.s.broker.Publish(id, Event{Type: "done"})
		e.s.broker.Publish(id, Event{Type: "status"}) // after done: never delivered
	}()
	got := readEvents(t, resp.Body, 4)
	want := []string{`event: status|data: {"status":"running"}`, `event: gap|data: {"gap_type":"rule_gap"}`, `event: done|data: {}`}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("events = %q", got)
	}
}

func TestSSESnapshotOfFinishedCampaignEndsStream(t *testing.T) {
	e := newEnv(t, nil)
	tok, _ := e.login(t, "op")
	e.s.broker.Snapshot = func(context.Context, string) ([]Event, bool, error) {
		return []Event{{Type: "status", Data: map[string]any{"status": "completed"}}}, true, nil
	}
	rec := e.do("GET", "/api/v1/campaigns/"+uuid.NewString()+"/stream", "", bearer(tok))
	body := rec.Body.String()
	if !strings.Contains(body, "event: status") || !strings.HasSuffix(body, "event: done\ndata: {}\n\n") {
		t.Errorf("body = %q", body)
	}
	if len(e.s.broker.subs) != 0 {
		t.Error("subscriber leaked")
	}
}

func TestSSEHeartbeatCapAndBrokerClose(t *testing.T) {
	e := newEnv(t, nil)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	tok, _ := e.login(t, "op")
	e.s.broker.Heartbeat = 20 * time.Millisecond
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/campaigns/"+uuid.NewString()+"/stream", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "keep-alive") {
		t.Errorf("no heartbeat: %q", buf[:n])
	}
	e.s.broker.Close() // server shutdown ends open streams
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Errorf("stream did not end cleanly: %v", err)
	}
	if rec := e.do("GET", "/api/v1/campaigns/"+uuid.NewString()+"/stream", "", bearer(tok)); rec.Code != 503 {
		t.Errorf("closed broker => %d", rec.Code)
	}
}

func TestSanitizeEventName(t *testing.T) {
	if sanitizeEventName("a\nb c") != "abc" || sanitizeEventName("\n") != "message" {
		t.Error("sanitize")
	}
}

// ---- SPA ----

func spaFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                {Data: []byte("<html>" + strings.Repeat("app ", 300) + "</html>")},
		"campaigns/index.html":      {Data: []byte("<html>campaigns</html>")},
		"login.html":                {Data: []byte("<html>login</html>")},
		"_next/static/chunk-abc.js": {Data: []byte(strings.Repeat("var a=1;", 200))},
		"favicon.ico":               {Data: []byte{0, 0, 1, 0}},
	}
}

func TestSPAServedForUnknownRoutes(t *testing.T) {
	e := newEnv(t, spaFS())
	rec := e.do("GET", "/some/client/route", "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "app app") || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("fallback => %d %v", rec.Code, rec.Header())
	}
	if rec := e.do("GET", "/login", "", nil); !strings.Contains(rec.Body.String(), "login") {
		t.Errorf("/login => %s", rec.Body)
	}
	if rec := e.do("GET", "/campaigns", "", nil); !strings.Contains(rec.Body.String(), "campaigns") {
		t.Errorf("/campaigns => %s", rec.Body)
	}
	if rec := e.do("GET", "/missing.js", "", nil); rec.Code != 404 {
		t.Errorf("missing asset => %d (must not be index.html)", rec.Code)
	}
	for _, p := range []string{"/api/v1/nope", "/api", "/api/x"} {
		rec := e.do("GET", p, "", nil)
		if rec.Code != 404 && rec.Code != 401 || strings.Contains(rec.Body.String(), "<html") {
			t.Errorf("%s => %d %q", p, rec.Code, rec.Body)
		}
	}
	if rec := e.do("GET", "/healthz", "", nil); rec.Code != 200 {
		t.Error("healthz")
	}
	if rec := e.do("GET", "/../../etc/passwd", "", nil); rec.Code == 200 && !strings.Contains(rec.Body.String(), "app app") {
		t.Errorf("traversal => %d", rec.Code)
	}
}

func TestStaticAssetCachingGzipAndETag(t *testing.T) {
	e := newEnv(t, spaFS())
	rec := e.do("GET", "/_next/static/chunk-abc.js", "", map[string]string{"Accept-Encoding": "br, gzip;q=0.8"})
	if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("headers = %v", rec.Header())
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if string(raw) != strings.Repeat("var a=1;", 200) {
		t.Error("gzip body differs")
	}
	etag := rec.Header().Get("ETag")
	if rec := e.do("GET", "/_next/static/chunk-abc.js", "", map[string]string{"If-None-Match": etag}); rec.Code != 304 {
		t.Errorf("etag => %d", rec.Code)
	}
	if rec := e.do("GET", "/_next/static/chunk-abc.js", "", nil); rec.Header().Get("Content-Encoding") != "" {
		t.Error("gzip sent to client that did not ask")
	}
	if rec := e.do("HEAD", "/", "", nil); rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD => %d", rec.Code)
	}
	if rec := e.do("GET", "/favicon.ico", "", nil); rec.Code != 200 || rec.Header().Get("Content-Encoding") != "" {
		t.Errorf("small binary => %d %v", rec.Code, rec.Header())
	}
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
}

func TestUINotBuilt(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.do("GET", "/", "", nil); rec.Code != 503 {
		t.Errorf("nil UI => %d", rec.Code)
	}
	e = newEnv(t, fstest.MapFS{".gitkeep": {Data: nil}})
	if rec := e.do("GET", "/", "", nil); rec.Code != 503 {
		t.Errorf("empty UI => %d", rec.Code)
	}
	if rec := e.do("GET", "/some/route", "", nil); rec.Code != 503 {
		t.Errorf("empty UI route => %d", rec.Code)
	}
}

func TestRecovererAndMethodNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	e.s.MountAPI("/boom", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("x") }))
	h := e.s.Handler()
	tok, _ := e.login(t, "op")
	req := httptest.NewRequest("GET", "/api/v1/boom", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "x") && strings.Contains(rec.Body.String(), "panic") {
		t.Errorf("panic => %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("GET", "/api/v1/auth/login", "", nil); rec.Code != 405 {
		t.Errorf("GET login => %d", rec.Code)
	}
}

func TestServeAndGracefulShutdown(t *testing.T) {
	e := newEnv(t, spaFS())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.s.Serve(ctx, ln) }()
	resp, err := http.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no graceful shutdown")
	}
	// listener already closed => Serve returns an error
	if err := e.s.Serve(context.Background(), ln); err == nil {
		t.Error("expected error on closed listener")
	}
}

func TestStartFailsWhenPortTaken(t *testing.T) {
	// Bind the same wildcard address Start uses so the conflict is detected on
	// every OS (on macOS a 127.0.0.1 listener does not always block ":port").
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	e := newEnv(t, nil)
	e.s.cfg.Server.Port = ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.s.Start(ctx); err == nil {
		t.Error("Start on a busy port must fail")
	}
}

func TestPrincipalHelpers(t *testing.T) {
	if _, ok := PrincipalFrom(context.Background()); ok {
		t.Error("principal from empty ctx")
	}
	if !(Principal{Role: "a"}).HasRole("b", "a") || (Principal{Role: "a"}).HasRole("b") {
		t.Error("HasRole")
	}
	h := RoleMiddleware(RoleReviewer)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 401 {
		t.Errorf("no principal => %d", rec.Code)
	}
}

func TestPreviousJWTSecretAcceptsOnlyValidExistingTokens(t *testing.T) {
	e := newEnv(t, nil)
	oldSecret := "previous-jwt-secret-0123456789abcdef"
	e.s.secretPrev = []byte(oldSecret)
	uid := uuid.NewString()
	claims := Claims{Username: "op", Role: RoleOperator, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: issuer, Subject: uid, ID: "rotating-session",
		ExpiresAt: jwt.NewNumericDate(e.clock.Add(time.Hour)),
	}}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(oldSecret))
	if err != nil {
		t.Fatal(err)
	}
	stillLive, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(oldSecret))
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 200 {
		t.Errorf("previous-secret token rejected: %d %s", rec.Code, rec.Body)
	}
	// A new login is signed with the current secret, not the previous one.
	fresh, _ := e.login(t, "op")
	parsed, err := jwt.Parse(fresh, func(*jwt.Token) (any, error) { return []byte(testSecret), nil },
		jwt.WithTimeFunc(func() time.Time { return *e.clock }))
	if err != nil || !parsed.Valid {
		t.Errorf("fresh token not signed with current secret: %v", err)
	}
	// Revocation still applies to previous-secret tokens.
	if rec := e.do("POST", "/api/v1/auth/logout", "", bearer(tok)); rec.Code != 204 {
		t.Fatalf("logout previous-secret token: %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 401 {
		t.Errorf("revoked previous-secret token accepted: %d", rec.Code)
	}
	// Once the previous secret is removed, old tokens stop validating.
	e.s.secretPrev = nil
	if rec := e.do("GET", "/api/v1/ping", "", bearer(stillLive)); rec.Code != 401 {
		t.Errorf("previous-secret token accepted after secret removed: %d", rec.Code)
	}
	// New refuses a too-short previous secret.
	_, err = New(Options{Config: &config.Config{
		Server:  config.ServerConfig{JWTSecret: testSecret, JWTSecretPrevious: "short", SessionTTLHours: 1},
		Secrets: config.SecretBackendEnv,
	}, Users: e.users, BcryptCost: bcrypt.MinCost})
	if err == nil {
		t.Error("short previous JWT secret accepted")
	}
}

func TestPasswordChangeRotatesCredentialAndRevokesSession(t *testing.T) {
	e := newEnv(t, nil)
	tok, rec := e.login(t, "op")
	if len(rec.Result().Cookies()) == 0 {
		t.Fatal("login did not set cookie")
	}
	call := func(body string) *httptest.ResponseRecorder {
		return e.do("POST", "/api/v1/auth/password", body, bearer(tok))
	}
	if rec := e.do("POST", "/api/v1/auth/password", `{"current_password":"correct-horse-op","new_password":"brand-new-long-pw"}`, nil); rec.Code != 401 {
		t.Errorf("unauthenticated change => %d", rec.Code)
	}
	if rec := call(`{"current_password":"wrong-password","new_password":"brand-new-long-pw"}`); rec.Code != 401 {
		t.Errorf("wrong current => %d", rec.Code)
	}
	if rec := call(`{"current_password":"correct-horse-op","new_password":"short"}`); rec.Code != 400 {
		t.Errorf("short new password => %d", rec.Code)
	}
	if rec := call(`{"current_password":"correct-horse-op","new_password":"correct-horse-op"}`); rec.Code != 400 {
		t.Errorf("reused password => %d", rec.Code)
	}
	if rec := call(`{"current_password":"correct-horse-op"}`); rec.Code != 400 {
		t.Errorf("missing new password => %d", rec.Code)
	}
	// Failed attempts must not have changed the hash.
	if rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"correct-horse-op"}`, nil); rec.Code != 200 {
		t.Fatalf("old password stopped working before change: %d", rec.Code)
	}
	rec = call(`{"current_password":"correct-horse-op","new_password":"brand-new-long-pw"}`)
	if rec.Code != 204 {
		t.Fatalf("password change => %d %s", rec.Code, rec.Body)
	}
	if ck := rec.Result().Cookies()[0]; ck.MaxAge >= 0 || ck.Value != "" {
		t.Errorf("cookie not cleared: %+v", ck)
	}
	if rec := e.do("GET", "/api/v1/ping", "", bearer(tok)); rec.Code != 401 {
		t.Errorf("old session still valid after password change: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"correct-horse-op"}`, nil); rec.Code != 401 {
		t.Errorf("old password still accepted: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/login", `{"username":"op","password":"brand-new-long-pw"}`, nil); rec.Code != 200 {
		t.Errorf("new password rejected: %d", rec.Code)
	}
	var changed, failed bool
	for _, a := range e.auditLog() {
		if a == "password_changed:op" {
			changed = true
		}
		if a == "password_change_failed:op" {
			failed = true
		}
	}
	if !changed || !failed {
		t.Errorf("audit = %v", e.auditLog())
	}
}
