// Package server is the HTTP layer: session authentication (JWT + bcrypt),
// role checks, the SSE broker for campaign progress, security headers and the
// embedded SPA. It holds no business logic; handlers (module 14) mount on it.
//
// Security model
//   - Tokens are HS256 only (any other alg, including "none", is rejected),
//     carry iss/exp/jti, and the secret must be >= 32 bytes.
//   - Browser sessions use an HttpOnly, SameSite=Strict cookie; mutating
//     requests authenticated by cookie must be same-origin (CSRF defence in
//     depth). A Bearer header takes precedence and is not subject to that check
//     because it cannot be attached by a third-party page.
//   - Login never reveals whether a username exists (a bcrypt comparison is
//     always made) and failed attempts are throttled per username and per IP.
//   - Logout revokes the token's jti until it would have expired.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// Roles, from least to most privileged.
const (
	RoleOperator = "operator"
	RoleReviewer = "reviewer"
	RoleAdmin    = "admin"
)

const (
	// CookieName is the session cookie set on login.
	CookieName = "cyclops_session"
	issuer     = "cyclops"

	minSecretLen = 32
	bcryptCost   = 12

	maxFailures  = 5
	failureWin   = 15 * time.Minute
	maxTrackedLF = 10000
)

var validRoles = map[string]bool{RoleOperator: true, RoleReviewer: true, RoleAdmin: true}

// Claims are the JWT claims of a session.
type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// Principal is the authenticated caller, available to handlers through
// PrincipalFrom.
type Principal struct {
	UserID   uuid.UUID
	Username string
	Role     string
}

type ctxKey int

const principalKey ctxKey = 1

// PrincipalFrom returns the authenticated principal of the request.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey).(Principal)
	return p, ok
}

// HasRole reports whether the principal holds one of roles.
func (p Principal) HasRole(roles ...string) bool {
	for _, r := range roles {
		if p.Role == r {
			return true
		}
	}
	return false
}

// issueJWT signs a session token for the user.
func (s *Server) issueJWT(userID uuid.UUID, username, role string) (string, time.Time, error) {
	if !validRoles[role] {
		return "", time.Time{}, fmt.Errorf("server.issueJWT: invalid role %q", role)
	}
	now := s.now()
	exp := now.Add(s.sessionTTL)
	jti, err := randomID()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("server.issueJWT: %w", err)
	}
	c := Claims{Username: username, Role: role, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: issuer, Subject: userID.String(), ID: jti,
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp),
	}}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(s.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("server.issueJWT: %w", err)
	}
	return tok, exp, nil
}

// validateJWT verifies signature, algorithm, issuer, expiry and revocation.
// During secret rotation a token signed with the previous secret is still
// accepted until it expires; new tokens always use the current secret.
func (s *Server) validateJWT(tokenStr string) (*Claims, error) {
	secrets := [][]byte{s.secret}
	if len(s.secretPrev) > 0 {
		secrets = append(secrets, s.secretPrev)
	}
	var lastErr error
	for _, sec := range secrets {
		var c Claims
		_, err := jwt.ParseWithClaims(tokenStr, &c, func(*jwt.Token) (any, error) { return sec, nil },
			jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(issuer), jwt.WithExpirationRequired(),
			jwt.WithTimeFunc(s.now), jwt.WithLeeway(5*time.Second))
		if err != nil {
			lastErr = err
			continue
		}
		if !validRoles[c.Role] || c.ID == "" {
			return nil, errors.New("server.validateJWT: malformed claims")
		}
		if _, err := uuid.Parse(c.Subject); err != nil {
			return nil, errors.New("server.validateJWT: malformed subject")
		}
		if s.revoked.isRevoked(c.ID, s.now()) {
			return nil, errors.New("server.validateJWT: token revoked")
		}
		return &c, nil
	}
	return nil, fmt.Errorf("server.validateJWT: %w", lastErr)
}

// AuthMiddleware requires a valid session (Bearer token or cookie) and stores
// the Principal in the request context.
func (s *Server) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, fromCookie := tokenFrom(r)
		if tok == "" {
			WriteError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		c, err := s.validateJWT(tok)
		if err != nil {
			WriteError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		if fromCookie && !safeMethod(r.Method) && !sameOrigin(r) {
			WriteError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		id, _ := uuid.Parse(c.Subject)
		ctx := context.WithValue(r.Context(), principalKey, Principal{UserID: id, Username: c.Username, Role: c.Role})
		ctx = context.WithValue(ctx, claimsKey, c)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const claimsKey ctxKey = 2

// RoleMiddleware allows only the listed roles (admin always passes).
func RoleMiddleware(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				WriteError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if p.Role != RoleAdmin && !p.HasRole(roles...) {
				WriteError(w, http.StatusForbidden, "insufficient role")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func tokenFrom(r *http.Request) (tok string, fromCookie bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
			return strings.TrimSpace(h[7:]), false
		}
		return "", false // a malformed Authorization header never falls back to the cookie
	}
	if c, err := r.Cookie(CookieName); err == nil {
		return c.Value, true
	}
	return "", false
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin implements the Origin / Fetch-Metadata check for cookie sessions.
func sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		i := strings.Index(o, "://")
		return i > 0 && strings.EqualFold(o[i+3:], r.Host)
	}
	return r.Header.Get("Sec-Fetch-Site") != "cross-site"
}

// ---- login throttling ----

type throttle struct {
	mu   sync.Mutex
	fail map[string][]time.Time
}

func newThrottle() *throttle { return &throttle{fail: map[string][]time.Time{}} }

func (t *throttle) prune(k string, now time.Time) []time.Time {
	keep := t.fail[k][:0]
	for _, ts := range t.fail[k] {
		if now.Sub(ts) < failureWin {
			keep = append(keep, ts)
		}
	}
	if len(keep) == 0 {
		delete(t.fail, k)
		return nil
	}
	t.fail[k] = keep
	return keep
}

// blocked reports whether any key has too many recent failures, and for how
// long the caller should wait.
func (t *throttle) blocked(now time.Time, keys ...string) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var wait time.Duration
	for _, k := range keys {
		f := t.prune(k, now)
		if len(f) >= maxFailures {
			if w := failureWin - now.Sub(f[0]); w > wait {
				wait = w
			}
		}
	}
	return wait > 0, wait
}

func (t *throttle) record(now time.Time, keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.fail) > maxTrackedLF { // bound memory under a spray of random usernames
		for k := range t.fail {
			t.prune(k, now)
		}
		if len(t.fail) > maxTrackedLF {
			t.fail = map[string][]time.Time{}
		}
	}
	for _, k := range keys {
		t.fail[k] = append(t.prune(k, now), now)
	}
}

func (t *throttle) reset(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range keys {
		delete(t.fail, k)
	}
}

// ---- revocation ----

type revocations struct {
	mu sync.Mutex
	m  map[string]time.Time // jti -> token expiry
}

func (r *revocations) revoke(jti string, exp time.Time, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.m {
		if now.After(e) {
			delete(r.m, k)
		}
	}
	r.m[jti] = exp
}

func (r *revocations) isRevoked(jti string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.m[jti]
	return ok && !now.After(e)
}

// ---- handlers ----

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// UserView is the user as exposed over the API (never the hash).
type UserView struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
	Role     string    `json:"role"`
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" || req.Password == "" || len(user) > 128 || len(req.Password) > 72 {
		// bcrypt only reads 72 bytes; refusing longer input avoids silent truncation.
		WriteError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	now := s.now()
	ukey, ikey := "u:"+strings.ToLower(user), "i:"+clientIP(r)
	if blocked, wait := s.throttle.blocked(now, ukey, ikey); blocked {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		WriteError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}

	hash := s.dummyHash
	u, err := s.users.GetUserByUsername(r.Context(), user)
	found := err == nil
	if found {
		hash = []byte(u.PasswordHash)
	}
	cmp := bcrypt.CompareHashAndPassword(hash, []byte(req.Password))
	if !found || cmp != nil {
		s.throttle.record(now, ukey, ikey)
		s.audit(r.Context(), "login_failed", user)
		WriteError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	s.throttle.reset(ukey)
	tok, exp, err := s.issueJWT(u.ID, u.Username, u.Role)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	http.SetCookie(w, s.cookie(tok, exp))
	s.audit(r.Context(), "login", u.Username)
	WriteJSON(w, http.StatusOK, map[string]any{
		"token": tok, "expires_at": exp, "user": UserView{ID: u.ID, Username: u.Username, Role: u.Role}})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, ok := r.Context().Value(claimsKey).(*Claims); ok && c.ExpiresAt != nil {
		s.revoked.revoke(c.ID, c.ExpiresAt.Time, s.now())
	}
	ck := s.cookie("", time.Unix(0, 0))
	ck.MaxAge = -1
	http.SetCookie(w, ck)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	WriteJSON(w, http.StatusOK, UserView{ID: p.UserID, Username: p.Username, Role: p.Role})
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handlePasswordChange rotates the authenticated user's password. It requires
// the current password, enforces the same length policy as bootstrap, audits
// the change, revokes the current session token and clears the cookie so the
// caller logs in again with the new credential. Other sessions expire naturally
// (or immediately when the JWT signing secret is rotated).
func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFrom(r.Context())
	if !ok {
		WriteError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req passwordChangeRequest
	if !DecodeJSON(w, r, &req) {
		return
	}
	if req.CurrentPassword == "" || len(req.CurrentPassword) > 72 || req.NewPassword == "" || len(req.NewPassword) > 72 {
		WriteError(w, http.StatusBadRequest, "current and new password are required (max 72 bytes)")
		return
	}
	if len(req.NewPassword) < 12 {
		WriteError(w, http.StatusBadRequest, "new password must be at least 12 characters")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		WriteError(w, http.StatusBadRequest, "new password must differ from the current password")
		return
	}
	now := s.now()
	ukey, ikey := "u:"+strings.ToLower(p.Username), "i:"+clientIP(r)
	if blocked, wait := s.throttle.blocked(now, ukey, ikey); blocked {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		WriteError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}
	u, err := s.users.GetUserByUsername(r.Context(), p.Username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.CurrentPassword)) != nil {
		s.throttle.record(now, ukey, ikey)
		s.audit(r.Context(), "password_change_failed", p.Username)
		WriteError(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), s.cost)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "could not update password")
		return
	}
	if err := s.users.UpdateUserPasswordHash(r.Context(), u.ID, string(hash)); err != nil {
		WriteError(w, http.StatusInternalServerError, "could not update password")
		return
	}
	s.throttle.reset(ukey)
	if c, ok := r.Context().Value(claimsKey).(*Claims); ok && c.ExpiresAt != nil {
		s.revoked.revoke(c.ID, c.ExpiresAt.Time, s.now())
	}
	ck := s.cookie("", time.Unix(0, 0))
	ck.MaxAge = -1
	http.SetCookie(w, ck)
	s.audit(r.Context(), "password_changed", p.Username)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) cookie(value string, exp time.Time) *http.Cookie {
	return &http.Cookie{Name: CookieName, Value: value, Path: "/", Expires: exp, HttpOnly: true,
		Secure: s.cookieSecure, SameSite: http.SameSiteStrictMode}
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
