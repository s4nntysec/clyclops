package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/storage"
)

const maxBody = 1 << 20 // 1 MiB for every JSON request body

// UserStore is the persistence the server needs for authentication.
type UserStore interface {
	GetUserByUsername(ctx context.Context, username string) (*storage.User, error)
	InsertUser(ctx context.Context, u *storage.User) error
	UpdateUserPasswordHash(ctx context.Context, id uuid.UUID, passwordHash string) error
	CountUsers(ctx context.Context) (int, error)
}

// AuditFunc records a security-relevant event (login, failed login...). It may
// be nil. It must never receive secrets.
type AuditFunc func(ctx context.Context, action, actor string)

var _ UserStore = (*storage.Store)(nil)

// Options configures a Server.
type Options struct {
	Config *config.Config
	Users  UserStore
	// UI is the exported SPA (web.Assets()). Nil serves 503 for UI paths.
	UI fs.FS
	// Broker carries campaign progress; New creates one if nil.
	Broker *Broker
	Audit  AuditFunc
	// CookieSecure sets the Secure flag on the session cookie (enable behind TLS).
	CookieSecure bool
	// BcryptCost for new hashes and the timing-equalising dummy hash; 0 means 12.
	BcryptCost int
	// Now is injectable for tests.
	Now func() time.Time
}

type mount struct {
	pattern string
	h       http.Handler
	roles   []string
}

// Server is the HTTP server.
type Server struct {
	cfg          *config.Config
	users        UserStore
	secret       []byte
	secretPrev   []byte // retired secret accepted only for validation during rotation
	sessionTTL   time.Duration
	cookieSecure bool
	now          func() time.Time
	broker       *Broker
	ui           *webUI
	auditFn      AuditFunc
	throttle     *throttle
	revoked      *revocations
	dummyHash    []byte
	cost         int
	mounts       []mount
}

// New validates the options and builds a Server.
func New(o Options) (*Server, error) {
	const op = "server.New"
	if o.Config == nil || o.Users == nil {
		return nil, fmt.Errorf("%s: config and user store are required", op)
	}
	if len(o.Config.Server.JWTSecret) < minSecretLen {
		return nil, fmt.Errorf("%s: jwt secret must be at least %d bytes", op, minSecretLen)
	}
	if p := o.Config.Server.JWTSecretPrevious; p != "" && len(p) < minSecretLen {
		return nil, fmt.Errorf("%s: previous jwt secret must be at least %d bytes", op, minSecretLen)
	}
	ttl := time.Duration(o.Config.Server.SessionTTLHours) * time.Hour
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	b := o.Broker
	if b == nil {
		b = NewBroker()
	}
	cost := o.BcryptCost
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		cost = bcryptCost
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("cyclops-dummy-password"), cost)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return &Server{cfg: o.Config, users: o.Users, secret: []byte(o.Config.Server.JWTSecret), secretPrev: []byte(o.Config.Server.JWTSecretPrevious), sessionTTL: ttl,
		cookieSecure: o.CookieSecure, now: now, broker: b, ui: newWebUI(o.UI), auditFn: o.Audit,
		throttle: newThrottle(), revoked: &revocations{m: map[string]time.Time{}}, dummyHash: dummy, cost: cost}, nil
}

// Broker returns the SSE broker (it implements orchestrator.Publisher).
func (s *Server) Broker() *Broker { return s.broker }

// MountAPI registers an authenticated sub-router under /api/v1<pattern>. When
// roles are given only those roles (and admin) may reach it. Call before
// Handler.
func (s *Server) MountAPI(pattern string, h http.Handler, roles ...string) {
	s.mounts = append(s.mounts, mount{pattern, h, roles})
}

func (s *Server) audit(ctx context.Context, action, actor string) {
	if s.auditFn != nil {
		s.auditFn(ctx, action, actor)
	}
}

// EnsureAdmin creates the initial admin on first run (no users). It fails if
// there are no users and no bootstrap credentials, since nobody could log in.
func (s *Server) EnsureAdmin(ctx context.Context) error {
	const op = "server.EnsureAdmin"
	n, err := s.users.CountUsers(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if n > 0 {
		return nil
	}
	a := s.cfg.Auth
	if a.InitialAdminUser == "" || len(a.InitialAdminPassword) < 12 {
		return fmt.Errorf("%s: no users exist; set CYCLOPS_AUTH_INITIAL_ADMIN_USER and a password of at least 12 characters", op)
	}
	if len(a.InitialAdminPassword) > 72 {
		return fmt.Errorf("%s: initial admin password longer than 72 bytes (bcrypt limit)", op)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(a.InitialAdminPassword), s.cost)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	err = s.users.InsertUser(ctx, &storage.User{Username: a.InitialAdminUser, PasswordHash: string(h), Role: RoleAdmin})
	if err != nil && !errors.Is(err, storage.ErrDuplicate) { // a concurrent instance won the race
		return fmt.Errorf("%s: %w", op, err)
	}
	s.audit(ctx, "admin_bootstrapped", a.InitialAdminUser)
	return nil
}

// Start serves on the configured port until ctx is cancelled, then shuts down
// gracefully. SSE streams are closed by the broker on shutdown.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(s.cfg.Server.Port))
	if err != nil {
		return fmt.Errorf("server.Start: %w", err)
	}
	return s.Serve(ctx, ln)
}

// Serve is Start on an existing listener.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10} // no WriteTimeout: SSE streams are long-lived
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return fmt.Errorf("server.Serve: %w", err)
	case <-ctx.Done():
	}
	s.broker.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return fmt.Errorf("server.Serve: shutdown: %w", err)
	}
	log.Printf("server: stopped")
	return nil
}

// ---- JSON helpers shared with the handlers ----

// WriteJSON writes v as JSON with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes {"error": msg}. msg must be safe to show to the client.
func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

// DecodeJSON reads a size-limited JSON body, rejecting unknown fields and
// trailing data. On failure it writes the error response and returns false.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			WriteError(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

// ---- routing ----

// Handler builds the full router.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(recoverer, securityHeaders, accessLog)
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(noStore)
		r.Post("/auth/login", s.handleLogin)
		r.Group(func(r chi.Router) {
			r.Use(s.AuthMiddleware)
			r.Post("/auth/logout", s.handleLogout)
			r.Post("/auth/password", s.handlePasswordChange)
			r.Get("/auth/me", s.handleMe)
			for _, m := range s.mounts {
				if len(m.roles) > 0 {
					r.With(RoleMiddleware(m.roles...)).Mount(m.pattern, m.h)
				} else {
					r.Mount(m.pattern, m.h)
				}
			}
		})
		r.NotFound(func(w http.ResponseWriter, _ *http.Request) { WriteError(w, http.StatusNotFound, "not found") })
		r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
			WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		})
	})
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/*", s.ui.serve)
	r.Head("/*", s.ui.serve)
	return r
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs method, path (never the query string: it could carry tokens),
// status and duration.
func accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		log.Printf("http: %s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(t).Round(time.Millisecond))
	})
}

func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				log.Printf("http: panic serving %s %s: %v", r.Method, r.URL.Path, v)
				WriteError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// Next.js static export needs inline bootstrap scripts/styles.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
