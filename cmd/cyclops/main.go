// Command cyclops runs the CyclOps detection-validation platform: it applies
// migrations, bootstraps the first admin, wires every module together and
// serves the API and web UI until interrupted.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/soow-sigma/cyclops/internal/agent"
	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/correlator"
	"github.com/soow-sigma/cyclops/internal/coverage"
	"github.com/soow-sigma/cyclops/internal/expectations"
	"github.com/soow-sigma/cyclops/internal/gapanalyzer"
	"github.com/soow-sigma/cyclops/internal/governor"
	"github.com/soow-sigma/cyclops/internal/notify"
	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/planner"
	"github.com/soow-sigma/cyclops/internal/retest"
	"github.com/soow-sigma/cyclops/internal/scoreboard"
	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/server/handlers"
	"github.com/soow-sigma/cyclops/internal/siem"
	"github.com/soow-sigma/cyclops/internal/sigmawriter"
	"github.com/soow-sigma/cyclops/internal/storage"
	"github.com/soow-sigma/cyclops/web"
)

const (
	orphanAge       = 30 * time.Minute
	janitorInterval = time.Minute
	shutdownTimeout = 30 * time.Second
)

func main() {
	cfgPath := flag.String("config", os.Getenv("CYCLOPS_CONFIG"), "optional YAML config file (environment variables override it)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *cfgPath); err != nil {
		log.Fatalf("cyclops: %v", err)
	}
}

// soNotifier builds the webhook notifier when CYCLOPS_NOTIFY_WEBHOOK_URL is set
// (a secret: it is never logged). CYCLOPS_NOTIFY_FORMAT: slack (default) | teams | generic.
func soNotifier() (*notify.Notifier, error) {
	u := strings.TrimSpace(os.Getenv("CYCLOPS_NOTIFY_WEBHOOK_URL"))
	if u == "" {
		return nil, nil
	}
	n, err := notify.New(notify.Options{URL: u, Format: strings.ToLower(strings.TrimSpace(os.Getenv("CYCLOPS_NOTIFY_FORMAT")))})
	if err != nil {
		return nil, fmt.Errorf("CYCLOPS_NOTIFY_WEBHOOK_URL: %w", err)
	}
	log.Printf("cyclops: webhook notifications enabled")
	return n, nil
}

// lateWake forwards campaign events to the mission manager once it exists.
type lateWake struct{ p atomic.Pointer[agent.Manager] }

func (w *lateWake) set(m *agent.Manager) { w.p.Store(m) }
func (w *lateWake) Publish(id string, e orchestrator.Event) {
	if m := w.p.Load(); m != nil {
		m.Publish(id, e)
	}
}

// soGovernor builds the SOC noise governor. Real executions are limited per hour
// (CYCLOPS_GOVERNOR_MAX_PER_HOUR default 30, CYCLOPS_GOVERNOR_MAX_PER_HOST_PER_HOUR default 6; 0 disables a
// limit) and, when CYCLOPS_GOVERNOR_WINDOWS is set, only inside the agreed windows, e.g.
// "mon-fri 09:00-17:00; sat 10:00-12:00" in CYCLOPS_GOVERNOR_TZ (IANA name, default UTC).
func soGovernor(st *storage.Store) (*governor.Governor, error) {
	opt := governor.Options{MaxPerHour: envInt("CYCLOPS_GOVERNOR_MAX_PER_HOUR", 30),
		MaxPerHostPerHour: envInt("CYCLOPS_GOVERNOR_MAX_PER_HOST_PER_HOUR", 6)}
	if tz := strings.TrimSpace(os.Getenv("CYCLOPS_GOVERNOR_TZ")); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return nil, fmt.Errorf("CYCLOPS_GOVERNOR_TZ: %w", err)
		}
		opt.Location = loc
	}
	if spec := os.Getenv("CYCLOPS_GOVERNOR_WINDOWS"); strings.TrimSpace(spec) != "" {
		w, err := governor.ParseWindows(spec)
		if err != nil {
			return nil, fmt.Errorf("CYCLOPS_GOVERNOR_WINDOWS: %w", err)
		}
		opt.Windows = w
	}
	return governor.New(st, opt), nil
}

// envInt reads a non-negative integer, falling back to def when unset or invalid.
func envInt(name string, def int) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		log.Printf("cyclops: ignoring %s=%q (want a non-negative integer)", name, v)
		return def
	}
	return n
}

// envList reads a comma-separated list; blanks are dropped.
func envList(name string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// openaevReporter enables the write-back of verdicts to OpenAEV expectations
// when CYCLOPS_OPENAEV_COLLECTOR_ID (a UUID) is set; otherwise it returns nil
// and CyclOps writes nothing to OpenAEV beyond launching injects.
//
//	CYCLOPS_OPENAEV_COLLECTOR_ID      stable UUID of this collector
//	CYCLOPS_OPENAEV_COLLECTOR_ANSWERS LOGGING (default) or LOGGING,DETECTION
//	CYCLOPS_OPENAEV_TENANT_ID         only for multi-tenant OpenAEV
//
// A registration failure is logged, not fatal: campaigns still run.
func openaevReporter(ctx context.Context, oaev *openaev.Client) (*expectations.Reporter, error) {
	id := strings.TrimSpace(os.Getenv("CYCLOPS_OPENAEV_COLLECTOR_ID"))
	if id == "" {
		return nil, nil
	}
	answers := envList("CYCLOPS_OPENAEV_COLLECTOR_ANSWERS")
	if len(answers) == 0 {
		answers = []string{openaev.ExpectationLogging}
	}
	spec := openaev.CollectorSpec{ID: id, Name: "CyclOps", Type: "cyclops-fortisiem", Platform: "SIEM",
		Answers: answers, TenantID: strings.TrimSpace(os.Getenv("CYCLOPS_OPENAEV_TENANT_ID"))}
	rep, err := expectations.New(oaev, spec)
	if err != nil {
		return nil, fmt.Errorf("openaev collector: %w", err)
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := oaev.RegisterCollector(rctx, spec); err != nil {
		log.Printf("cyclops: openaev collector registration failed (answers may be rejected): %v", err)
	} else {
		log.Printf("cyclops: openaev collector registered (answers: %s)", strings.Join(answers, ","))
	}
	return rep, nil
}

// envHours reads a positive whole number of hours; unset or invalid means 0
// (the package default). An invalid value is logged, never fatal.
func envHours(name string) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		log.Printf("cyclops: ignoring %s=%q (want a positive number of hours)", name, v)
		return 0
	}
	return time.Duration(n) * time.Hour
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func run(ctx context.Context, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	cat, err := catalog.Load(env("CYCLOPS_CATALOG_PATH", "catalog/injects.yaml"))
	if err != nil {
		return err
	}
	if problems := cat.Validate(); len(problems) > 0 {
		return fmt.Errorf("catalog is invalid: %s", strings.Join(problems, "; "))
	}

	if err := storage.Migrate(cfg.DB.URL); err != nil {
		return err
	}
	st, err := storage.Open(ctx, cfg.DB.URL, cfg.DB.PoolSize)
	if err != nil {
		return err
	}
	defer st.Close()

	// Optional SOC channel notifications (CYCLOPS_NOTIFY_WEBHOOK_URL), hooked on the audit log.
	notifier, err := soNotifier()
	if err != nil {
		return err
	}
	audit := notify.Auditor{Logger: auditlog.New(st), N: notifier}
	siemClient := siem.New(cfg.SIEM)
	oaev := openaev.New(cfg.OpenAEV, cfg.Scope, openaev.WithContractResolver(func(id string) (string, bool) {
		spec, err := cat.Get(id)
		if err != nil || spec.InjectorContractID == "" {
			return "", false
		}
		return spec.InjectorContractID, true
	}))
	// CYCLOPS_APPROVAL_REQUIRE_FOR=low,medium,high makes every real execution wait
	// for a human (recommended until a new environment is validated). "high" is always required.
	var requireFor []string
	for _, r := range strings.Split(env("CYCLOPS_APPROVAL_REQUIRE_FOR", ""), ",") {
		if r = strings.TrimSpace(r); r != "" {
			requireFor = append(requireFor, r)
		}
	}
	gate := approval.New(st, audit, approval.Options{Policy: approval.Policy{RequireFor: requireFor}})
	corr := correlator.New(siemClient, st, audit, correlator.Options{IngestionGrace: 30 * time.Second, MaxResults: cfg.Scope.MaxEventsPerCampaign,
		MarkerRequiredIDs: envList("CYCLOPS_MARKER_REQUIRED_EVENT_IDS")})
	gaps := gapanalyzer.New(siemClient, st, audit)
	writer, err := sigmawriter.New(env("CYCLOPS_TEMPLATES_DIR", "templates/sigma"), st, audit, sigmawriter.Options{})
	if err != nil {
		return err
	}

	srv, err := server.New(server.Options{
		Config: cfg, Users: st, UI: web.Assets(),
		CookieSecure: strings.EqualFold(env("CYCLOPS_COOKIE_SECURE", "false"), "true"),
		Audit: func(ctx context.Context, action, actor string) {
			if _, err := audit.Log(ctx, "session", actor, action, actor, nil); err != nil {
				log.Printf("cyclops: audit %s: %v", action, err)
			}
		},
	})
	if err != nil {
		return err
	}
	srv.Broker().Snapshot = handlers.Snapshot(st)
	if err := srv.EnsureAdmin(ctx); err != nil {
		return err
	}

	var missionPlanner agent.Planner = agent.Heuristic{}
	if len(cfg.LLM.Profiles) > 0 {
		profiles := make([]agent.LLMProfile, 0, len(cfg.LLM.Profiles))
		for _, p := range cfg.LLM.Profiles {
			profiles = append(profiles, agent.LLMProfile{Name: p.Name, APIKey: p.APIKey, Model: p.Model,
				BaseURL: p.BaseURL, Timeout: time.Duration(p.TimeoutSeconds) * time.Second,
				InputCostPerMillionUSD: p.InputCostPerMillionUSD, OutputCostPerMillionUSD: p.OutputCostPerMillionUSD})
		}
		pool, err := agent.NewLLMPool(profiles)
		if err != nil {
			return fmt.Errorf("llm planner: %w", err)
		}
		missionPlanner = pool
	}
	// Detection-coverage frontier: updated on every verdict, read by missions and the UI.
	// CYCLOPS_COVERAGE_TTL_HOURS: how long a "detected" measurement stays valid (default 720 = 30 days).
	// CYCLOPS_COVERAGE_RETEST_HOURS: minimum wait before a known gap is measured again (default 24).
	front := coverage.New(st, cat, coverage.Options{Hosts: cfg.Scope.CanaryHosts,
		TTL:            envHours("CYCLOPS_COVERAGE_TTL_HOURS"),
		RetestCooldown: envHours("CYCLOPS_COVERAGE_RETEST_HOURS")})
	reporter, err := openaevReporter(ctx, oaev)
	if err != nil {
		return err
	}
	wake := &lateWake{} // missions are built after the orchestrator they run campaigns on
	gov, err := soGovernor(st)
	if err != nil {
		return err
	}
	deps := orchestrator.Dependencies{Catalog: cat, Store: st, OpenAEV: oaev, Correlator: corr,
		Analyzer: gaps, Writer: writer, Gate: gate, Audit: audit, Publisher: orchestrator.MultiPublisher(srv.Broker(), wake), Coverage: front}
	deps.Governor = gov
	if reporter != nil { // a typed-nil *Reporter must never reach the interface
		deps.Expectations = reporter
	}
	orch := orchestrator.New(deps,
		orchestrator.Options{Scope: cfg.Scope, IngestionGrace: 30 * time.Second})

	// Campaigns left "running" by a crash can never finish: close them out.
	if n, err := orch.RecoverOrphans(ctx, orphanAge); err != nil {
		log.Printf("cyclops: recover orphans: %v", err)
	} else if n > 0 {
		log.Printf("cyclops: marked %d orphaned campaign(s) as error", n)
	}

	if n, err := restoreCustomInjects(ctx, cat, st); err != nil {
		return fmt.Errorf("load custom injects: %w", err)
	} else if n > 0 {
		log.Printf("cyclops: loaded %d custom inject(s)", n)
	}
	missions := agent.New(st, orch, cat, missionPlanner, audit, agent.Options{
		Scope: cfg.Scope, HostPlatform: oaev.HostPlatform, Frontier: front,
		Lessons: st, DailyTokenQuota: cfg.LLM.DailyTokenQuota,
		Workers: envInt("CYCLOPS_AGENT_WORKERS", 0), MaxMissions: envInt("CYCLOPS_AGENT_MAX_MISSIONS", 0),
	})
	if n, err := missions.RecoverOrphans(ctx); err != nil {
		log.Printf("cyclops: recover missions: %v", err)
	} else if n > 0 {
		log.Printf("cyclops: marked %d orphaned mission(s) as error", n)
	}
	wake.set(missions)
	log.Printf("cyclops: mission planner: %s", missionPlanner.Name())

	// Retest loop: once a Sigma rule is promoted, the same inject is measured again after a deploy delay.
	// CYCLOPS_RETEST_ENABLED=false turns it off; CYCLOPS_RETEST_DELAY_HOURS is the promotion -> first retest wait.
	var retester *retest.Retester
	if os.Getenv("CYCLOPS_RETEST_ENABLED") != "false" {
		retester = retest.New(st, orch, cat, audit, retest.Options{
			DeployDelay:   envHours("CYCLOPS_RETEST_DELAY_HOURS"),
			StillGapRetry: envHours("CYCLOPS_RETEST_AGAIN_HOURS"),
			MaxBlast:      strings.ToLower(strings.TrimSpace(os.Getenv("CYCLOPS_RETEST_MAX_BLAST"))),
		})
	}

	handlers.Register(srv, handlers.Deps{
		Missions: st, MissionRunner: missions, Coverage: front, Retests: st, CatalogStore: st, Contracts: oaev,
		Orch: orch, Gate: gate, Store: st, Audit: audit,
		Board: scoreboard.New(cat, st, scoreboard.Options{}), Planner: planner.New(cat, st, audit, planner.Options{}),
		Catalog: cat, Config: cfg, Stream: srv.Broker(), LLMUsage: st, Lessons: st,
		Health: map[string]handlers.HealthCheck{
			"database": st.Ping,
			"siem":     siemClient.CheckConnectivity,
			"openaev":  func(ctx context.Context) error { _, err := oaev.ListInjects(ctx); return err },
		},
	})

	jctx, cancelJ := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); runJanitor(jctx, janitorInterval, gate, orch, st) }()
	retestDone := make(chan struct{})
	go func() {
		defer close(retestDone)
		if retester != nil {
			retester.Run(jctx, time.Minute)
		}
	}()

	log.Printf("cyclops: listening on :%d (canary hosts: %d)", cfg.Server.Port, len(cfg.Scope.CanaryHosts))
	serveErr := srv.Start(ctx)

	cancelJ()
	<-done
	if notifier != nil {
		nctx, ncancel := context.WithTimeout(context.Background(), 5*time.Second)
		notifier.Close(nctx)
		ncancel()
	}
	<-retestDone
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := missions.Shutdown(sctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("cyclops: missions shutdown: %v", err)
	}
	if err := orch.Shutdown(sctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("cyclops: orchestrator shutdown: %v", err)
	}
	return serveErr
}
