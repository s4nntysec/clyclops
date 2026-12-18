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
	"strings"
	"syscall"
	"time"

	"github.com/soow-sigma/cyclops/internal/agent"
	"github.com/soow-sigma/cyclops/internal/approval"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/correlator"
	"github.com/soow-sigma/cyclops/internal/gapanalyzer"
	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
	"github.com/soow-sigma/cyclops/internal/planner"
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

	audit := auditlog.New(st)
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
	corr := correlator.New(siemClient, st, audit, correlator.Options{IngestionGrace: 30 * time.Second, MaxResults: cfg.Scope.MaxEventsPerCampaign})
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
	if cfg.LLM.APIKey != "" {
		p, err := agent.NewAnthropic(cfg.LLM.APIKey, cfg.LLM.Model, cfg.LLM.BaseURL, 0)
		if err != nil {
			return fmt.Errorf("llm planner: %w", err)
		}
		missionPlanner = p
	}
	orch := orchestrator.New(orchestrator.Dependencies{Catalog: cat, Store: st, OpenAEV: oaev, Correlator: corr,
		Analyzer: gaps, Writer: writer, Gate: gate, Audit: audit, Publisher: srv.Broker()},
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
	missions := agent.New(st, orch, cat, missionPlanner, audit, agent.Options{Scope: cfg.Scope, HostPlatform: oaev.HostPlatform})
	if n, err := missions.RecoverOrphans(ctx); err != nil {
		log.Printf("cyclops: recover missions: %v", err)
	} else if n > 0 {
		log.Printf("cyclops: marked %d orphaned mission(s) as error", n)
	}
	log.Printf("cyclops: mission planner: %s", missionPlanner.Name())

	handlers.Register(srv, handlers.Deps{
		Missions: st, MissionRunner: missions, CatalogStore: st, Contracts: oaev,
		Orch: orch, Gate: gate, Store: st, Audit: audit,
		Board: scoreboard.New(cat, st, scoreboard.Options{}), Planner: planner.New(cat, st, audit, planner.Options{}),
		Catalog: cat, Config: cfg, Stream: srv.Broker(),
		Health: map[string]handlers.HealthCheck{
			"database": st.Ping,
			"siem":     siemClient.CheckConnectivity,
			"openaev":  func(ctx context.Context) error { _, err := oaev.ListInjects(ctx); return err },
		},
	})

	jctx, cancelJ := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); runJanitor(jctx, janitorInterval, gate, orch, st) }()

	log.Printf("cyclops: listening on :%d (canary hosts: %d)", cfg.Server.Port, len(cfg.Scope.CanaryHosts))
	serveErr := srv.Start(ctx)

	cancelJ()
	<-done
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
