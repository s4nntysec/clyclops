# CyclOps — Plano de Implementação Detalhado (Go + Next.js)

## Contexto e autorização

**Organização:** Soow Sigma
**Time responsável:** Purple Team, subordinado ao CSIRT
**Natureza do projeto:** ferramenta **defensiva** de engenharia de detecção
**Autorização:** engajamento interno contínuo aprovado pelo CISO em 16/12/2026

**O que este documento descreve:** implementação de um sistema de *detection engineering* que
mede a eficácia do SOC. O sistema orquestra cenários de simulação controlados e pré-aprovados
(chamados *injects*) em uma frota de máquinas isoladas (canário), consulta o SIEM para verificar
se os alertas esperados foram gerados, e produz regras de detecção (formato Sigma) para preencher
as lacunas encontradas. Nenhuma parte do sistema realiza atividade ofensiva, cria exploits,
acessa sistemas de produção ou contas de usuários reais.

**Referência de arquitetura:** [ARTEx](https://github.com/baarai/artex) — projeto open-source de
detection validation com arquitetura Go + Next.js idêntica à proposta aqui.

---

> **Para o implementador:** Este documento é a especificação completa do CyclOps.
> Leia-o inteiro antes de escrever qualquer linha de código. Implemente **um módulo por resposta**,
> com testes unitários completos em cada entrega. Não invente APIs — se algo estiver ambíguo,
> marque com `// TODO(clarify):` e continue.

---

## 1. Visão Geral

**CyclOps** é um sistema de **validação de cobertura de detecção** para o Purple Team
da Soow Sigma. Orquestra a execução de *injects* pré-aprovados e existentes no OpenAEV
(plataforma ThreatOps self-hosted), consulta os resultados no FortiSIEM, classifica lacunas
de detecção e gera regras Sigma candidatas para revisão humana.

O fluxo central é: **simular → observar → medir → melhorar detecção**.

### 1.1 Limites do sistema
- Não cria payloads, exploits ou ferramentas ofensivas.
- Não aplica regras de detecção em produção — gera candidatos para revisão e PR.
- Não acessa hosts ou contas fora da lista de canário pré-aprovada.
- Não executa cenários de alto impacto operacional.
- Toda ação fora do fluxo padrão requer aprovação humana explícita antes de executar.

---

## 2. Arquitetura Geral

```
┌─────────────────────────────────────────────────────────┐
│                    cyclops (binário Go)                  │
│                                                          │
│  ┌──────────────────┐   ┌──────────────────────────┐    │
│  │   HTTP Server    │   │      Backend Packages     │    │
│  │  (chi router)    │◄──│  config, storage, catalog │    │
│  │   :8080          │   │  openaev, siem, correlator│    │
│  │                  │   │  gapanalyzer, sigmawriter  │    │
│  │  /api/v1/...  ───┼───│  planner, orchestrator    │    │
│  │  /ws/...      ───┼───│  approval, scoreboard     │    │
│  │  /*           ───┼───│  auditlog                 │    │
│  │  (SPA embed)     │   └──────────────────────────┘    │
│  └──────────────────┘                                   │
│         │                                                │
│  embed.FS: web/out/** (Next.js static export)           │
└─────────────────────────────────────────────────────────┘
         │                        │
         ▼                        ▼
  OpenAEV ThreatOps          FortiSIEM
  (self-hosted)              (REST API)
```

**Padrão ARTEx replicado:**
- Go compila o backend e embute o build estático do Next.js via `//go:embed web/out`.
- O servidor Go serve a SPA em `/*` e a API REST em `/api/v1/*`.
- Updates em tempo real via **SSE** (Server-Sent Events) em `/api/v1/campaigns/{id}/stream`.
- Autenticação via JWT (cookie `cyclops_session` + header `Authorization: Bearer`).

---

## 3. Stack Técnica

### 3.1 Backend (Go)

| Camada | Tecnologia |
|--------|-----------|
| Linguagem | Go 1.22+ |
| HTTP router | `go-chi/chi v5` |
| Banco | PostgreSQL 15 |
| Driver DB | `jackc/pgx/v5` (pool nativo) |
| Migrations | `golang-migrate/migrate/v4` |
| Auth | JWT (`golang-jwt/jwt/v5`) + bcrypt |
| Config | `spf13/viper` |
| Logging | `log/slog` stdlib |
| HTTP client | `go-resty/resty/v2` |
| UUID | `google/uuid` |
| YAML | `gopkg.in/yaml.v3` |
| Template Sigma | `text/template` stdlib |
| Test | stdlib `testing` + `testify` + `net/http/httptest` |
| Containerização | Docker multi-stage |

### 3.2 Frontend (Next.js — idêntico ao ARTEx)

| Camada | Tecnologia |
|--------|-----------|
| Framework | Next.js 15 (App Router, static export) |
| UI | React 19 + Tailwind CSS v4 |
| Componentes | shadcn/ui (radix-ui) |
| Data fetching | TanStack Query v5 |
| State | Zustand v5 |
| Charts | Recharts v3 |
| Icons | lucide-react |
| Real-time | SSE via `EventSource` nativo |
| Linting | Biome |
| Linguagem | TypeScript 5 |

---

## 4. Estrutura de Diretórios

```
cyclops/
├── cmd/
│   └── cyclops/
│       └── main.go              # entrypoint: wires tudo e chama server.Start()
├── internal/
│   ├── config/
│   │   ├── config.go            # módulo 1a
│   │   └── config_test.go
│   ├── auditlog/
│   │   ├── auditlog.go          # módulo 1b
│   │   └── auditlog_test.go
│   ├── catalog/
│   │   ├── catalog.go           # módulo 2
│   │   ├── types.go
│   │   └── catalog_test.go
│   ├── storage/
│   │   ├── storage.go           # módulo 3
│   │   ├── models.go
│   │   ├── queries.go
│   │   ├── migrations/
│   │   │   ├── 000001_init.up.sql
│   │   │   └── 000001_init.down.sql
│   │   └── storage_test.go
│   ├── openaev/
│   │   ├── client.go            # módulo 4
│   │   ├── types.go
│   │   └── client_test.go
│   ├── siem/
│   │   ├── client.go            # módulo 5
│   │   ├── types.go
│   │   └── client_test.go
│   ├── correlator/
│   │   ├── correlator.go        # módulo 6
│   │   └── correlator_test.go
│   ├── gapanalyzer/
│   │   ├── gapanalyzer.go       # módulo 7
│   │   └── gapanalyzer_test.go
│   ├── sigmawriter/
│   │   ├── sigmawriter.go       # módulo 8
│   │   └── sigmawriter_test.go
│   ├── planner/
│   │   ├── planner.go           # módulo 9
│   │   └── planner_test.go
│   ├── orchestrator/
│   │   ├── orchestrator.go      # módulo 10
│   │   └── orchestrator_test.go
│   ├── approval/
│   │   ├── gate.go              # módulo 11
│   │   └── gate_test.go
│   ├── scoreboard/
│   │   ├── scoreboard.go        # módulo 12
│   │   └── scoreboard_test.go
│   └── server/
│       ├── server.go            # módulo 13 — chi router, middleware, embed SPA
│       ├── auth.go              # JWT issue/validate, bcrypt
│       ├── routes.go            # registra todas as rotas
│       ├── webui_assets.go      # serve SPA com gzip + ETag (igual ARTEx)
│       ├── webui_embed.go       # //go:embed web/out
│       ├── dto.go               # request/response structs JSON
│       ├── handlers/
│       │   ├── campaigns.go     # módulo 14a
│       │   ├── approvals.go     # módulo 14b
│       │   ├── sigma.go         # módulo 14c
│       │   ├── scoreboard.go    # módulo 14d
│       │   ├── catalog.go       # módulo 14e
│       │   ├── auditlog.go      # módulo 14f
│       │   └── settings.go      # módulo 14g
│       └── sse.go               # SSE broker para progresso de campanha
├── web/                         # Next.js SPA — módulo 15
│   ├── src/
│   │   ├── app/
│   │   │   ├── (auth)/
│   │   │   │   └── login/
│   │   │   │       └── page.tsx
│   │   │   └── (main)/
│   │   │       ├── layout.tsx
│   │   │       ├── dashboard/
│   │   │       │   └── page.tsx      # métricas, MTTD, cobertura por tática
│   │   │       ├── campaigns/
│   │   │       │   ├── page.tsx      # lista de campanhas
│   │   │       │   ├── new/
│   │   │       │   │   └── page.tsx  # iniciar campanha
│   │   │       │   └── [id]/
│   │   │       │       └── page.tsx  # detalhe + live status via SSE
│   │   │       ├── techniques/
│   │   │       │   └── page.tsx      # ATT&CK matrix com cobertura
│   │   │       ├── gaps/
│   │   │       │   └── page.tsx      # lista de gaps por tipo
│   │   │       ├── sigma/
│   │   │       │   ├── page.tsx      # lista de regras (draft/review/approved)
│   │   │       │   └── [id]/
│   │   │       │       └── page.tsx  # detalhe + YAML viewer
│   │   │       ├── approvals/
│   │   │       │   └── page.tsx      # fila de aprovações pendentes
│   │   │       ├── audit/
│   │   │       │   └── page.tsx      # audit log viewer + verify chain
│   │   │       └── settings/
│   │   │           └── page.tsx      # config OpenAEV, FortiSIEM, escopo
│   │   ├── components/
│   │   │   ├── ui/               # shadcn/ui components
│   │   │   ├── attack-matrix.tsx # heatmap de cobertura ATT&CK
│   │   │   ├── campaign-status.tsx
│   │   │   ├── coverage-chart.tsx
│   │   │   ├── mttd-chart.tsx
│   │   │   ├── gap-breakdown.tsx
│   │   │   └── sigma-viewer.tsx  # YAML com syntax highlight
│   │   ├── lib/
│   │   │   ├── api.ts            # fetch wrapper para /api/v1
│   │   │   ├── sse.ts            # SSE hook useSSE()
│   │   │   └── types.ts          # tipos espelhando os DTOs Go
│   │   └── stores/
│   │       └── auth.ts           # Zustand: JWT + operador logado
│   ├── next.config.mjs           # output: 'export', basePath: ''
│   ├── package.json
│   ├── tsconfig.json
│   └── biome.json
├── templates/
│   └── sigma/
│       ├── base.tmpl
│       ├── T1059.tmpl
│       └── T1055.tmpl
├── catalog/
│   └── injects.yaml
├── go.mod
├── go.sum
├── Makefile
├── Dockerfile
└── docker-compose.yml
```

---

## 5. Modelo de Dados (PostgreSQL)

### Migration `000001_init.up.sql`

```sql
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- users (operadores com acesso à UI)
CREATE TABLE users (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username     TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('operator','reviewer','admin')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- campaigns
CREATE TABLE campaigns (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    technique_id    TEXT NOT NULL,
    inject_id       TEXT NOT NULL,
    target_host     TEXT NOT NULL,
    target_user     TEXT,
    status          TEXT NOT NULL CHECK (status IN ('planned','running','completed','aborted','error')),
    mode            TEXT NOT NULL CHECK (mode IN ('measure','execute')),
    initiated_by    TEXT NOT NULL,
    authorized_by   TEXT,
    t0              TIMESTAMPTZ,
    t_expected_end  TIMESTAMPTZ,
    verdict         TEXT CHECK (verdict IN ('detected','partial','miss','inconclusive')),
    mttd_seconds    INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata        JSONB NOT NULL DEFAULT '{}'
);

-- injects (espelho do catálogo YAML)
CREATE TABLE injects (
    id                       TEXT PRIMARY KEY,
    technique_id             TEXT NOT NULL,
    technique_name           TEXT NOT NULL,
    tactic                   TEXT NOT NULL,
    description              TEXT NOT NULL,
    data_sources             TEXT[] NOT NULL DEFAULT '{}',
    expected_event_ids       TEXT[] NOT NULL DEFAULT '{}',
    detection_window_seconds INTEGER NOT NULL DEFAULT 300,
    blast_radius             TEXT NOT NULL CHECK (blast_radius IN ('low','medium','high')),
    approved                 BOOLEAN NOT NULL DEFAULT false,
    cost_estimate            TEXT NOT NULL CHECK (cost_estimate IN ('low','medium','high')),
    sigma_template           TEXT,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata                 JSONB NOT NULL DEFAULT '{}'
);

-- verdicts
CREATE TABLE verdicts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id),
    technique_id    TEXT NOT NULL,
    inject_id       TEXT NOT NULL,
    target_host     TEXT NOT NULL,
    t0              TIMESTAMPTZ NOT NULL,
    t_queried       TIMESTAMPTZ NOT NULL,
    events_found    JSONB NOT NULL DEFAULT '[]',
    events_expected JSONB NOT NULL DEFAULT '{}',
    verdict         TEXT NOT NULL,
    mttd_seconds    INTEGER,
    siem_query      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- sigma_rules
CREATE TABLE sigma_rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    technique_id    TEXT NOT NULL,
    title           TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft','pending_review','approved','promoted','rejected')),
    sigma_yaml      TEXT NOT NULL,
    generated_by    TEXT NOT NULL DEFAULT 'cyclops',
    reviewed_by     TEXT,
    promoted_by     TEXT,
    pr_url          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- gaps
CREATE TABLE gaps (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id),
    verdict_id      UUID NOT NULL REFERENCES verdicts(id),
    technique_id    TEXT NOT NULL,
    gap_type        TEXT NOT NULL
                    CHECK (gap_type IN ('telemetry_gap','rule_gap','rule_silent','tuning_gap')),
    description     TEXT NOT NULL,
    sigma_rule_id   UUID REFERENCES sigma_rules(id),
    resolved        BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- audit_log (append-only, hash chain)
CREATE TABLE audit_log (
    seq             BIGSERIAL PRIMARY KEY,
    event_id        UUID NOT NULL DEFAULT gen_random_uuid(),
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    entity_type     TEXT NOT NULL,
    entity_id       TEXT NOT NULL,
    action          TEXT NOT NULL,
    actor           TEXT NOT NULL,
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- approvals
CREATE TABLE approvals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type     TEXT NOT NULL,
    entity_id       UUID NOT NULL,
    requested_by    TEXT NOT NULL,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','approved','rejected','expired')),
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    reason          TEXT,
    expires_at      TIMESTAMPTZ NOT NULL
);

-- índices
CREATE INDEX idx_campaigns_technique  ON campaigns(technique_id);
CREATE INDEX idx_campaigns_status     ON campaigns(status);
CREATE INDEX idx_campaigns_t0         ON campaigns(t0);
CREATE INDEX idx_verdicts_campaign    ON verdicts(campaign_id);
CREATE INDEX idx_gaps_campaign        ON gaps(campaign_id);
CREATE INDEX idx_gaps_type            ON gaps(gap_type);
CREATE INDEX idx_gaps_resolved        ON gaps(resolved);
CREATE INDEX idx_sigma_rules_status   ON sigma_rules(status);
CREATE INDEX idx_audit_entity         ON audit_log(entity_type, entity_id);
CREATE INDEX idx_approvals_entity     ON approvals(entity_type, entity_id);
CREATE INDEX idx_approvals_status     ON approvals(status);
```

---

## 6. API REST — Contrato Completo

Todas as rotas sob `/api/v1/`. Auth: `Authorization: Bearer <jwt>` ou cookie `cyclops_session`.

### Auth
| Method | Path | Descrição |
|--------|------|-----------|
| POST | `/api/v1/auth/login` | `{username, password}` → `{token, user}` |
| POST | `/api/v1/auth/logout` | Invalida sessão |
| GET  | `/api/v1/auth/me` | Retorna usuário logado |

### Campaigns
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/campaigns` | Lista campanhas; query: `?status=&technique_id=&limit=&offset=` |
| POST   | `/api/v1/campaigns` | Inicia simulação de detecção: `{inject_id, target_host, target_user?, mode, dry_run}` |
| GET    | `/api/v1/campaigns/{id}` | Detalhe completo com verdict + gap + sigma |
| DELETE | `/api/v1/campaigns/{id}` | Aborta campanha em andamento |
| GET    | `/api/v1/campaigns/{id}/stream` | **SSE** — eventos de progresso da campanha |

### Approvals
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/approvals` | Lista pendentes |
| POST   | `/api/v1/approvals/{id}/approve` | `{reason?}` |
| POST   | `/api/v1/approvals/{id}/reject` | `{reason}` obrigatório |

### Sigma Rules
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/sigma` | Lista regras; query: `?status=` |
| GET    | `/api/v1/sigma/{id}` | Detalhe + YAML |
| POST   | `/api/v1/sigma/{id}/promote` | `{pr_url}` — marca como promovida |
| POST   | `/api/v1/sigma/{id}/reject` | `{reason}` |

### Scoreboard
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/scoreboard` | Métricas gerais; query: `?days=30` |
| GET    | `/api/v1/scoreboard/tactics` | Cobertura agrupada por tática |
| GET    | `/api/v1/scoreboard/trend` | Série temporal; query: `?metric=detection_rate&days=90&granularity=weekly` |

### Catalog
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/catalog` | Lista todos os injects |
| GET    | `/api/v1/catalog/{id}` | Detalhe de um inject |

### Audit Log
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/audit` | Lista entradas; query: `?entity_type=&entity_id=&limit=` |
| POST   | `/api/v1/audit/verify` | Roda verify_chain; retorna `{valid, broken_at_seq, entries_checked}` |

### Settings (admin only)
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/settings` | Config atual (sem segredos) |
| PUT    | `/api/v1/settings` | Atualiza configurações |
| GET    | `/api/v1/settings/healthcheck` | Testa conectividade com OpenAEV, SIEM, DB |

### Planner
| Method | Path | Descrição |
|--------|------|-----------|
| GET    | `/api/v1/plan` | Próximas N campanhas planejadas |
| POST   | `/api/v1/plan/enqueue` | `{inject_id, priority, reason}` |
| GET    | `/api/v1/plan/gaps` | Técnicas sem cobertura |

---

## 7. SSE — Progresso de Campanha em Tempo Real

```
GET /api/v1/campaigns/{id}/stream
Content-Type: text/event-stream

event: status
data: {"status":"running","t0":"2026-12-17T10:00:00Z"}

event: status
data: {"status":"completed","verdict":"detected","mttd_seconds":87}

event: gap
data: {"gap_type":"rule_gap","technique_id":"T1059.001"}

event: sigma
data: {"sigma_rule_id":"uuid","title":"Detect PowerShell EncodedCommand","status":"draft"}

event: done
data: {}
```

O backend SSE broker (`internal/server/sse.go`) mantém um `sync.Map` de canais por `campaign_id`.
O `orchestrator` publica eventos nesses canais durante a execução.

---

## 8. Especificação dos Módulos Backend

### Módulo 1a — `internal/config/config.go`

```go
package config

type Config struct {
    DB       DBConfig
    OpenAEV  OpenAEVConfig
    SIEM     SIEMConfig
    Scope    ScopeConfig
    Auth     AuthConfig
    Server   ServerConfig
    Secrets  SecretBackend
}

type ServerConfig struct {
    Port           int    // default 8080
    JWTSecret      string // segredo
    SessionTTLHours int   // default 24
}

type AuthConfig struct {
    InitialAdminUser     string // username do admin criado no first run
    InitialAdminPassword string // segredo — só usado no first run
}

type DBConfig struct {
    URL      string
    PoolSize int // default 10
}

type OpenAEVConfig struct {
    BaseURL        string
    APIKey         string
    TimeoutSeconds int
    MaxRetries     int
}

type SIEMConfig struct {
    BaseURL        string
    Username       string
    Password       string
    TimeoutSeconds int
    RateLimitRPS   float64
}

type ScopeConfig struct {
    CanaryHosts          []string
    CanaryUsers          []string
    MaxEventsPerCampaign int
}

type SecretBackend string
const (
    SecretBackendEnv   SecretBackend = "env"
    SecretBackendVault SecretBackend = "vault"
    SecretBackendAWSMS SecretBackend = "aws_sm"
)

func Load(configPath string) (*Config, error)
func MustLoad(configPath string) *Config
```

**Testes:**
```go
TestLoadFromEnvVars(t)
TestMissingRequiredFieldsError(t)
TestEmptyCanaryHostsError(t)
TestAllErrorsReturnedAtOnce(t)
TestDefaultValues(t)
```

---

### Módulo 1b — `internal/auditlog/auditlog.go`

```go
package auditlog

type Entry struct {
    Seq        int64
    EventID    uuid.UUID
    PrevHash   string
    EventHash  string
    EntityType string
    EntityID   string
    Action     string
    Actor      string
    Payload    map[string]any
    CreatedAt  time.Time
}

type ChainResult struct {
    Valid          bool
    BrokenAtSeq    *int64
    EntriesChecked int
}

type Logger struct {}

func New(db *pgxpool.Pool) *Logger

func (l *Logger) Log(ctx context.Context,
    entityType, entityID, action, actor string,
    payload map[string]any,
) (*Entry, error)

// Verify re-calcula hashes em batches de 1000.
func (l *Logger) Verify(ctx context.Context, fromSeq, toSeq int64) (*ChainResult, error)
```

Hash: `eventHash = hex(SHA256(prevHash + jsonMarshalSorted(payload)))`
Primeiro registro: `prevHash = "GENESIS"`

**Testes:**
```go
TestFirstEntryUsesGenesisHash(t)
TestChainLinksCorrectly(t)
TestVerifyDetectsTampering(t)
TestVerifyEmptyLogReturnsValid(t)
TestConcurrentLogNoPanic(t)
```

---

### Módulo 2 — `internal/catalog/`

**Formato `catalog/injects.yaml`:**
```yaml
injects:
  - id: psh-encodedcmd
    technique_id: T1059.001
    technique_name: "PowerShell"
    tactic: execution
    description: "Executa comando PowerShell ofuscado com -EncodedCommand"
    data_sources: [process_creation, script_block_logging]
    expected_event_ids: ["4104", "4688"]
    detection_window_seconds: 300
    blast_radius: low
    approved: true
    cost_estimate: low
    sigma_template: T1059

  - id: proc-inject-remote
    technique_id: T1055.001
    technique_name: "Dynamic-link Library Injection"
    tactic: defense_evasion
    description: "Injeção de DLL em processo remoto via CreateRemoteThread"
    data_sources: [process_access, image_load]
    expected_event_ids: ["10", "7"]
    detection_window_seconds: 120
    blast_radius: medium
    approved: true
    cost_estimate: low
    sigma_template: T1055
```

```go
package catalog

type InjectSpec struct {
    ID                     string
    TechniqueID            string
    TechniqueName          string
    Tactic                 string
    Description            string
    DataSources            []string
    ExpectedEventIDs       []string
    DetectionWindowSeconds int
    BlastRadius            string
    Approved               bool
    CostEstimate           string
    SigmaTemplate          string
    Metadata               map[string]any
}

type Catalog struct {}

func Load(yamlPath string) (*Catalog, error)
func (c *Catalog) Get(id string) (*InjectSpec, error)
func (c *Catalog) ListApproved() []InjectSpec
func (c *Catalog) ByTechnique(techniqueID string) []InjectSpec
func (c *Catalog) Validate() []string
```

**Testes:**
```go
TestLoadValidYAML(t)
TestGetUnknownInjectError(t)
TestListApprovedFilters(t)
TestValidateDuplicateIDs(t)
TestValidateInvalidTechniqueFormat(t)
```

---

### Módulo 3 — `internal/storage/`

Idêntico ao plano anterior. Pontos-chave:
- `//go:embed migrations/*.sql` — migrations embutidas no binário.
- Funções `InsertCampaign`, `UpdateCampaignStatus`, `InsertVerdict`, `InsertGap`,
  `InsertSigmaRule`, `UpdateSigmaRuleStatus`, `InsertUser`, `GetUserByUsername`,
  `InsertAuditEntry`, `GetLastAuditEntry`, `ListAuditEntries`, `InsertApproval`,
  `GetApproval`, `ListPendingApprovals`, `UpdateApprovalStatus`.
- Sem ORM: SQL explícito, `pgx.Rows` + scan manual.

---

### Módulo 4 — `internal/openaev/client.go`

```go
package openaev

type SIEMClientIface interface {  // interface para mock em testes
    QueryEvents(ctx context.Context, host string, eventIDs []string,
        from, to time.Time, maxResults int) (*QueryResult, error)
    CheckConnectivity(ctx context.Context) error
    GetRuleInventory(ctx context.Context) ([]map[string]any, error)
}

type InjectResult struct {
    CampaignID  string
    InjectID    string
    Status      string   // queued|running|completed|failed
    StartedAt   *time.Time
    CompletedAt *time.Time
    TargetHost  string
    Raw         map[string]any
}

type Client struct {}

func New(cfg config.OpenAEVConfig, scope config.ScopeConfig) *Client

func (c *Client) ListInjects(ctx context.Context) ([]map[string]any, error)
func (c *Client) FireInject(ctx context.Context, injectID, targetHost string,
    targetUser *string, campaignID string, dryRun bool) (*InjectResult, error)
func (c *Client) GetCampaignStatus(ctx context.Context, campaignID string) (*InjectResult, error)
func (c *Client) WaitForCompletion(ctx context.Context, campaignID string,
    timeout, pollInterval time.Duration) (*InjectResult, error)
```

> **TODO(clarify):** Endpoint e auth do OpenAEV a confirmar.

**Testes:** mock com `httptest.NewServer` — idênticos ao plano anterior.

---

### Módulo 5 — `internal/siem/client.go`

```go
package siem

type ClientIface interface {
    QueryEvents(ctx context.Context, host string, eventIDs []string,
        from, to time.Time, maxResults int) (*QueryResult, error)
    CheckConnectivity(ctx context.Context) error
    GetRuleInventory(ctx context.Context) ([]map[string]any, error)
}

type Event struct {
    EventID   string
    EventType string
    Host      string
    User      *string
    Timestamp time.Time
    Raw       map[string]any
}

type QueryResult struct {
    Query           string
    Events          []Event
    TotalFound      int
    Truncated       bool
    QueryDurationMs int
}

type Client struct {}

func New(cfg config.SIEMConfig) *Client
// métodos: QueryEvents, CheckConnectivity, GetRuleInventory
```

> **TODO(clarify):** Endpoint FortiSIEM REST API v2 a confirmar.

---

### Módulos 6–12

Idênticos ao plano anterior (correlator, gapanalyzer, sigmawriter, planner, orchestrator,
approval gate, scoreboard). Cada um recebe interfaces dos clientes externos em vez de structs
concretas — permite troca por fakes em testes.

A diferença: o `orchestrator` agora **publica eventos SSE** via o broker além de persistir.

```go
// No orchestrator, após cada transição:
o.sseBroker.Publish(campaignID, sse.Event{
    Type: "status",
    Data: map[string]any{"status": newStatus, ...},
})
```

---

### Módulo 13 — `internal/server/`

**`server.go`:**
```go
package server

type Server struct {
    cfg        *config.Config
    router     *chi.Mux
    db         *pgxpool.Pool
    // ... todos os packages internos injetados
}

func New(cfg *config.Config, db *pgxpool.Pool, /* deps... */) *Server

func (s *Server) Start(ctx context.Context) error
// Faz: aplica migrations, cria admin se first run, registra rotas, serve SPA, escuta :cfg.Server.Port
```

**`webui_assets.go`** (copiar padrão do ARTEx):
- Gzip lazy + ETag por arquivo
- `Cache-Control: immutable` para `_next/static/`
- `Cache-Control: no-cache` para `index.html`

**`auth.go`:**
```go
func (s *Server) issueJWT(userID uuid.UUID, username, role string) (string, error)
func (s *Server) validateJWT(tokenStr string) (*Claims, error)
func AuthMiddleware(next http.Handler) http.Handler
func RoleMiddleware(role string) func(http.Handler) http.Handler
```

**`sse.go`:**
```go
type Broker struct {
    mu       sync.RWMutex
    channels map[string][]chan Event  // campaignID → listeners
}

type Event struct {
    Type string
    Data map[string]any
}

func (b *Broker) Subscribe(campaignID string) (<-chan Event, func())
func (b *Broker) Publish(campaignID string, e Event)
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request)
// ServeHTTP: seta headers SSE, subscreve, lê channel, escreve "event: X\ndata: Y\n\n"
```

**`routes.go`** — registra todas as rotas com chi:
```go
r.Route("/api/v1", func(r chi.Router) {
    r.Use(AuthMiddleware)

    r.Post("/auth/login", s.handleLogin)   // sem auth
    r.Post("/auth/logout", s.handleLogout)
    r.Get("/auth/me", s.handleMe)

    r.Route("/campaigns", campaignsRouter)
    r.Route("/approvals", approvalsRouter)
    r.Route("/sigma", sigmaRouter)
    r.Route("/scoreboard", scoreboardRouter)
    r.Route("/catalog", catalogRouter)
    r.Route("/audit", auditRouter)
    r.Route("/plan", plannerRouter)
    r.With(RoleMiddleware("admin")).Route("/settings", settingsRouter)
})

// SPA: serve index.html para qualquer rota não-API
r.Get("/*", s.serveWebUI)
```

**Testes (`server_test.go`):**
```go
TestLoginReturnsJWT(t)
TestProtectedRouteRequiresJWT(t)
TestAdminRouteRequiresAdminRole(t)
TestSSEEmitsEvents(t)
TestSPAServedForUnknownRoutes(t)
```

---

### Módulo 14 — `internal/server/handlers/`

**`campaigns.go`:**
```go
// POST /api/v1/campaigns
// Body: {"inject_id":"psh-encodedcmd","target_host":"canary-01","mode":"execute","dry_run":false}
// Response: {"campaign_id":"uuid","status":"planned","approval_required":false}
// Se blast_radius requer aprovação: 202 Accepted + approval_id

// GET /api/v1/campaigns
// Response: {"items":[...], "total": N, "limit": 20, "offset": 0}

// GET /api/v1/campaigns/{id}
// Response: Campaign + Verdict + Gap + SigmaRule (se existirem)

// DELETE /api/v1/campaigns/{id}
// Aborta se status=running

// GET /api/v1/campaigns/{id}/stream
// SSE stream — delega para sse.Broker
```

**`approvals.go`:**
```go
// GET /api/v1/approvals
// POST /api/v1/approvals/{id}/approve — role: reviewer|admin
// POST /api/v1/approvals/{id}/reject  — role: reviewer|admin
```

**`sigma.go`:**
```go
// GET /api/v1/sigma?status=draft|pending_review|approved|promoted|rejected
// GET /api/v1/sigma/{id}
// POST /api/v1/sigma/{id}/promote  body: {"pr_url":"..."}  — role: admin
// POST /api/v1/sigma/{id}/reject   body: {"reason":"..."}  — role: reviewer|admin
```

**`scoreboard.go`, `catalog.go`, `auditlog.go`, `settings.go`:** implementações diretas dos
respectivos packages internos, sem lógica adicional.

---

## 9. Frontend (Next.js) — Módulo 15

### Páginas e componentes principais

#### `app/(auth)/login/page.tsx`
- Form `{username, password}` → `POST /api/v1/auth/login`
- Armazena JWT no Zustand store + cookie httpOnly via resposta
- Redireciona para `/dashboard`

#### `app/(main)/layout.tsx`
- Sidebar com links: Dashboard, Campaigns, Techniques, Gaps, Sigma Rules, Approvals, Audit, Settings
- Topbar com username + logout
- Badge de contagem em Approvals (pending)

#### `app/(main)/dashboard/page.tsx`
```tsx
// Cards de métricas (TanStack Query, /api/v1/scoreboard):
// - Taxa de detecção (gauge)
// - MTTD P50 / P95 (números)
// - Total de campanhas na semana
// - Gaps abertos por tipo (donut chart via Recharts)

// Gráfico de tendência (linha): detection_rate ao longo de 30 dias
// Tabela: últimas 10 campanhas com status e verdict
```

#### `app/(main)/campaigns/page.tsx`
```tsx
// Tabela com filtros: status, technique_id, data
// Coluna "Actions": ver detalhe, abortar
// Botão "New Campaign" → /campaigns/new
```

#### `app/(main)/campaigns/new/page.tsx`
```tsx
// Form:
// - Select de inject (dropdown filtrado por tática/técnica)
// - Select de target host (lista de canary_hosts do config)
// - Mode: execute | measure
// - Dry run: checkbox
// Validação client-side: host deve estar na lista de canário
// POST /api/v1/campaigns → redirect para /campaigns/{id}
```

#### `app/(main)/campaigns/[id]/page.tsx`
```tsx
// Detalhe da campanha com live status via SSE:
// useSSE('/api/v1/campaigns/{id}/stream') → atualiza estado local

// Timeline visual:
// planned → running → [detected|miss|partial|inconclusive] → [gap → sigma draft]

// Se detected: badge verde + MTTD em segundos
// Se miss/partial: badge vermelho + GapType + card da Sigma gerada
// Se inconclusive: badge cinza + nota "telemetry gap"

// Painel lateral: eventos raw do SIEM encontrados (JSON tree)
```

#### `app/(main)/techniques/page.tsx`
```tsx
// ATT&CK Matrix: grid de táticas x técnicas
// Cada célula colorida por:
//   - verde escuro: detected nas últimas N campanhas
//   - amarelo: partial
//   - vermelho: miss
//   - cinza: não testado
// Hover: tooltip com última campanha + MTTD
// Click: filtra campanhas por técnica
```
*(componente `attack-matrix.tsx` — usar CSS Grid, sem lib externa)*

#### `app/(main)/gaps/page.tsx`
```tsx
// Tabela de gaps com filtros: gap_type, technique_id, resolved
// Breakdown visual (bar chart): telemetry_gap | rule_gap | rule_silent | tuning_gap
// Click no gap → detalhe da campanha relacionada
```

#### `app/(main)/sigma/page.tsx` e `[id]/page.tsx`
```tsx
// Lista de regras Sigma com status badge
// Detalhe: YAML com syntax highlight (componente sigma-viewer.tsx)
// Ações: Promote (abre modal para inserir PR URL) | Reject
// Status flow: draft → pending_review → approved → promoted
```

#### `app/(main)/approvals/page.tsx`
```tsx
// Lista de aprovações pendentes com countdown de expiração
// Card por aprovação: entidade, quem pediu, quando expira
// Botões: Approve | Reject (abre modal para reason)
// Atualização em polling (TanStack Query refetch every 30s)
```

#### `app/(main)/audit/page.tsx`
```tsx
// Tabela do audit log com filtros entity_type + entity_id
// Botão "Verify Chain" → POST /api/v1/audit/verify
// Resultado: banner verde "Chain valid (N entries)" ou vermelho "Broken at seq X"
```

#### `app/(main)/settings/page.tsx`
```tsx
// Tabs: Connections | Scope | Users
// Connections: form com base URLs do OpenAEV e FortiSIEM (sem expor senhas)
// Botão "Test Connection" → GET /api/v1/settings/healthcheck
// Scope: lista de canary_hosts + canary_users (editável por admin)
// Users: lista de operadores, criar/remover (admin only)
```

### `lib/api.ts`
```typescript
const API_BASE = '/api/v1'

async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const token = useAuthStore.getState().token
  const res = await fetch(API_BASE + path, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options?.headers,
    },
  })
  if (!res.ok) throw new APIError(res.status, await res.json())
  return res.json()
}

export const api = {
  campaigns: {
    list: (params?) => apiFetch('/campaigns' + toQueryString(params)),
    create: (body) => apiFetch('/campaigns', { method: 'POST', body: JSON.stringify(body) }),
    get: (id) => apiFetch(`/campaigns/${id}`),
    abort: (id) => apiFetch(`/campaigns/${id}`, { method: 'DELETE' }),
  },
  // ... demais recursos
}
```

### `lib/sse.ts`
```typescript
export function useSSE(url: string) {
  const [events, setEvents] = useState<SSEEvent[]>([])

  useEffect(() => {
    const es = new EventSource(url)
    es.addEventListener('status', (e) => setEvents(prev => [...prev, {type:'status', data: JSON.parse(e.data)}]))
    es.addEventListener('gap',    (e) => setEvents(prev => [...prev, {type:'gap',    data: JSON.parse(e.data)}]))
    es.addEventListener('sigma',  (e) => setEvents(prev => [...prev, {type:'sigma',  data: JSON.parse(e.data)}]))
    es.addEventListener('done',   () => es.close())
    es.onerror = () => es.close()
    return () => es.close()
  }, [url])

  return events
}
```

### `next.config.mjs`
```js
const nextConfig = {
  output: 'export',   // gera web/out/ estático — embutido no binário Go
  trailingSlash: true,
  images: { unoptimized: true },
}
export default nextConfig
```

---

## 10. `Makefile`

```makefile
.PHONY: build build-web test lint dev

build-web:
	cd web && npm ci && npm run build

build: build-web
	go build -o bin/cyclops ./cmd/cyclops

test-go:
	go test ./... -v -count=1

test-web:
	cd web && npm run test:reducers && npm run test:i18n

test: test-go test-web

lint-go:
	golangci-lint run ./...

lint-web:
	cd web && npm run check

lint: lint-go lint-web

dev-web:
	cd web && npm run dev  # Next.js dev server em :3000

dev-api:
	CYCLOPS_DEV_PROXY_FRONTEND=http://localhost:3000 go run ./cmd/cyclops
	# No modo dev, o Go faz proxy de /* para o Next.js dev server
	# Em produção, serve o embed.FS

migrate-up:
	go run ./cmd/cyclops migrate up

docker-up:
	docker compose up -d

docker-build:
	docker build -t cyclops:dev .
```

---

## 11. `Dockerfile` (multi-stage)

```dockerfile
# Stage 1: build frontend
FROM node:22-alpine AS web-builder
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci
COPY web/ .
RUN npm run build

# Stage 2: build backend
FROM golang:1.22-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /app/web/out ./web/out
RUN CGO_ENABLED=0 GOOS=linux go build -o cyclops ./cmd/cyclops

# Stage 3: runtime
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=go-builder /app/cyclops .
COPY catalog/ ./catalog/
COPY templates/ ./templates/
EXPOSE 8080
ENTRYPOINT ["./cyclops", "serve"]
```

---

## 12. `docker-compose.yml`

```yaml
services:
  postgres:
    image: postgres:15-alpine
    environment:
      POSTGRES_DB: cyclops
      POSTGRES_USER: cyclops
      POSTGRES_PASSWORD: dev-password
    ports:
      - "5432:5432"
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U cyclops"]
      interval: 5s
      timeout: 5s
      retries: 5

  cyclops:
    build: .
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "8080:8080"
    environment:
      CYCLOPS_DB_URL: postgresql://cyclops:dev-password@postgres:5432/cyclops
      CYCLOPS_OPENAEV_BASE_URL: http://openaev-mock:9000
      CYCLOPS_OPENAEV_API_KEY: dev-key
      CYCLOPS_FORTISIEM_BASE_URL: http://siem-mock:9001
      CYCLOPS_FORTISIEM_USERNAME: cyclops_ro
      CYCLOPS_FORTISIEM_PASSWORD: dev-password
      CYCLOPS_CANARY_HOSTS: canary-01,canary-02
      CYCLOPS_CANARY_USERS: synthetic-01
      CYCLOPS_SECRET_BACKEND: env
      CYCLOPS_SERVER_JWT_SECRET: dev-jwt-secret-change-in-prod
      CYCLOPS_AUTH_INITIAL_ADMIN_USER: admin
      CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD: change-me

volumes:
  pgdata:
```

---

## 13. Ordem de Entrega (um módulo por resposta)

| # | O que entregar | Pré-requisitos | Testável offline? |
|---|---------------|----------------|-------------------|
| 1 | `internal/config` + `internal/auditlog` | — | sim |
| 2 | `internal/catalog` + `catalog/injects.yaml` | config | sim |
| 3 | `internal/storage` + migration 000001 | config | sim (testcontainers) |
| 4 | `internal/openaev` | config, storage | sim (httptest) |
| 5 | `internal/siem` | config | sim (httptest) |
| 6 | `internal/correlator` | siem, catalog, storage, auditlog | sim |
| 7 | `internal/gapanalyzer` | correlator, siem, catalog | sim |
| 8 | `internal/sigmawriter` + templates | gapanalyzer, storage, auditlog | sim |
| 9 | `internal/planner` | catalog, storage | sim |
| 10 | `internal/scoreboard` | storage | sim |
| 11 | `internal/approval` | storage, auditlog | sim |
| 12 | `internal/orchestrator` | todos acima + SSE broker | sim (mocks) |
| 13 | `internal/server` (server, auth, sse, routes, webui_assets) | todos acima | sim |
| 14 | Handlers REST (`internal/server/handlers/`) | server | sim (httptest) |
| 15 | Frontend Next.js (`web/`) — estrutura + pages + lib | — (dev independente) | sim (npm test) |

> **Regra de ouro para mocks:** Todo package que depende de um client externo (openaev, siem)
> recebe uma **interface Go** em vez da struct concreta. Isso garante que testes usem fakes.

---

## 14. Pontos em Aberto

> Marcar como `// TODO(clarify):` no código. Não bloquear — usar suposição documentada.

1. **OpenAEV API:** Existe OpenAPI/Swagger? Auth: Bearer token, mTLS ou OIDC? Suporta `dry_run` nativo?
2. **FortiSIEM:** REST API v2 (`/phoenix/rest/query/eventQuery`) ou exportação para lake? Latência típica evento → consultável?
3. **Catálogo de injects:** Os injects no OpenAEV já têm metadados de detection expectations?
4. **Inventário de regras:** Existe repo Git de Sigma? FortiSIEM expõe regras nativas via API?
5. **Frota canário:** Já existe (nome, OU do AD, tag no EDR)?
6. **Política de aprovação:** Por campanha, por técnica ou janelão semanal? Qual role?
7. **Destino do Sigma promovido:** PR em repo Git + CI `sigma convert`, ou FortiSIEM ingere Sigma nativo?
8. **Alertas suprimidos (FortiSIEM):** A API expõe alertas suprimidos por tuning? Para detectar `tuning_gap`.

---

## 15. Checklist por entrega

**Backend:**
- [ ] Todos os testes obrigatórios passando (`go test ./internal/<modulo>/... -v`)
- [ ] Cobertura ≥ 80% (`go test -cover`)
- [ ] Nenhum teste toca rede real
- [ ] `// TODO(clarify):` para toda suposição sobre APIs externas
- [ ] Tipos explícitos em todas as assinaturas públicas
- [ ] `godoc` em cada tipo e função exportados
- [ ] Nenhum segredo hardcoded
- [ ] Erros com contexto: `fmt.Errorf("package.Func: %w", err)`
- [ ] Logging com `slog.InfoContext` / `slog.ErrorContext`
- [ ] Interfaces para todos os clientes externos

**Frontend:**
- [ ] `npm run check` passa sem erros (Biome)
- [ ] `npm run test:*` relevantes passando
- [ ] `npm run build` gera `web/out/` sem erros
- [ ] Nenhuma chamada hardcoded para host externo (tudo via `/api/v1`)
- [ ] Componentes tipados (sem `any` desnecessário)
- [ ] Dark mode via `next-themes` (igual ARTEx)
