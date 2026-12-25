# CyclOps

**Validação contínua de cobertura de detecção para Purple Team e SOC.**

CyclOps é uma plataforma defensiva de *detection engineering* em Go + Next.js, inspirada na arquitetura do ARTEx. Ele executa simulações pré-aprovadas no OpenAEV (ThreatOps) em hosts canário autorizados, consulta o FortiSIEM para verificar se a telemetria esperada foi observada e transforma os resultados em lacunas de detecção e regras Sigma candidatas para revisão humana.

O ciclo é:

```text
simular → observar → medir → melhorar detecção
```

O CyclOps **não** cria payloads, exploits ou comandos: o planner apenas escolhe entre injects já aprovados no catálogo. Escopo, aprovação humana, orçamento e *claim* atômico são aplicados em código, nunca apenas no prompt.

---

## Funcionalidades

- **Campanhas e aprovações:** submissão de injects aprovados, campanhas em dry-run/measure/execute, SSE de progresso em tempo real e gate de aprovação humana por blast radius.
- **Cobertura ATT&CK:** fronteira por `host × técnica × fonte de dados`, com validade/expiração, cooldown de reteste e matriz na UI.
- **Missões autônomas:** objetivo + orçamento duro, planner heurístico determinístico ou LLM OpenAI-compatible, fila de intents e workers concorrentes com `FOR UPDATE SKIP LOCKED`.
- **Orçamento e uso de LLM:** limites de passos, tempo, chamadas, repetições, falhas, tokens e custo; failover de perfis, cota diária e registro em `llm_usage`.
- **Análise de lacunas e Sigma:** correlação por host/janela ou marcador do implant, classificação de lacunas e geração de Sigma candidata a partir de templates.
- **Revisão e promoção:** regras Sigma passam por revisão humana; a promoção registra a URL do PR e nunca implanta a regra automaticamente.
- **Reteste:** após a promoção de uma regra, o mesmo inject é remedido para classificar `fixed`, `still_gap` ou `inconclusive`.
- **Aprendizado entre missões:** lições determinísticas e auditáveis por host/técnica/inject, sem enviar texto bruto do SIEM ao LLM.
- **Operação do SOC:** governador de ruído com janelas e limite por hora, notificações Slack/Teams/Mattermost/webhook genérico, relatório Markdown e export STIX 2.1.
- **Segurança operacional:** RBAC (`operator`, `reviewer`, `admin`), trilha de auditoria encadeada por hash, troca de senha, rotação de segredo JWT, segredos via arquivo (`*_FILE`), SBOM CycloneDX e healthchecks.

---

## Segurança e limites

Estas regras são invariantes do sistema:

1. O LLM só escolhe um `inject_id` presente na lista de candidatos calculada pelo código; nunca escreve comandos, payloads ou scripts.
2. Somente injects do catálogo aprovado podem ser executados.
3. `blast_radius=high` nunca roda de forma autônoma.
4. O host alvo precisa estar na allow-list de canários; escopo vazio é rejeitado no boot.
5. Blast radius médio/alto em execução real passa pelo gate de aprovação humana (configurável para exigir aprovação também em `low`).
6. Orçamentos são duros e não podem ser aumentados pela missão acima dos limites do código.
7. Dados vindos do SIEM, OpenAEV, histórico e lições são tratados como não confiáveis no prompt.
8. Toda ação relevante é auditada; chaves e segredos não são gravados em logs nem devolvidos pela API.
9. Regras Sigma nunca são aplicadas automaticamente em produção; o operador registra manualmente o PR.
10. Hosts/execuções sem escopo, aprovação ou orçamento são recusados com falha fechada.

---

## Arquitetura e stack

| Camada | Tecnologia |
|---|---|
| Backend | Go 1.26, `chi`, `pgx/v5`, `golang-migrate`, `viper`, `resty` |
| Autenticação | JWT HS256, bcrypt, cookie `HttpOnly` e Bearer opcional |
| Banco | PostgreSQL 15 com migrações embutidas no binário |
| Frontend | Next.js 15 (export estático), React 19, Tailwind CSS, TanStack Query, Zustand, Recharts |
| Execução | OpenAEV / ThreatOps via API |
| Observação | FortiSIEM via API REST |
| LLM | Qualquer endpoint OpenAI-compatible (`/chat/completions` + function tool forçada) |
| Empacotamento | Binário Go único com a UI embutida via `embed.FS`; Docker multi-stage |

Fluxo resumido:

```text
Planner (heurístico ou LLM)
        │ escolhe inject aprovado + orçamento
        ▼
Agente / Manager ──► fila de intents ──► workers
        │                                   │
        │                                   ▼
        │                         Orquestrador + aprovação
        │                                   │
        │                                   ▼
        │                              OpenAEV (simulação)
        │                                   │
        │                                   ▼
        │                              FortiSIEM (eventos)
        │                                   │
        ▼                                   ▼
Lacunas / Sigma ◄── veredito ◄── Correlator + Expectation Collector
        │
        ▼
Reteste após promoção / lições / cobertura ATT&CK / STIX
```

### Estrutura do repositório

```text
cmd/cyclops/           binário principal e wiring
cmd/sbom/              gerador de SBOM CycloneDX
internal/agent/        missões, planner, workers, orçamento, LLM
internal/approval/     gate de aprovação humana
internal/auditlog/     trilha de auditoria encadeada
internal/catalog/      catálogo de injects aprovados
internal/config/       configuração e validação
internal/correlator/   consulta ao SIEM e veredito
internal/coverage/     fronteira de cobertura e export STIX
internal/expectations/ collector de expectations no OpenAEV
internal/gapanalyzer/  classificação de lacunas
internal/governor/     governador de ruído/janelas do SOC
internal/notify/       notificações e webhook
internal/openaev/      cliente OpenAEV
internal/orchestrator/ execução de campanhas
internal/planner/      sugestões e fila de planejamento
internal/retest/       loop de reteste
internal/scoreboard/   métricas e scoreboard
internal/server/       HTTP, auth, SSE, SPA embutida, handlers
internal/siem/         cliente FortiSIEM
internal/sigmawriter/  geração de regras Sigma
internal/storage/      PostgreSQL, queries e migrações
catalog/injects.yaml   catálogo inicial de injects
templates/sigma/       templates de regras Sigma
web/                   frontend Next.js
docs/FUSION_PLAN.md    plano de fusão ARTEx/OpenAEV e status das fases
CYCLOPS_PLAN.md        especificação original
```

---

## Requisitos

- **Docker Compose:** Docker + Docker Compose (caminho mais simples).
- **Execução local:** Go 1.26+, Node.js 22+, PostgreSQL 15+.
- **Integrações reais:** instância OpenAEV/ThreatOps com API key e instância FortiSIEM com credenciais de consulta.
- **LLM (opcional):** endpoint OpenAI-compatible e API key; sem LLM o CyclOps usa o planner heurístico determinístico.

---

## Configuração

Copie o modelo e preencha os valores:

```bash
cp .env.example .env
```

Principais variáveis:

| Variável | Obrigatória | Descrição |
|---|---|---|
| `POSTGRES_PASSWORD` | Compose | Senha do PostgreSQL no `docker-compose.yml` |
| `CYCLOPS_DB_URL` | Sim (fora do Compose) | URL PostgreSQL, ex. `postgres://user:pass@host:5432/cyclops?sslmode=disable` |
| `CYCLOPS_SERVER_JWT_SECRET` | Sim | Segredo JWT com no mínimo 32 bytes (`openssl rand -hex 32`) |
| `CYCLOPS_AUTH_INITIAL_ADMIN_USER` | Primeiro boot | Usuário admin inicial (padrão `admin`) |
| `CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD` | Primeiro boot | Senha inicial com no mínimo 12 caracteres |
| `CYCLOPS_OPENAEV_BASE_URL` | Sim | URL base do OpenAEV |
| `CYCLOPS_OPENAEV_API_KEY` | Sim | API key do OpenAEV |
| `CYCLOPS_FORTISIEM_BASE_URL` | Sim | URL base do FortiSIEM |
| `CYCLOPS_FORTISIEM_USERNAME` | Sim | Usuário do FortiSIEM |
| `CYCLOPS_FORTISIEM_PASSWORD` | Sim | Senha do FortiSIEM |
| `CYCLOPS_CANARY_HOSTS` | Sim | Hosts canário autorizados, separados por vírgula |
| `CYCLOPS_CANARY_USERS` | Não | Usuários sintéticos permitidos nos injects |

Opções relevantes:

- **Cobertura:** `CYCLOPS_COVERAGE_TTL_HOURS` (padrão 720), `CYCLOPS_COVERAGE_RETEST_HOURS` (padrão 24).
- **Reteste:** `CYCLOPS_RETEST_ENABLED`, `CYCLOPS_RETEST_DELAY_HOURS`, `CYCLOPS_RETEST_AGAIN_HOURS`, `CYCLOPS_RETEST_MAX_BLAST`.
- **Governador:** `CYCLOPS_GOVERNOR_MAX_PER_HOUR`, `CYCLOPS_GOVERNOR_MAX_PER_HOST_PER_HOUR`, `CYCLOPS_GOVERNOR_WINDOWS`, `CYCLOPS_GOVERNOR_TZ`.
- **Aprovação:** `CYCLOPS_APPROVAL_REQUIRE_FOR=low,medium` (por padrão `medium,high`).
- **Workers:** `CYCLOPS_AGENT_WORKERS`, `CYCLOPS_AGENT_MAX_MISSIONS`.
- **Notificações:** `CYCLOPS_NOTIFY_WEBHOOK_URL` (HTTPS, tratado como segredo), `CYCLOPS_NOTIFY_FORMAT=slack|teams|generic`.
- **Porta e sessão:** `CYCLOPS_SERVER_PORT`, `CYCLOPS_SERVER_SESSION_TTL_HOURS`, `CYCLOPS_COOKIE_SECURE=true` atrás de TLS.
- **Rotação JWT:** `CYCLOPS_SERVER_JWT_SECRET_PREVIOUS` mantém sessões antigas válidas durante a transição.
- **OpenAEV collector:** `CYCLOPS_OPENAEV_COLLECTOR_ID`, `CYCLOPS_OPENAEV_COLLECTOR_ANSWERS` (padrão `LOGGING`), `CYCLOPS_OPENAEV_TENANT_ID`.
- **Marcador de implant:** `CYCLOPS_MARKER_REQUIRED_EVENT_IDS=1,4688` quando o FortiSIEM traz processo-pai.
- **Caminhos:** `CYCLOPS_CATALOG_PATH`, `CYCLOPS_TEMPLATES_DIR`.

Segredos podem vir de arquivo em vez do ambiente usando `<VAR>_FILE` (por exemplo, `CYCLOPS_LLM_API_KEY_FILE=/run/secrets/llm`). Arquivo ausente ou vazio impede o boot.

> O `docker-compose.yml` deste repositório passa apenas as variáveis obrigatórias do serviço `cyclops`. Para habilitar LLM, notificações, governador ou outras opções via Compose, acrescente as variáveis ao bloco `environment` do serviço ou use um override do Compose.

### LLM OpenAI-compatible

Sem perfil LLM configurado, o planner heurístico é usado. Para usar LLM, o padrão é:

- **Base URL:** `https://opencode.ai/inference/openai/v1`
- **Modelo:** `deepseek-v4.1-flash-free` — nome de catálogo `opencode/deepseek-v4.1-flash-free`

Exemplo com variáveis legadas:

```bash
CYCLOPS_LLM_API_KEY=oc_sk_...
CYCLOPS_LLM_MODEL=deepseek-v4.1-flash-free
CYCLOPS_LLM_BASE_URL=https://opencode.ai/inference/openai/v1
```

Ou uma cadeia de failover com `CYCLOPS_LLM_PROFILES` (array JSON) contendo `name`, `api_key` ou `api_key_file`, `model`, `base_url`, `timeout_seconds` e custos opcionais por milhão de tokens.

> **Limitação do gateway OpenCode:** segundo a documentação da OpenCode, modelos free-tier só são chamáveis de dentro do próprio OpenCode; clientes externos precisam de um modelo pago/Go e API key `oc_sk_...`. O CyclOps aceita qualquer endpoint OpenAI-compatible, então é possível apontar `base_url` para um proxy local ou gateway pago que sirva o modelo desejado. O uso real contra o gateway OpenCode não foi validado neste repositório.

`CYCLOPS_LLM_DAILY_TOKEN_QUOTA` limita tokens por dia UTC somando todas as missões. Custos só são estimados quando o preço por milhão de tokens é configurado no perfil; caso contrário, o uso é contabilizado apenas em tokens.

---

## Como rodar

### Docker Compose

1. Preencha o `.env` com os segredos e integrações.
2. Suba os serviços:

```bash
make docker-up
# ou: docker compose up -d --build
```

3. Acesse `http://127.0.0.1:8080` e faça login com o admin inicial.
4. Verifique a saúde em `GET /healthz`.

As migrações são aplicadas automaticamente no boot. O admin inicial só é criado quando o banco ainda não possui usuários.

### Binário local

Requisitos: PostgreSQL acessível, Go 1.26+ e Node.js 22+.

```bash
# compila a UI estática e embute no binário
make build

# exporte as variáveis de ambiente no seu shell/deploy e rode a partir da raiz
./bin/cyclops
```

Também é possível usar um arquivo YAML/JSON/TOML com `-config caminho.yaml` (ou `CYCLOPS_CONFIG`). Variáveis de ambiente têm precedência sobre o arquivo. Por padrão o binário procura `catalog/injects.yaml` e `templates/sigma/` relativos ao diretório atual.

O binário não carrega `.env` automaticamente; o `.env` é usado pelo Docker Compose. Em execução local, exporte as variáveis pelo shell ou pelo gerenciador de segredos.

---

## API e uso rápido

Todas as rotas de negócio ficam em `/api/v1` e exigem autenticação, exceto o login. O login aceita cookie de sessão ou `Authorization: Bearer <token>`.

```bash
# login (guarda cookie)
curl -sS -c /tmp/cyclops.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"SUA_SENHA"}' \
  http://127.0.0.1:8080/api/v1/auth/login

# consulta o usuário autenticado
curl -sS -b /tmp/cyclops.cookies http://127.0.0.1:8080/api/v1/auth/me

# inicia uma missão em dry-run
curl -sS -b /tmp/cyclops.cookies \
  -H 'Content-Type: application/json' \
  -d '{
    "goal": "validar deteccao de execucao PowerShell no canario",
    "target_host": "canary-01",
    "mode": "measure",
    "dry_run": true,
    "budget": {
      "max_steps": 3,
      "max_planner_calls": 6,
      "max_tokens": 100000,
      "max_blast_radius": "low"
    }
  }' \
  http://127.0.0.1:8080/api/v1/missions
```

Grupos principais de endpoints:

| Área | Rotas |
|---|---|
| Autenticação | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/password` |
| Campanhas | `GET/POST /campaigns`, `GET/DELETE /campaigns/{id}`, `GET /campaigns/{id}/stream` |
| Missões | `GET/POST /missions`, `GET/DELETE /missions/{id}`, `GET /missions/{id}/graph` |
| Aprovações | `GET /approvals`, `POST /approvals/{id}/approve`, `POST /approvals/{id}/reject` |
| Catálogo | `GET /catalog`, `GET /catalog/{id}`, `GET /catalog/contracts`, `POST /catalog`, `POST /catalog/{id}/approve|revoke`, `DELETE /catalog/{id}` |
| Cobertura | `GET /coverage`, `GET /coverage/export` (STIX 2.1) |
| Retestes | `GET /retests`, `POST /retests/{id}/start` |
| Sigma | `GET /sigma`, `GET /sigma/{id}`, `POST /sigma/{id}/approve|reject|promote` |
| Planejamento | `GET /plan`, `GET /plan/gaps`, `POST /plan/enqueue` |
| LLM e lições | `GET /llm/usage`, `GET /lessons` |
| Observabilidade | `GET /scoreboard`, `/scoreboard/tactics`, `/scoreboard/trend`, `GET /report`, `GET /audit`, `POST /audit/verify`, `GET /scope`, `GET /settings`, `GET /settings/healthcheck` |

Regras de papel:

- `operator`: cria campanhas/missões e injects, opera retestes.
- `reviewer`: aprova/nega campanhas, revisa e promove regras Sigma, cria/revoga injects.
- `admin`: acesso administrativo; configurações são somente leitura pela API/UI (alterações exigem mudança de deploy e restart).

---

## Testes e qualidade

```bash
make test          # testes Go + typecheck/testes do frontend
make test-go       # go test ./... -count=1
make test-web      # npm typecheck, reducers, i18n
make lint-go       # go vet ./...
make test-load     # smoke test concorrente dos handlers HTTP
make sbom          # gera bin/sbom.cdx.json (CycloneDX 1.5)
```

Testes de integração de armazenamento usam PostgreSQL real e apagam o schema `public`. Use um banco descartável cujo nome contenha `test` e rode os pacotes sem paralelismo:

```bash
CYCLOPS_TEST_DB_URL='postgres://postgres@127.0.0.1:5432/cyclops_test?sslmode=disable' \
  go test -p 1 ./...
```

Cobertura de validação atual:

- Testado com fakes HTTP, PostgreSQL real local, testes de corrida e testes de armazenamento/concorrência.
- **Não testado contra instâncias reais de OpenAEV, FortiSIEM ou chave paga de LLM.** Os clientes e formatos foram exercitados com servidores falsos; valide em HML antes de produção.

---

## Documentação

- [`CYCLOPS_PLAN.md`](CYCLOPS_PLAN.md) — especificação e contrato original.
- [`docs/FUSION_PLAN.md`](docs/FUSION_PLAN.md) — arquitetura da fusão ARTEx/OpenAEV e status das fases implementadas.
- [`.env.example`](.env.example) — todas as variáveis de ambiente documentadas.

Licença ainda não declarada neste repositório.
