# CyclOps = cérebro do ARTEX + mãos do OpenAEV (análise e plano)

> Documento de planejamento. Baseado na leitura dos repositórios públicos **BaaRai/ARTEX** e
> **OpenAEV-Platform/openaev** (clones rasos, só leitura, nada foi executado) e no estado atual do CyclOps.
> Onde algo é inferência minha e não está escrito nos repositórios, está marcado como **(inferência)**.

## 1. Resumo em 30 segundos

| | O que é | Papel na fusão |
|---|---|---|
| **ARTEX** | Plataforma **autônoma** de pentest guiada por LLM (Go + Next.js + PostgreSQL). Planner decompõe objetivo em *intents*, workers executam, tudo vira **dois grafos** (ativos e exploração) com **evidência**, sob escopo, aprovação humana e **orçamento**. | **Cérebro**: como decidir o que testar a seguir, como lembrar, como provar, como parar. |
| **OpenAEV** | Plataforma (Java/Spring + React) de **validação adversarial / BAS**: cenários, injects, contratos de injector, agentes/implants, **collectors** que respondem *expectations* (prevenção / detecção / logging), findings, attack path. Apache-2.0 (CE) + Enterprise Edition. | **Mãos e juiz**: executa simulações aprovadas com segurança e define o que é "detectado". |
| **CyclOps (hoje)** | Orquestrador defensivo: catálogo aprovado → campanha → ThreatOps (OpenAEV) → FortiSIEM → veredito → lacuna → Sigma; agente de missões com orçamento; grafo de evidência. | **A junção**: o cérebro do ARTEX, **com objetivo defensivo** (cobertura de detecção), usando o OpenAEV como executor e o FortiSIEM como fonte de verdade. |

**Tese:** ARTEX pergunta *"consigo invadir?"*; OpenAEV pergunta *"o que meus controles deixaram passar?"*;
CyclOps deve perguntar **"onde minha detecção é cega, e o que mudo para fechar essa cegueira?"** — com o
loop autônomo e as provas do ARTEX, executando só o que o OpenAEV já traz vetado.

## 2. Alertas que mudam o plano (leia primeiro)

1. **Licenças.** O ARTEX é **AGPL-3.0**: *não copiar código dele* para o CyclOps (o repositório é público e
   sem licença declarada); só ideias/padrões, reimplementados. O OpenAEV CE é Apache-2.0, mas o diretório
   `…/ee/` e as features "Enterprise Edition" têm licença própria: **não copiar**; usar só via API.
   → Ação: decidir a licença do CyclOps e registrar a regra "reimplementar, nunca colar".
2. **O ARTEX é uma ferramenta ofensiva** (workers rodam bash, proxy MITM, scanners). O CyclOps **não deve herdar
   essa parte**: nada de execução de comandos próprios, nada de exploit. Só decide *qual* contrato vetado
   do OpenAEV rodar. Isso é o que mantém o projeto dentro da autorização do CISO.
3. **Não reconstruir o OpenAEV.** Ele tem agentes/implants, executores (CrowdStrike, SentinelOne, Caldera…),
   Elasticsearch/OpenSearch, multi-tenant, RBAC e milhares de payloads. Reescrever isso é um projeto de anos e
   pioraria a segurança. Recomendação: **integrar por API** (como já fazemos) e ter só um *executor falso*
   para desenvolvimento/testes.

## 3. O que cada projeto tem de relevante

### 3.1 ARTEX (padrões a **adaptar**, não copiar)

| Padrão | Como funciona no ARTEX | Valor para o CyclOps |
|---|---|---|
| **Dois grafos + âncoras** | *Asset graph* (global: domínio/IP/serviço/endpoint, deduplicado por programa) e *exploration graph* por tarefa (`goal/intent/fact/finding/hint`), ligados por `exploration_anchors`. | Asset graph = **hosts × técnicas ATT&CK × fontes de dados**; exploration graph = missão (já temos uma versão simples). |
| **Planner orientado a eventos** | Qualquer mudança no grafo acorda o planner (debounce); ele despacha 0..N intents; a maioria dos despertares despacha 0 ("sem direção nova = acabou"). | Trocar o laço sequencial atual por um **motor de eventos** com várias missões/hosts e intents concorrentes. |
| **Intents e workers** | Worker reivindica **um** intent, executa, escreve fatos/achados e **para**. Admissão e deduplicação de intents (`intent_admission`, `duplicate_intent`). | Cada intent = "testar técnica X no host Y"; dedup evita repetir teste igual. |
| **Coverage frontier / ledger** | Modo "coverage": células abertas do espaço de testes, top-N "não cobertas" injetadas no prompt do planner. | **Peça central que nos falta**: a *fronteira de cobertura ATT&CK × host × fonte de dados*. O agente deixa de "escolher por palavra-chave" e passa a **fechar células**. |
| **Orçamento hierárquico** | Tokens e turnos por tarefa → intent → rodada do planner; reserva de *wrap-up*; round final forçado. | Hoje temos passos/tempo/chamadas. Falta **tokens/custo**, orçamento por intent e *wrap-up* (resumo final). |
| **Evidência** | Achado ligado a requisição/resposta capturada; retestes. | Veredito ligado à **query ao SIEM + cabeçalhos de evento + marcador do implant** (parcialmente feito). |
| **Retester** | Agente dedicado reexecuta o achado e grava `reproduced/fixed/inconclusive` com controle negativo. | **Fechar o ciclo**: após a regra Sigma ir para produção, reexecutar o inject e marcar a lacuna como `fixed`. |
| **Lições / "dreamer"** | Consolida memória entre tarefas, com fontes rastreáveis, sem poder de executar. | Aprender entre missões ("este host não envia 4104", "esta técnica sempre vira rule_gap"). |
| **Fronteira de dados não confiáveis** | Envelopes `untrusted_boundary`/`data_envelope` em tudo que vem de fora. | Já fazemos o essencial (planner só vê vereditos calculados por nós); formalizar. |
| **Escopo, egress, ruído** | Escopo deny-by-default, `noise_profile` (governador de ruído), allowlists. | Nosso escopo canário + um **governador de ruído para o SOC** (limite de testes/hora, janelas de manutenção, aviso ao SOC). |
| **Perfis de LLM e failover** | `llmpool`, `llmpolicy`, cadeia de perfis, rotação. | Cadeia de perfis (Anthropic principal + local), cotas e custo por missão. |
| **Humano no laço** | Chat com o agente, aprovações, *chat bridges*, notificações. | Aprovar/negar por Teams/Slack; chat para "por que escolheu isso?". |

### 3.2 OpenAEV (conceitos a **usar via API**)

| Conceito | O que é | Uso no CyclOps |
|---|---|---|
| **Inject + Injector Contract** | Unidade executável, definida por contrato (campos, plataformas, payload). | O catálogo do CyclOps só **aponta** para contratos (já é assim). |
| **Atomic testing / Scenario / Simulation (Exercise)** | Teste unitário ou cenário com várias injects e condições. | Missão do CyclOps ≈ **simulação encadeada** no OpenAEV (hoje criamos *atomic testings* soltos). |
| **Asset / Asset group / Endpoint / Agent** | Inventário e agentes. | Fonte do asset graph (plataforma, IPs, agente online/offline). |
| **Expectations** (Prevention, Detection, Logging, Manual…) com **expiração** | Cada inject espera um resultado; sem resposta no prazo, expira. | O veredito do CyclOps **é** uma expectation de detecção — hoje só guardamos no nosso banco. |
| **Collectors + signatures** | Processos que leem o produto de segurança e respondem `PUT /api/injects/expectations/{id}` (`is_success`, `metadata`). Assinaturas: `parent_process_name` = `oaev-implant-<inject_id>-agent-<agent_id>`, IPs de origem/destino, hostname. | **Grande oportunidade:** fazer um **collector FortiSIEM**. Correlacionar pelo *marcador do implant* (preciso) em vez de "host + janela de tempo" (aproximado), e devolver o resultado ao OpenAEV. |
| **Findings** | CVEs, credenciais, portas extraídas da saída. | Menos relevante (é ofensivo); útil só para contexto. |
| **Attack path / chaining** | Encadeia injects por saídas parseadas. | Referência para encadear testes pelo resultado (ex.: só testar movimento lateral se discovery for detectado/não). |
| **Dashboards, ATT&CK/ATLAS, OpenCTI coverage** | Painéis e *security coverage* de volta ao CTI. | Exportar cobertura de detecção como `security coverage`. |
| **Multi-tenant, marcações** | Isolamento de dados (e por isso o token vê ativos diferentes da sessão). | Explica o `DC01` invisível pelo token: é questão de **tenant/marcação**, não de bug nosso. |

## 4. Arquitetura-alvo

```mermaid
flowchart TB
  subgraph UI["CyclOps UI (Next.js)"]
    M[Missões] --- G[Grafo de evidência] --- C[Cobertura ATT&CK x host] --- A[Aprovações]
  end
  subgraph CORE["Cérebro (CyclOps, Go) — padrões ARTEX, objetivo defensivo"]
    P[Planner<br/>LLM ou heurístico]
    F[(Frontier de cobertura<br/>técnica x host x fonte)]
    I[Fila de intents<br/>admissão + dedup]
    B[Orçamento hierárquico<br/>passos, tokens, tempo, ruído]
    E[Motor de eventos]
    L[(Lições entre missões)]
    R[Retester]
    P <--> F
    E --> P --> I
    B -. limita .-> P & I
    R --> I
    L --> P
  end
  subgraph GATES["Invariantes de segurança (código, não prompt)"]
    S[Escopo canário]-->K[Catálogo aprovado, nunca high]-->H[Aprovação humana]-->Z[Claim atômico]
  end
  subgraph EXEC["Mãos (OpenAEV / ThreatOps)"]
    O[Atomic testing / simulação]
    AG[Agentes + implants]
    EX[Expectations]
  end
  subgraph OBS["Fonte de verdade da detecção"]
    SIEM[(FortiSIEM)]
    COL[Collector FortiSIEM<br/>marcador do implant]
  end
  I --> GATES --> O --> AG
  AG -. gera eventos .-> SIEM
  COL --> SIEM
  COL -->|responde expectation| EX
  EX --> F
  COL --> VER[Veredito + evidência]
  VER --> GAP[Lacuna] --> SIG[Sigma candidata] -->|humano revisa/PR| PROD[Regra em produção]
  PROD --> R
```

### Princípios (não negociáveis)
1. O LLM **só escolhe** entre opções calculadas pelo código; nunca escreve comando.
2. Escopo, catálogo aprovado, aprovação humana e *claim* atômico valem **para todo passo**, venha de onde vier.
3. Orçamento duro em código; nada de loop sem fim; humano aborta a qualquer momento.
4. Tudo auditado (hash encadeado, já existe) e todo veredito tem **evidência verificável**.
5. Saída do SIEM e do OpenAEV é **dado não confiável** no prompt.

## 5. Mapa: ARTEX ↔ OpenAEV ↔ CyclOps hoje ↔ CyclOps alvo

| Capacidade | ARTEX | OpenAEV | CyclOps hoje | CyclOps alvo |
|---|---|---|---|---|
| Decidir o próximo teste | planner LLM em eventos | roteiro humano | laço sequencial, heurístico/LLM | motor de eventos + frontier |
| Memória do que foi coberto | asset graph + ledger | resultados por simulação | histórico da missão | **frontier persistente** (técnica×host×fonte) |
| Execução | workers (bash/ferramentas) | agentes/implants | atomic testing via API | idem + simulações encadeadas |
| Juiz | evidência capturada | collectors (expectations) | correlator por host+janela | **collector FortiSIEM** por marcador + expectation |
| Provas | tráfego HAR | traces de expectation | query + cabeçalhos | + marcador, link p/ SIEM, hash |
| Parar | orçamento/wrap-up | expiração | passos/tempo/chamadas | + tokens, custo, ruído, wrap-up |
| Fechar o ciclo | retester | — | (manual) | **retester**: reexecuta e marca `fixed` |
| Aprender | dreamer | — | — | lições auditáveis |
| Aprovação | gate + chat | RBAC/grants | gate + UI | + Teams/Slack |

## 6. Roadmap proposto (cada fase termina com testes e algo demonstrável)

**Fase 0 — Alinhar (1–2 dias).** Decidir licença do CyclOps; congelar contrato de integração com o ThreatOps
(hoje: token, `/api/endpoints`, `/api/atomic-testings`); obter um token que enxergue os hosts-alvo;
confirmar com o SOC quais campos o FortiSIEM guarda (processo pai, linha de comando, `reptDevName`).

**Fase 1 — Frontier de cobertura (núcleo).**
- Tabelas: `assets` (espelho do OpenAEV), `coverage_cells(asset, technique, data_source, state, last_verdict, last_tested, next_due)`.
- Estados: `untested → tested_detected | tested_gap → fixed | stale`.
- O planner passa a receber **top-N células abertas**, não a lista inteira; o heurístico vira "fecha a célula mais valiosa".
- UI: matriz ATT&CK × host colorida por célula (evolui a tela de Técnicas).
- *Aceite:* uma missão em dry-run fecha células e a matriz muda; nenhum inject repetido sem motivo.

> **Status: implementada** (migração `000005`, pacote `internal/coverage`, `GET /api/v1/coverage`, tela `/coverage/`). Desvios do desenho acima:
> - `stale` não é gravado: é derivado de `next_due` na leitura (TTL padrão 30 dias, `CYCLOPS_COVERAGE_TTL_HOURS`).
> - Só células já medidas existem no banco; o universo de células vem do catálogo aprovado × plataforma do host. Mudar o catálogo não exige migração.
> - Uma lacuna só reabre após `CYCLOPS_COVERAGE_RETEST_HOURS` (padrão 24 h) e no máximo 3 tentativas: remedir um *miss* sem que nada tenha mudado não acrescenta informação. A Fase 5 vai reabrir por sinal (Sigma promovida).
> - **Dry-run não fecha célula** (não produz veredito). O aceite vale para `measure`/`execute`.
> - O veredito é por campanha, então vale para todas as fontes de dados do inject. A granularidade por fonte depende do collector da Fase 2.
> - O agente só é *estreitado e ordenado* pela frontier; escopo, catálogo aprovado, blast radius e orçamento continuam sendo calculados antes e nunca dependem dela.

**Fase 2 — Juiz preciso: collector FortiSIEM.**
- Correlacionar pelo **marcador do implant** (processo pai `oaev-implant-<inject>-agent-<agent>`) quando o SIEM tiver o campo; senão, fallback atual (host+janela).
- Registrar-se no OpenAEV como *collector* e responder as expectations (`is_success`, `metadata` com id do alerta), para o resultado também aparecer **dentro do ThreatOps**.
- *Aceite:* mesmo teste gera veredito igual no CyclOps e na expectation do OpenAEV; falsos "miss" por janela caem.
- *Risco:* o OpenAEV CE pode limitar collectors custom (**inferência**: verificar na instância real).

> **Status: implementada** (contra o `main` mais recente do OpenAEV, lido no código-fonte; **não testada contra uma instância real**). Ambiente informado: Sysmon, syslog e FortiSIEM.
> - **Marcador:** `oaev-implant-<atomic_testing_id>-agent-` é derivado do `FireInject`, passa ao correlator e rotula a evidência (`attribution: marker|window`, `marker_events`, `marker: true` por evento; visível no grafo da missão). Só `rawEventMsg` e demais campos de texto do evento são inspecionados; a consulta ao FortiSIEM não mudou.
> - **Modo estrito (opt-in):** `CYCLOPS_MARKER_REQUIRED_EVENT_IDS=1,4688`. Sysmon 1 e 4688 trazem o processo-pai, e criação de processo ocorre o tempo todo em qualquer host; com o modo ligado, esses IDs só contam se o evento trouxer o marcador desta execução. Padrão desligado: se o `rawEventMsg` não trouxer `ParentImage`/`Creator Process Name`, o modo estrito produziria falsos *miss*. Para Linux/syslog não há linhagem garantida, então ficam em host + janela.
> - **Correção no cliente SIEM:** o `CONTAIN` do FortiSIEM é por substring, então pedir o ID Sysmon `1` trazia `Win-Sysmon-10-…`/`-11-…` rotulados como evidência. Agora o ID precisa casar como token inteiro; eventos que não casam são descartados sem falhar a consulta nem contar para truncamento.
> - **Collector no OpenAEV:** ligado só com `CYCLOPS_OPENAEV_COLLECTOR_ID` (UUID). Registra `POST /api/collectors`, lê `GET /api/injects/expectations/{collector}` e responde `PUT /api/injects/expectations/{id}` com `{collector_id, is_success, metadata}` (prefixo `/api/tenants/{id}` com `CYCLOPS_OPENAEV_TENANT_ID`). `detected` → sucesso; `partial`/`miss` → falha; `inconclusive` nunca é enviado. Por padrão responde só **LOGGING**: o veredito do CyclOps afirma "os eventos esperados chegaram ao SIEM", não que um alerta disparou; `CYCLOPS_OPENAEV_COLLECTOR_ANSWERS=LOGGING,DETECTION` é decisão sua. Metadata leva só ids e contagens, nunca eventos brutos.
> - **A validar na instância real:** se o token pode registrar collectors, se as injects criadas por atomic testing têm expectations LOGGING/DETECTION, e se o `rawEventMsg` do FortiSIEM traz o processo-pai.

**Fase 3 — Motor de eventos e intents.**
- Fila `intents` com admissão, dedup, prioridade; workers (goroutines) reivindicam um intent por vez (`FOR UPDATE SKIP LOCKED`); um host por vez continua valendo.
- Planner acordado por eventos (veredito, aprovação, fim de campanha), debounce, "0 intents = terminou".
- *Aceite:* 2 hosts em paralelo, aborto limpo, nada duplicado após reinício.

> **Status: parcial (livro-razão de intents feito; motor orientado a eventos não).**
> - **Feito:** tabela `mission_intents` (migração 000006). Toda decisão `run` do agente vira um intent `queued` *antes* de existir campanha, é reivindicada (`FOR UPDATE SKIP LOCKED`, ordem prioridade → idade) e fechada com o resultado (`done`/`failed`); a campanha fica ligada ao intent. Índice único parcial impede dois intents ativos para o mesmo (host, inject), mesmo entre missões; se o livro-razão não grava, o passo **não roda** (auditado como `mission_intent_duplicate`/`mission_intent_failed`). Ao fim da missão, ou no `RecoverOrphans` após queda, os intents ativos são cancelados e **nunca reexecutados** (não se sabe se a campanha disparou; disparo nunca é repetido). `GET /api/v1/missions/{id}` devolve `intents`. Dois hosts em paralelo com ledgers isolados estão cobertos por teste.
> - **Não feito (decisão consciente):** o planner continua síncrono (um intent por rodada, um host por missão); não há intents gerados por veredito/aprovação, debounce nem workers concorrentes por missão. Hoje o ledger tem um intent por vez, então o `SKIP LOCKED` já protege o contrato, mas só passa a valer com mais de um worker. Isso só compensa depois da Fase 5 (retester), que é quem gera intents sem planner.
> - **Acordado por eventos (feito depois):** o gerenciador de missões é um `Publisher` do orquestrador (via `MultiPublisher`, junto do broker SSE). Qualquer evento de uma campanha que a missão espera (veredito, decisão de aprovação, fim) a acorda na hora; o polling (`PollInterval`) ficou só como rede de segurança se um evento se perder. `Publish` nunca bloqueia o orquestrador.
> - **Ainda não feito, de propósito:** workers concorrentes dentro da mesma missão e intents gerados sem planner. O retester da Fase 5 já age sem planner, por um caminho próprio (`retests`) que passa pelas mesmas travas; unificá-lo na fila de intents só valeria a pena com mais de um worker por host, o que a regra "uma campanha por host" proíbe de qualquer forma.

**Fase 4 — Orçamento e LLM de produção.**
- Orçamento hierárquico (missão → intent → rodada), tokens/custo, reserva de *wrap-up* com relatório final.
- Perfis de LLM, failover, cota, registro de uso (`llm_usage`).
- Prompt-cache e compactação do histórico para missões longas.
- *Aceite:* missão com LLM real termina dentro do teto de custo e gera resumo.

> **Status: parcial (teto de tokens e resumo feitos; perfis, failover e cache não).**
> - **Feito:** `max_tokens` no orçamento da missão (padrão 100 000, teto 1 000 000). O Anthropic reporta `usage` de cada chamada, inclusive quando a resposta é inutilizável; a missão para como `exhausted` ("token budget used") *antes* de uma chamada que poderia estourar o teto, usando a maior chamada já vista como reserva. Planner heurístico gasta 0 e nunca é limitado. Ao fim, toda missão grava um resumo factual (passos por veredito, tipos de lacuna, tokens) em `usage.summary`, sem chamar LLM, então existe mesmo com o orçamento esgotado. UI mostra tokens e resumo.
> - **Não feito:** orçamento em dinheiro (exige tabela de preços por modelo, que não vou inventar), orçamento por intent/rodada, perfis de LLM com failover, cota diária, tabela `llm_usage` por chamada, prompt-cache e compactação do histórico (o prompt do sistema é curto demais para cache e o histórico já é limitado pelo teto de passos).

**Fase 5 — Fechar o ciclo (retester).**
- Quando uma Sigma é `promoted`, agendar reteste do inject; resultado `fixed / still_gap / inconclusive` com controle negativo (reexecutar sem a regra não é possível; usar janela anterior como controle).
- Métricas: tempo médio para fechar lacuna, taxa de regressão.
- *Aceite:* uma lacuna real vai de `rule_gap` → Sigma → PR → reteste → `fixed` com trilha de auditoria.

> **Status: implementada** (testada com Postgres real e fakes; não contra OpenAEV/FortiSIEM reais).
> - **Fluxo:** quando uma regra fica `promoted` (um humano abriu o PR e registrou a URL), cada lacuna não resolvida ligada a ela vira um *retest* (`retests`, migração 000007), com `not_before = promoção + CYCLOPS_RETEST_DELAY_HOURS` (padrão 4h; a regra precisa chegar ao SIEM). O serviço roda a cada minuto: agenda (idempotente), reivindica (`SKIP LOCKED`), submete pelo orquestrador (escopo, catálogo aprovado, aprovação e exclusividade por host valem), e liquida quando a campanha termina.
> - **Controle:** o baseline é a campanha que gerou a lacuna (só entram baselines reais e concluídos com `partial`/`miss`; `telemetry_gap` fica de fora, regra não conserta fonte de log ausente). `fixed` exige `detected` de execução real; `partial`/`miss` = `still_gap` (remedido após `CYCLOPS_RETEST_AGAIN_HOURS`, até 3 tentativas); dry run, aborto e `inconclusive` não provam nada e são repetidos, nunca contados como progresso. `fixed` resolve a lacuna e a frontier da Fase 1 já vira `fixed` pelo mesmo veredito.
> - **Segurança:** blast radius acima de `CYCLOPS_RETEST_MAX_BLAST` (padrão medium; high nunca) é cancelado com nota para reteste manual; host ocupado não gasta tentativa; retest órfão por queda antes de ligar a campanha vira `error` e **não** é reexecutado. Cada transição é auditada (`retest_scheduled/launched/fixed/still_gap/...`).
> - **Métricas e UI:** `GET /api/v1/retests` (lista + tempo médio para fechar + regressões = *fixed* seguido de nova execução real com `miss`/`partial` no mesmo host+inject) e `POST /api/v1/retests/{id}/start` ("a regra já está implantada", operador/admin, auditado). Página Retestes na UI.
> - **Limite honesto:** "fixed" afirma que os eventos esperados apareceram depois da regra, a mesma leitura do veredito (ver Fase 2); não prova que *a regra Sigma* foi quem gerou o alerta.

**Fase 6 — Aprendizado e operação.**
- Lições auditáveis entre missões (fonte e confiança), governador de ruído do SOC (limite/hora, janelas, aviso), notificações Teams/Slack, relatório PDF/Markdown, export de *security coverage* (OpenCTI).
- Endurecimento: rotação de credenciais, segredos fora do ambiente, SBOM, testes de carga.

> **Status: parcial (governador de ruído e relatório feitos).**
> - **Governador de ruído** (`internal/governor`): execuções *reais* (modo execute, sem dry-run) só entram dentro das janelas combinadas com o SOC (`CYCLOPS_GOVERNOR_WINDOWS`, ex. `mon-fri 09:00-17:00; sat 10:00-12:00`, com fuso `CYCLOPS_GOVERNOR_TZ` e janelas que cruzam a meia-noite) e sob um orçamento por hora, global (padrão 30) e por host (padrão 6; 0 desliga). Medição e dry-run nunca são limitados. A checagem roda no `Submit` e de novo antes de iniciar, porque uma aprovação pode chegar horas depois, fora da janela (a campanha fica `planned`, intacta). Falha ao contar recusa (fail closed). A recusa é auditada (`submit_refused`), vira 429/409 na API, encerra a missão do agente como `exhausted` sem gastar o orçamento de falhas, e o retester apenas adia sem consumir tentativa. Campanhas aguardando aprovação contam no orçamento: é pessimista de propósito.
> - **Relatório:** `GET /api/v1/report?days=30` devolve Markdown (resultados, cobertura por tática, frontier por host, lacunas conhecidas, retestes) só com fatos já calculados, sem texto gerado por modelo, e com a ressalva de que "detected" não prova por si só que um alerta disparou. Botão na UI.
> - **Notificações** (`internal/notify`): webhook Slack/Teams/Mattermost/genérico (`CYCLOPS_NOTIFY_WEBHOOK_URL`, https, segredo, nunca logado). Preso ao log de auditoria, então cobre todos os componentes sem que eles saibam: miss/partial, lacuna, aprovação pendente, regra Sigma a revisar ou promovida, lacuna fechada no reteste, recusa do governador, falhas operacionais. Fila limitada e assíncrona (descarta e conta se o webhook cair, nunca trava campanha), allow-list fixa de ações *e de campos* (evento bruto, comando e segredo não saem), marcação de chat neutralizada (`<!channel>`, `@`, links), mensagens idênticas limitadas a 1/min, redirecionamento não seguido.
> - **Não feito, com motivo:** *lições entre missões* (memória que o LLM leria é superfície de prompt-injection; a frontier e os retestes já carregam o aprendizado verificável); *export OpenCTI* (o esquema de "security coverage" depende da versão da instância, que não tenho); *PDF* (o Markdown exporta para PDF com qualquer ferramenta); *rotação de credenciais, segredos fora do ambiente, SBOM, teste de carga* (infraestrutura do seu ambiente, não do código).

## 7. O que **não** vamos fazer
- Rodar comandos, ferramentas ofensivas, proxies MITM, scanners ou Ghidra (parte ofensiva do ARTEX).
- Copiar código AGPL do ARTEX ou código EE do OpenAEV.
- Reimplementar agentes/executores do OpenAEV.
- Autorizar blast radius `high` de forma autônoma, em qualquer modo.

## 8. Decisões pendentes (preciso de você / do gestor)
1. **Licença do CyclOps** (e se o repositório continua público).
2. **Token do ThreatOps** com visibilidade dos hosts-alvo reais (o `DC01` não aparece no token atual).
3. **Campos do FortiSIEM**: o SOC grava processo pai/linha de comando para Windows e auditd para Linux? Sem isso, a Fase 2 fica no fallback.
4. **Quem aprova** execuções reais e **janelas de manutenção** do SOC.
5. **Orçamento de LLM** (teto por missão) e qual provedor é permitido pela empresa.
6. Prioridade: sigo **1 → 2 → 3** (frontier, juiz preciso, motor de eventos) ou você prefere antecipar o retester (Fase 5), que é o que mais "fecha o ciclo" de ponta a ponta?
