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
| **Perfis de LLM e failover** | `llmpool`, `llmpolicy`, cadeia de perfis, rotação. | Cadeia de perfis (OpenAI-compatible principal + local), cotas e custo por missão. |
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

> **Status: implementada** (testada com fakes, Postgres real e teste de corrida; **não testada contra OpenAEV/FortiSIEM reais**).
> - **Fila global e workers:** o `Manager` sobe um pool de workers (`CYCLOPS_AGENT_WORKERS`, padrão = `MaxMissions`; `CYCLOPS_AGENT_MAX_MISSIONS`, padrão 2). Cada worker chama `ClaimNextIntent(ctx, missionIDsAtivas, worker)`: só enxerga intents de missões ativas neste processo, ordena por prioridade → idade e usa `FOR UPDATE SKIP LOCKED` (índice parcial da migração 000011). Intent de missão que não está ativa neste processo é órfão de queda/reinício: é fechado como `cancelled` e **nunca reexecutado**.
> - **Execução:** o worker reivindica, executa pelo orquestrador (todas as travas de escopo, catálogo, aprovação, governador e host exclusivo continuam no `Submit`), liga a campanha ao intent, grava o passo e devolve o resultado ao loop da missão por canal. O loop da missão não chama mais o runner diretamente: ele registra o canal antes de inserir o intent, acorda workers, espera o resultado com debounce, compacta histórico e decide de novo; "sem candidato elegível / frontier fechada" encerra a missão. Abortar ou dar timeout cancela o intent e aborta a campanha em voo. Eventos do orquestrador (`Publish`) acordam a espera da campanha na hora; polling segue como rede.
> - **Paralelismo real:** dois hosts (duas missões) rodam em paralelo com workers diferentes; teste com barreira prova que os dois chegam ao runner antes de qualquer um concluir, e o teste de armazenamento com 24 concorrentes/20 claims `SKIP LOCKED` garante que nenhum intent é reivindicado duas vezes. Dentro de uma mesma missão os passos continuam sequenciais (um intent ativo por vez), porque a regra de um host por vez e a ordem do planner importam; o retester da Fase 5 mantém o caminho próprio.
> - **Interface/observabilidade:** `GET /api/v1/missions/{id}` continua devolvendo os intents com `claimed_by`, campanha, resultado e tempos; a UI de missões já mostra o histórico/grafo. Não há tela nova para o pool.

**Fase 4 — Orçamento e LLM de produção.**
- Orçamento hierárquico (missão → intent → rodada), tokens/custo, reserva de *wrap-up* com relatório final.
- Perfis de LLM, failover, cota, registro de uso (`llm_usage`).
- Prompt-cache e compactação do histórico para missões longas.
- *Aceite:* missão com LLM real termina dentro do teto de custo e gera resumo.

> **Status: implementada** (testada com servidor HTTP falso OpenAI-compatible, fakes e Postgres real; **não testada contra uma chave OpenCode/OpenAI real**).
> - **Orçamento:** além de `max_tokens` (1000..1 000 000; padrão 100 000), a missão aceita `max_cost_usd` (0..1000; 0 desliga). Antes de cada chamada o loop verifica tokens **e** custo acumulados usando a maior chamada já vista como reserva; estourar encerra como `exhausted` (~"token budget used"/"cost budget used") sem chamar o planner de novo. O resumo final (`usage.summary`) é determinístico e inclui tokens e custo, gerado sem LLM mesmo com orçamento esgotado. O orçamento é hierárquico em missão → passo (intent) → rodada: cada passo tem um intent e cada rodada é uma chamada ao planner; os tetos de intents/rodadas continuam sendo `max_planner_calls`, `max_repeats_per_inject`, `max_steps`, `max_consecutive_failures` e `max_blast_radius` (high nunca autônomo). Não existe um teto separado por intent além desses limites.
> - **Perfis e failover:** o planner fala **OpenAI-compatible Chat Completions** (`POST {base_url}/chat/completions`, `Authorization: Bearer`, function tool forçada `choose_next_step`); o padrão é `base_url=https://opencode.ai/inference/openai/v1` e `model=deepseek-v4.1-flash-free` (nome de catálogo `opencode/deepseek-v4.1-flash-free`). `llm.profiles` no arquivo de config ou `CYCLOPS_LLM_PROFILES` (array JSON) define uma cadeia ordenada de perfis `{name, api_key | api_key_file, model, base_url, timeout_seconds, input_cost_per_million_usd, output_cost_per_million_usd}`; nomes duplicados, chave ausente, URL inválida ou custo negativo falham no boot. O `LLMPool` tenta na ordem e para no primeiro sucesso; se o contexto for cancelado não faz failover; cada tentativa (inclusive falhas) é registrada com tokens/custo e entra no acumulado da missão. Chaves nunca são logadas nem devolvidas; o formato legado `CYCLOPS_LLM_API_KEY/MODEL/BASE_URL` vira um único perfil `default`. Preços são **configurados pelo operador** (zero = só tokens, custo 0 e teto em dinheiro não aplicável) — nenhum preço de modelo é inventado no código. Na OpenCode Inference API, modelos free-tier só são chamáveis de dentro do OpenCode; chamadas externas exigem modelo pago/Go e chave `oc_sk_...`.
> - **Cota diária:** `CYCLOPS_LLM_DAILY_TOKEN_QUOTA` limita tokens (entrada+saída) por dia UTC somando todas as missões via `llm_usage`; a checagem usa a maior chamada como reserva e falha fechada se a soma der erro. Planner heurístico não é limitado. Cada tentativa vira uma linha em `llm_usage` (migração 000009: missão, perfil, modelo, tokens, custo, ok, data), sem prompt nem chave; `GET /api/v1/llm/usage?days=&limit=` devolve resumo do período e chamadas recentes (autenticado, qualquer papel, somente leitura).
> - **Prompt, cache e histórico:** o prompt de sistema vai como mensagem `system` estável e o estado não confiável (SIEM/OpenAEV) sempre na mensagem `user`; não há campo explícito de cache (provedores OpenAI-compatible podem cachear o prefixo automaticamente). O uso lido é `prompt_tokens`/`completion_tokens`; `prompt_tokens` já inclui tokens cacheados (`prompt_tokens_details.cached_tokens` não é somado de novo). O histórico enviado ao planner mantém os últimos 12 passos (`HistoryWindow`) verbatim e funde os anteriores num resumo determinístico (`EarlierSteps`), limitando o tamanho do prompt em missões longas. Há teste de compactação, de parsing de uso e de argumentos em string/objeto.
> - **Limite honesto:** um provedor OpenAI-compatible real pode variar o tamanho da resposta; a reserva pelo maior gasto observado reduz, mas não prova matematicamente o teto em dinheiro de uma chamada futura (mesma limitação do teto de tokens). O relatório final não é gerado por LLM.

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

> **Status: implementada** (governador, relatório, notificações e os itens de aprendizado/operação abaixo; armazenamento testado com Postgres real local, integrações externas testadas com fakes/HTTP local).
> - **Governador de ruído** (`internal/governor`): execuções *reais* (modo execute, sem dry-run) só entram dentro das janelas combinadas com o SOC (`CYCLOPS_GOVERNOR_WINDOWS`, ex. `mon-fri 09:00-17:00; sat 10:00-12:00`, com fuso `CYCLOPS_GOVERNOR_TZ` e janelas que cruzam a meia-noite) e sob um orçamento por hora, global (padrão 30) e por host (padrão 6; 0 desliga). Medição e dry-run nunca são limitados. A checagem roda no `Submit` e de novo antes de iniciar, porque uma aprovação pode chegar horas depois, fora da janela (a campanha fica `planned`, intacta). Falha ao contar recusa (fail closed). A recusa é auditada (`submit_refused`), vira 429/409 na API, encerra a missão do agente como `exhausted` sem gastar o orçamento de falhas, e o retester apenas adia sem consumir tentativa. Campanhas aguardando aprovação contam no orçamento: é pessimista de propósito.
> - **Relatório:** `GET /api/v1/report?days=30` devolve Markdown (resultados, cobertura por tática, frontier por host, lacunas conhecidas, retestes) só com fatos já calculados, sem texto gerado por modelo, e com a ressalva de que "detected" não prova por si só que um alerta disparou. Botão na UI.
> - **Notificações** (`internal/notify`): webhook Slack/Teams/Mattermost/genérico (`CYCLOPS_NOTIFY_WEBHOOK_URL`, https, segredo, nunca logado). Preso ao log de auditoria, então cobre todos os componentes sem que eles saibam: miss/partial, lacuna, aprovação pendente, regra Sigma a revisar ou promovida, lacuna fechada no reteste, recusa do governador, falhas operacionais. Fila limitada e assíncrona (descarta e conta se o webhook cair, nunca trava campanha), allow-list fixa de ações *e de campos* (evento bruto, comando e segredo não saem), marcação de chat neutralizada (`<!channel>`, `@`, links), mensagens idênticas limitadas a 1/min, redirecionamento não seguido.
> - **Lições entre missões** (`lessons`, migração 000010): ao terminar uma missão, `deriveLessons` gera fatos **determinísticos e limitados** apenas de vereditos computados, tipos de lacuna, IDs de inject/técnica e host — nunca de `rationale`, evento bruto, texto de SIEM ou OpenAEV. Cada lição tem texto gerado pelo código, confiança 10–95, contagem de observações, origem (`mission` + id da missão), evidência estruturada e upsert por `(host, technique, inject, kind)`; repetição incrementa observações. O planner recebe as até 10 lições mais confiáveis do mesmo host em `State.Lessons` (texto gerado + confiança + observações), e as decisões continuam restritas à lista de candidatos calculada pelo código. `GET /api/v1/lessons?host=&limit=` expõe as lições; `lessons_recorded` é auditado. Como a lição entra no prompt, ela é dado não confiável por origem, mas seu conteúdo é fechado (IDs e contagens), sem canal para texto arbitrário de atacante.
> - **Export STIX 2.1** (`GET /api/v1/coverage/export?host=`, `application/stix+json;version=2.1`): bundle determinístico com `identity` CyclOps, um `attack-pattern` por técnica (referência `mitre-attack`, fase táctica quando conhecida), uma `note` por célula host×técnica×fonte de dados com propriedades `x_cyclops_host`, `x_cyclops_technique_id`, `x_cyclops_data_source`, `x_cyclops_state`, `x_cyclops_open`, último veredito/teste/próxima data/tentativas e `object_refs` para a técnica, e um `report` ligando tudo. IDs são UUID v5 estáveis por chave. É STIX 2.1 portável (OpenCTI consegue ingerir), **não** um objeto nativo de "security coverage" do OpenCTI — o esquema varia por versão da instância.
> - **Rotação de credenciais e segredos fora do ambiente:** qualquer segredo suportado pode vir de arquivo com `<VAR>_FILE` (`CYCLOPS_DB_URL_FILE`, `CYCLOPS_OPENAEV_API_KEY_FILE`, `CYCLOPS_FORTISIEM_PASSWORD_FILE`, `CYCLOPS_SERVER_JWT_SECRET_FILE`, `CYCLOPS_SERVER_JWT_SECRET_PREVIOUS_FILE`, `CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD_FILE`, `CYCLOPS_LLM_API_KEY_FILE`, além de `api_key_file` por perfil LLM); arquivo ausente/vazio falha o boot e nunca é logado. O servidor aceita JWT assinado com `CYCLOPS_SERVER_JWT_SECRET_PREVIOUS` (>=32 bytes) durante a janela de rotação, mantendo checagem de revogação; novos logins usam o segredo atual. `POST /api/v1/auth/password` (autenticado) exige a senha atual, nova senha >=12 caracteres diferente da atual, grava novo bcrypt, revoga o token/sessão atual, limpa o cookie e audita `password_changed`/`password_change_failed`; outras sessões existentes só caem quando expiram ou quando o segredo JWT é rotacionado. O backend de segredos continua sendo env/arquivo: busca automática em Vault/AWS SM não foi implementada nesta fase.
> - **SBOM e carga:** `make sbom` gera `bin/sbom.cdx.json` (CycloneDX 1.5) a partir de `go list -m all` + `go mod graph` via `cmd/sbom`, com purls `pkg:golang`, arestas de dependência, número de série determinístico e sem segredos/fontes; `make test-load` roda um smoke test HTTP concorrente (24 clientes × 25 iterações, login bcrypt, JWT, cookie, rotas com papel e 401) contra o handler real, sem serviços externos — é um teste de corrida/deadline, não um benchmark de capacidade.
> - **Ainda não feito, com motivo:** PDF próprio (o relatório Markdown exporta para PDF com qualquer ferramenta); objetos nativos de cobertura do OpenCTI (dependem da versão da instância); integração real com Vault/AWS Secrets Manager (o `_FILE` cobre injeção por arquivo/montagem); UI dedicada para uso de LLM/lições (as APIs estão expostas e documentadas; a página Cobertura ganhou o link de export STIX 2.1 e a UI atual cobre missões, cobertura e retestes).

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
