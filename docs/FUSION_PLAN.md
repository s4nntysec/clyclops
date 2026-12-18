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

**Fase 2 — Juiz preciso: collector FortiSIEM.**
- Correlacionar pelo **marcador do implant** (processo pai `oaev-implant-<inject>-agent-<agent>`) quando o SIEM tiver o campo; senão, fallback atual (host+janela).
- Registrar-se no OpenAEV como *collector* e responder as expectations (`is_success`, `metadata` com id do alerta), para o resultado também aparecer **dentro do ThreatOps**.
- *Aceite:* mesmo teste gera veredito igual no CyclOps e na expectation do OpenAEV; falsos "miss" por janela caem.
- *Risco:* o OpenAEV CE pode limitar collectors custom (**inferência**: verificar na instância real).

**Fase 3 — Motor de eventos e intents.**
- Fila `intents` com admissão, dedup, prioridade; workers (goroutines) reivindicam um intent por vez (`FOR UPDATE SKIP LOCKED`); um host por vez continua valendo.
- Planner acordado por eventos (veredito, aprovação, fim de campanha), debounce, "0 intents = terminou".
- *Aceite:* 2 hosts em paralelo, aborto limpo, nada duplicado após reinício.

**Fase 4 — Orçamento e LLM de produção.**
- Orçamento hierárquico (missão → intent → rodada), tokens/custo, reserva de *wrap-up* com relatório final.
- Perfis de LLM, failover, cota, registro de uso (`llm_usage`).
- Prompt-cache e compactação do histórico para missões longas.
- *Aceite:* missão com LLM real termina dentro do teto de custo e gera resumo.

**Fase 5 — Fechar o ciclo (retester).**
- Quando uma Sigma é `promoted`, agendar reteste do inject; resultado `fixed / still_gap / inconclusive` com controle negativo (reexecutar sem a regra não é possível; usar janela anterior como controle).
- Métricas: tempo médio para fechar lacuna, taxa de regressão.
- *Aceite:* uma lacuna real vai de `rule_gap` → Sigma → PR → reteste → `fixed` com trilha de auditoria.

**Fase 6 — Aprendizado e operação.**
- Lições auditáveis entre missões (fonte e confiança), governador de ruído do SOC (limite/hora, janelas, aviso), notificações Teams/Slack, relatório PDF/Markdown, export de *security coverage* (OpenCTI).
- Endurecimento: rotação de credenciais, segredos fora do ambiente, SBOM, testes de carga.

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
