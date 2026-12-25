export type Lang = 'en' | 'pt-BR'

// Interpolation params for a message, e.g. translate(lang, 'common.totalN', { n: 5 }).
export type Params = Record<string, string | number>

export const messages = {
  en: {
    // navigation
    'nav.dashboard': 'Dashboard', 'nav.campaigns': 'Campaigns', 'nav.techniques': 'Techniques', 'nav.coverage': 'Coverage', 'nav.retests': 'Retests', 'nav.gaps': 'Gaps',
    'nav.sigma': 'Sigma rules', 'nav.approvals': 'Approvals', 'nav.audit': 'Audit', 'nav.missions': 'Missions', 'nav.injects': 'Injects', 'nav.settings': 'Settings',
    'nav.openMenu': 'Open menu', 'nav.closeMenu': 'Close menu', 'nav.skip': 'Skip to content', 'nav.language': 'Language', 'nav.pending': '{n} pending',

    // auth
    'auth.login': 'Sign in', 'auth.logout': 'Sign out', 'auth.username': 'Username', 'auth.password': 'Password', 'auth.tagline': 'Detection validation platform',

    // shared
    'common.noData': 'No data', 'common.loading': 'Loading…', 'common.cancel': 'Cancel', 'common.confirm': 'Confirm',
    'common.none': 'None.', 'common.all': 'All', 'common.allStatuses': 'All statuses', 'common.allEntities': 'All entities', 'common.allTactics': 'All tactics',
    'common.select': 'Select…', 'common.previous': 'Previous', 'common.next': 'Next', 'common.open': 'open', 'common.close': 'Close', 'common.totalN': '{n} total',
    'common.approve': 'Approve', 'common.revoke': 'Revoke', 'common.reject': 'Reject', 'common.promote': 'Promote', 'common.delete': 'Delete', 'common.abort': 'Abort',
    'common.somethingWrong': 'Something went wrong', 'common.unknownPlatform': 'platform unknown', 'common.theHost': 'the host',

    // table columns (shared across pages)
    'col.technique': 'Technique', 'col.host': 'Host', 'col.status': 'Status', 'col.verdict': 'Verdict', 'col.created': 'Created', 'col.inject': 'Inject',
    'col.mode': 'Mode', 'col.by': 'By', 'col.tactic': 'Tactic', 'col.blast': 'Blast', 'col.os': 'OS', 'col.source': 'Source', 'col.runsOn': 'Runs on',
    'col.goal': 'Goal', 'col.steps': 'Steps', 'col.planner': 'Planner', 'col.started': 'Started', 'col.title': 'Title', 'col.reviewedBy': 'Reviewed by',
    'col.when': 'When', 'col.actor': 'Actor', 'col.action': 'Action', 'col.entity': 'Entity', 'col.detail': 'Detail', 'col.why': 'Why', 'col.outcome': 'Outcome',
    'col.campaign': 'Campaign', 'col.attempts': 'Attempts', 'col.note': 'Note', 'col.dueFinished': 'Due / finished', 'col.lastTested': 'Last tested',

    // verdicts / statuses / gaps / steps / coverage cells
    'verdict.detected': 'Detected', 'verdict.partial': 'Partial', 'verdict.miss': 'Miss', 'verdict.inconclusive': 'Inconclusive',
    'status.planned': 'Planned', 'status.running': 'Running', 'status.completed': 'Completed', 'status.aborted': 'Aborted', 'status.error': 'Error',
    'gap.telemetry_gap': 'Telemetry gap', 'gap.rule_gap': 'Rule gap', 'gap.rule_silent': 'Rule silent', 'gap.tuning_gap': 'Tuning gap',
    'step.planned': 'Planned', 'step.running': 'Running', 'step.verdict': 'Verdict', 'step.gap': 'Gap', 'step.sigma': 'Sigma draft',
    'cell.tested_detected': 'Detected', 'cell.fixed': 'Fixed', 'cell.tested_gap': 'Gap', 'cell.stale': 'Stale (re-measure)', 'cell.untested': 'Not tested',

    // dashboard
    'dash.download': 'Download report (Markdown)', 'dash.rate30d': 'Detection rate (30d)', 'dash.rateHint': '{detected}/{conclusive} conclusive campaigns',
    'dash.noConclusive': 'No conclusive campaigns yet', 'dash.mttd': 'MTTD', 'dash.last7': 'last 7 days', 'dash.inconclusiveExcluded': '{n} inconclusive (excluded from the rate)',
    'dash.openGaps': 'Open gaps', 'dash.trend30d': 'Detection rate — last 30 days', 'dash.latest': 'Latest campaigns', 'dash.empty': 'No campaigns to show yet.',

    // campaigns list
    'campaigns.new': 'New campaign', 'campaigns.techHint': 'Use the form T1059 or T1059.001',
    'campaigns.abortConfirm': 'Abort campaign on {host}? A simulation already started in OpenAEV cannot be recalled.',
    'campaigns.empty': 'No campaigns match these filters.',

    // new campaign
    'campNew.targetHost': 'Target host (canary only)', 'campNew.noCanary': 'No canary hosts are configured.',
    'campNew.injectMeta': 'Expected events: {events} · window {window}s',
    'campNew.modeMeasure': 'measure — only check the SIEM for a past window, nothing is fired', 'campNew.modeExecute': 'execute — fire the inject on the canary host',
    'campNew.dryRun': 'Dry run (nothing is sent to OpenAEV)',
    'campNew.needsApproval': 'This inject has blast radius “{blast}”: a reviewer must approve it before it runs.',
    'campNew.willExecute': 'This will really execute the simulation on {host}.', 'campNew.create': 'Create campaign',

    // campaign detail
    'campDetail.missingId': 'Missing campaign id', 'campDetail.waitingApproval': 'Waiting for approval', 'campDetail.seeApprovals': 'see approvals',
    'campDetail.approvalSettled': 'Approval {status}{reason}. The campaign was not run.',
    'campDetail.detectedIn': 'Detected in {time}.', 'campDetail.detected': 'Detected.', 'campDetail.notDetected': 'Not detected.', 'campDetail.partiallyDetected': 'Partially detected.',
    'campDetail.missTail': 'See the gaps and the drafted Sigma rule below.',
    'campDetail.inconclusive': 'Inconclusive: the result cannot be trusted (execution failed, window not closed, or the SIEM result was truncated). It does not count against the detection rate.',
    'campDetail.initiatedBy': 'Initiated by', 'campDetail.authorizedBy': 'Authorized by', 'campDetail.expectedEnd': 'Expected end',
    'campDetail.siemResult': 'SIEM result', 'campDetail.matchingEvents': 'Matching events', 'campDetail.queriedAt': 'Queried at', 'campDetail.noVerdict': 'No verdict yet.',
    'campDetail.sigmaDrafts': 'Sigma drafts',

    // injects
    'injects.new': 'New inject', 'injects.contract': 'ThreatOps contract (what actually runs)',
    'injects.contractHelp': 'Injects never carry commands: they only point at a contract already vetted in ThreatOps.', 'injects.onlyExecutable': ' Only executable (implant) contracts are listed.',
    'injects.id': 'Id', 'injects.techniqueId': 'Technique id', 'injects.techniqueName': 'Technique name', 'injects.description': 'Description',
    'injects.expectedEvents': 'Expected SIEM events (comma separated)', 'injects.window': 'Detection window (s)', 'injects.targetOs': 'Target OS', 'injects.blast': 'Blast radius',
    'injects.blastMedium': 'medium (needs approval to run)',
    'injects.startUnapproved': 'New injects start <b>unapproved</b>. A reviewer other than you must approve them before the agent or anyone can run them.',
    'injects.create': 'Create inject', 'injects.approvedBy': 'approved by {by}', 'injects.approved': 'approved', 'injects.pending': 'pending approval',
    'injects.runsContract': 'ThreatOps contract', 'injects.notMapped': 'not mapped', 'injects.custom': 'custom · {by}', 'injects.catalogFile': 'catalog file',
    'injects.deleteConfirm': 'Delete inject {id}?', 'injects.empty': 'No injects in the catalog yet.',

    // coverage
    'coverage.noHosts': 'No hosts in the canary scope yet.', 'coverage.noInjects': 'No approved injects apply to this host.',
    'coverage.cellsSummary': '{platform} · {total} cells (technique × data source) · {pct}% covered', 'coverage.openN': '{n} open',
    'coverage.testedAt': ' · tested {when}', 'coverage.validUntil': ' · valid until {when}',
    'coverage.exportStix': 'Export STIX 2.1',
    'coverage.help': 'A ringed tile still has an open cell: the mission agent works through these (never-measured first, then expired, then known gaps after a cooldown). Detected cells are not offered again until they expire. Inconclusive runs and dry runs never change a cell.',

    // techniques
    'tech.legendDetected': 'Detected', 'tech.legendPartial': 'Partial', 'tech.legendMiss': 'Miss', 'tech.legendUntested': 'Not tested',
    'tech.help': 'Based on each technique’s latest conclusive campaign (of the last 200 completed). Inconclusive runs never colour a cell.',

    // gaps
    'gaps.byType': 'Open gaps by type', 'gaps.noProven': 'Techniques without proven coverage',

    // sigma
    'sigma.missingId': 'Missing rule id', 'sigma.neverDeploys': 'CyclOps never deploys rules. “Promote” only records the pull request a human opened against your detection repository.',
    'sigma.generatedBy': 'generated by {by}', 'sigma.reviewedBy': ' · reviewed by {by}', 'sigma.pullRequest': 'pull request', 'sigma.ruleDraft': 'Sigma rule (draft)',
    'sigma.rejectTitle': 'Reject rule', 'sigma.promoteTitle': 'Promote rule', 'sigma.reason': 'Reason', 'sigma.prUrl': 'Pull request URL (https)', 'sigma.empty': 'No Sigma rules yet.',

    // retests
    'retests.fixed': 'Fixed', 'retests.stillOpen': 'Still open', 'retests.meanTime': 'Mean time to close', 'retests.regressions': 'Regressions',
    'retests.empty': 'No retests yet. A retest is scheduled automatically when a Sigma rule is promoted: the same inject is measured again on the same host after a deploy delay.',
    'retests.retestNow': 'Retest now', 'retests.campaign': 'campaign',
    'retests.help': 'Retests go through the same scope, approved catalog and approval gate as any campaign. Only a detected verdict from a real execution closes a gap; dry runs and inconclusive results never do. High blast radius is never retested unattended.',

    // missions list
    'missions.new': 'New mission',
    'missions.intro': 'A mission gives the agent a goal and a budget. It chains approved injects on one canary host, reads the SIEM verdict of each one and decides the next, until the goal is covered or the budget runs out. Medium-blast injects still need a reviewer’s approval.',
    'missions.dry': '(dry)', 'missions.empty': 'No missions yet.',

    // new mission
    'missionNew.goal': 'Goal', 'missionNew.goalPlaceholder': 'e.g. Measure our detection of execution and discovery techniques on this host',
    'missionNew.targetHost': 'Target host (canary only)', 'missionNew.modeExecute': 'execute — fire injects on the canary host', 'missionNew.modeMeasure': 'measure — only check the SIEM, nothing is fired',
    'missionNew.dryRun': 'Dry run (nothing is sent to ThreatOps)', 'missionNew.budget': 'Budget (hard limits)',
    'missionNew.maxSteps': 'Max steps', 'missionNew.maxMinutes': 'Max minutes', 'missionNew.repeats': 'Repeats / inject', 'missionNew.highestBlast': 'Highest blast radius the agent may pick',
    'missionNew.blastLow': 'low — runs without further approval', 'missionNew.blastMedium': 'medium — each medium step waits for a reviewer', 'missionNew.blastNote': 'High blast radius injects are never chosen autonomously.',
    'missionNew.willExecute': 'The agent will really execute approved simulations on {host} until the goal is covered or the budget ends. You can abort at any time.', 'missionNew.start': 'Start mission',

    // mission detail
    'missionDetail.title': 'Mission', 'missionDetail.invalidId': 'invalid mission id',
    'missionDetail.abortConfirm': 'Abort this mission? Its current campaign is aborted too; a simulation already started in ThreatOps cannot be recalled.',
    'missionDetail.dryRun': ' · dry run', 'missionDetail.plannerBy': 'planner', 'missionDetail.host': 'host', 'missionDetail.byUser': 'by {by}',
    'missionDetail.stopped': 'Stopped: {reason}', 'missionDetail.summary': 'Summary: {summary}',
    'missionDetail.plannerCalls': 'Planner calls', 'missionDetail.rejected': 'Rejected decisions', 'missionDetail.maxBlast': 'Max blast', 'missionDetail.llmTokens': 'LLM tokens',
    'missionDetail.stepInProgress': 'A step is in progress. If it is waiting for a reviewer, it appears under Approvals.',
    'missionDetail.evidenceGraph': 'Evidence graph', 'missionDetail.decisions': 'Decisions', 'missionDetail.running': 'running…', 'missionDetail.noDecisions': 'No decisions yet.',

    // approvals
    'approvals.notReviewer': 'Only reviewers and admins can decide. You can follow the status here.', 'approvals.empty': 'Nothing is waiting for approval.',
    'approvals.expiresIn': 'expires in {left}', 'approvals.expired': 'expired', 'approvals.requestedBy': 'Requested by {by} · {at}', 'approvals.viewCampaign': 'View campaign',
    'approvals.ownRequest': 'You requested this; someone else must decide.', 'approvals.rejectTitle': 'Reject approval', 'approvals.reasonRequired': 'Reason (required)',

    // audit
    'audit.verify': 'Verify chain', 'audit.valid': 'Chain valid ({n} entries checked).', 'audit.broken': 'Chain BROKEN at seq {seq}. Treat the audit log as tampered and escalate.',
    'audit.entityId': 'entity id',

    // settings
    'settings.adminOnly': 'Settings are available to administrators only.',
    'settings.readonly': 'Settings are read-only here by design. The canary scope, secrets and approval policy are set in the deployment configuration and need a restart, so a hijacked session can never widen what CyclOps may touch.',
    'settings.connections': 'Connections', 'settings.scope': 'Scope', 'settings.connectivity': 'Connectivity', 'settings.testConnections': 'Test connections',
    'settings.baseUrl': 'Base URL', 'settings.apiKey': 'API key', 'settings.timeout': 'Timeout', 'settings.maxRetries': 'Max retries',
    'settings.user': 'User', 'settings.pwd': 'Password', 'settings.rateLimit': 'Rate limit', 'settings.configured': 'configured', 'settings.missing': 'missing',
    'settings.canaryScope': 'Canary scope', 'settings.hosts': 'Hosts', 'settings.users': 'Users', 'settings.maxEvents': 'Max events / campaign',
    'settings.ok': 'OK', 'settings.failed': 'FAILED', 'settings.seeServerLogs': ' — {error} (see server logs)',
  },
  'pt-BR': {
    // navegação
    'nav.dashboard': 'Painel', 'nav.campaigns': 'Campanhas', 'nav.techniques': 'Técnicas', 'nav.coverage': 'Cobertura', 'nav.retests': 'Retestes', 'nav.gaps': 'Lacunas',
    'nav.sigma': 'Regras Sigma', 'nav.approvals': 'Aprovações', 'nav.audit': 'Auditoria', 'nav.missions': 'Missões', 'nav.injects': 'Injects', 'nav.settings': 'Configurações',
    'nav.openMenu': 'Abrir menu', 'nav.closeMenu': 'Fechar menu', 'nav.skip': 'Pular para o conteúdo', 'nav.language': 'Idioma', 'nav.pending': '{n} pendentes',

    // autenticação
    'auth.login': 'Entrar', 'auth.logout': 'Sair', 'auth.username': 'Usuário', 'auth.password': 'Senha', 'auth.tagline': 'Plataforma de validação de detecção',

    // comuns
    'common.noData': 'Sem dados', 'common.loading': 'Carregando…', 'common.cancel': 'Cancelar', 'common.confirm': 'Confirmar',
    'common.none': 'Nenhum.', 'common.all': 'Todos', 'common.allStatuses': 'Todos os status', 'common.allEntities': 'Todas as entidades', 'common.allTactics': 'Todas as táticas',
    'common.select': 'Selecione…', 'common.previous': 'Anterior', 'common.next': 'Próximo', 'common.open': 'abrir', 'common.close': 'Fechar', 'common.totalN': '{n} no total',
    'common.approve': 'Aprovar', 'common.revoke': 'Revogar', 'common.reject': 'Rejeitar', 'common.promote': 'Promover', 'common.delete': 'Excluir', 'common.abort': 'Abortar',
    'common.somethingWrong': 'Algo deu errado', 'common.unknownPlatform': 'plataforma desconhecida', 'common.theHost': 'o host',

    // colunas de tabela (compartilhadas)
    'col.technique': 'Técnica', 'col.host': 'Host', 'col.status': 'Status', 'col.verdict': 'Veredito', 'col.created': 'Criada em', 'col.inject': 'Inject',
    'col.mode': 'Modo', 'col.by': 'Por', 'col.tactic': 'Tática', 'col.blast': 'Raio', 'col.os': 'SO', 'col.source': 'Origem', 'col.runsOn': 'Executa via',
    'col.goal': 'Objetivo', 'col.steps': 'Passos', 'col.planner': 'Planejador', 'col.started': 'Iniciada em', 'col.title': 'Título', 'col.reviewedBy': 'Revisado por',
    'col.when': 'Quando', 'col.actor': 'Ator', 'col.action': 'Ação', 'col.entity': 'Entidade', 'col.detail': 'Detalhe', 'col.why': 'Motivo', 'col.outcome': 'Resultado',
    'col.campaign': 'Campanha', 'col.attempts': 'Tentativas', 'col.note': 'Nota', 'col.dueFinished': 'Prevista / concluída', 'col.lastTested': 'Último teste',

    // vereditos / status / lacunas / etapas / células de cobertura
    'verdict.detected': 'Detectado', 'verdict.partial': 'Parcial', 'verdict.miss': 'Não detectado', 'verdict.inconclusive': 'Inconclusivo',
    'status.planned': 'Planejada', 'status.running': 'Em execução', 'status.completed': 'Concluída', 'status.aborted': 'Abortada', 'status.error': 'Erro',
    'gap.telemetry_gap': 'Lacuna de telemetria', 'gap.rule_gap': 'Lacuna de regra', 'gap.rule_silent': 'Regra silenciosa', 'gap.tuning_gap': 'Lacuna de ajuste',
    'step.planned': 'Planejada', 'step.running': 'Executando', 'step.verdict': 'Veredito', 'step.gap': 'Lacuna', 'step.sigma': 'Rascunho Sigma',
    'cell.tested_detected': 'Detectado', 'cell.fixed': 'Corrigido', 'cell.tested_gap': 'Lacuna', 'cell.stale': 'Expirado (remedir)', 'cell.untested': 'Não testado',

    // painel
    'dash.download': 'Baixar relatório (Markdown)', 'dash.rate30d': 'Taxa de detecção (30d)', 'dash.rateHint': '{detected}/{conclusive} campanhas conclusivas',
    'dash.noConclusive': 'Nenhuma campanha conclusiva ainda', 'dash.mttd': 'MTTD', 'dash.last7': 'últimos 7 dias', 'dash.inconclusiveExcluded': '{n} inconclusivas (fora da taxa)',
    'dash.openGaps': 'Lacunas abertas', 'dash.trend30d': 'Taxa de detecção — últimos 30 dias', 'dash.latest': 'Campanhas recentes', 'dash.empty': 'Nenhuma campanha para exibir ainda.',

    // lista de campanhas
    'campaigns.new': 'Nova campanha', 'campaigns.techHint': 'Use o formato T1059 ou T1059.001',
    'campaigns.abortConfirm': 'Abortar campanha em {host}? Uma simulação já iniciada no OpenAEV não pode ser cancelada.',
    'campaigns.empty': 'Nenhuma campanha corresponde a estes filtros.',

    // nova campanha
    'campNew.targetHost': 'Host alvo (apenas canário)', 'campNew.noCanary': 'Nenhum host canário configurado.',
    'campNew.injectMeta': 'Eventos esperados: {events} · janela {window}s',
    'campNew.modeMeasure': 'medição — só consulta o SIEM numa janela passada, nada é disparado', 'campNew.modeExecute': 'execução — dispara o inject no host canário',
    'campNew.dryRun': 'Dry run (nada é enviado ao OpenAEV)',
    'campNew.needsApproval': 'Este inject tem raio de impacto “{blast}”: um revisor precisa aprová-lo antes da execução.',
    'campNew.willExecute': 'Isto vai executar de fato a simulação em {host}.', 'campNew.create': 'Criar campanha',

    // detalhe da campanha
    'campDetail.missingId': 'ID de campanha ausente', 'campDetail.waitingApproval': 'Aguardando aprovação', 'campDetail.seeApprovals': 'ver aprovações',
    'campDetail.approvalSettled': 'Aprovação {status}{reason}. A campanha não foi executada.',
    'campDetail.detectedIn': 'Detectado em {time}.', 'campDetail.detected': 'Detectado.', 'campDetail.notDetected': 'Não detectado.', 'campDetail.partiallyDetected': 'Parcialmente detectado.',
    'campDetail.missTail': 'Veja as lacunas e o rascunho de regra Sigma abaixo.',
    'campDetail.inconclusive': 'Inconclusivo: o resultado não é confiável (a execução falhou, a janela não fechou ou o resultado do SIEM foi truncado). Não conta na taxa de detecção.',
    'campDetail.initiatedBy': 'Iniciada por', 'campDetail.authorizedBy': 'Autorizada por', 'campDetail.expectedEnd': 'Fim previsto',
    'campDetail.siemResult': 'Resultado do SIEM', 'campDetail.matchingEvents': 'Eventos correspondentes', 'campDetail.queriedAt': 'Consultado em', 'campDetail.noVerdict': 'Nenhum veredito ainda.',
    'campDetail.sigmaDrafts': 'Rascunhos Sigma',

    // injects
    'injects.new': 'Novo inject', 'injects.contract': 'Contrato ThreatOps (o que de fato executa)',
    'injects.contractHelp': 'Injects nunca carregam comandos: eles só apontam para um contrato já vetado no ThreatOps.', 'injects.onlyExecutable': ' Só contratos executáveis (implant) são listados.',
    'injects.id': 'Id', 'injects.techniqueId': 'Id da técnica', 'injects.techniqueName': 'Nome da técnica', 'injects.description': 'Descrição',
    'injects.expectedEvents': 'Eventos esperados no SIEM (separados por vírgula)', 'injects.window': 'Janela de detecção (s)', 'injects.targetOs': 'SO alvo', 'injects.blast': 'Raio de impacto',
    'injects.blastMedium': 'médio (precisa de aprovação para rodar)',
    'injects.startUnapproved': 'Novos injects começam <b>não aprovados</b>. Um revisor diferente de você precisa aprová-los antes que o agente ou qualquer pessoa os execute.',
    'injects.create': 'Criar inject', 'injects.approvedBy': 'aprovado por {by}', 'injects.approved': 'aprovado', 'injects.pending': 'aguardando aprovação',
    'injects.runsContract': 'contrato ThreatOps', 'injects.notMapped': 'não mapeado', 'injects.custom': 'custom · {by}', 'injects.catalogFile': 'arquivo do catálogo',
    'injects.deleteConfirm': 'Excluir inject {id}?', 'injects.empty': 'Nenhum inject no catálogo ainda.',

    // cobertura
    'coverage.noHosts': 'Nenhum host no escopo canário ainda.', 'coverage.noInjects': 'Nenhum inject aprovado se aplica a este host.',
    'coverage.cellsSummary': '{platform} · {total} células (técnica × fonte de dados) · {pct}% cobertas', 'coverage.openN': '{n} abertas',
    'coverage.testedAt': ' · testado {when}', 'coverage.validUntil': ' · válido até {when}',
    'coverage.exportStix': 'Exportar STIX 2.1',
    'coverage.help': 'Um bloco com anel ainda tem célula aberta: o agente de missão trabalha por elas (nunca medidas primeiro, depois expiradas, depois lacunas conhecidas após um intervalo). Células detectadas só voltam a ser oferecidas quando expiram. Execuções inconclusivas e dry runs nunca alteram uma célula.',

    // técnicas
    'tech.legendDetected': 'Detectado', 'tech.legendPartial': 'Parcial', 'tech.legendMiss': 'Não detectado', 'tech.legendUntested': 'Não testado',
    'tech.help': 'Baseado na campanha conclusiva mais recente de cada técnica (das últimas 200 concluídas). Execuções inconclusivas nunca colorem uma célula.',

    // lacunas
    'gaps.byType': 'Lacunas abertas por tipo', 'gaps.noProven': 'Técnicas sem cobertura comprovada',

    // sigma
    'sigma.missingId': 'ID de regra ausente', 'sigma.neverDeploys': 'O CyclOps nunca implanta regras. “Promover” apenas registra o pull request que uma pessoa abriu no seu repositório de detecção.',
    'sigma.generatedBy': 'gerada por {by}', 'sigma.reviewedBy': ' · revisada por {by}', 'sigma.pullRequest': 'pull request', 'sigma.ruleDraft': 'Regra Sigma (rascunho)',
    'sigma.rejectTitle': 'Rejeitar regra', 'sigma.promoteTitle': 'Promover regra', 'sigma.reason': 'Motivo', 'sigma.prUrl': 'URL do pull request (https)', 'sigma.empty': 'Nenhuma regra Sigma ainda.',

    // retestes
    'retests.fixed': 'Corrigidas', 'retests.stillOpen': 'Ainda abertas', 'retests.meanTime': 'Tempo médio para fechar', 'retests.regressions': 'Regressões',
    'retests.empty': 'Nenhum reteste ainda. Um reteste é agendado automaticamente quando uma regra Sigma é promovida: o mesmo inject é medido de novo no mesmo host após um atraso de implantação.',
    'retests.retestNow': 'Retestar agora', 'retests.campaign': 'campanha',
    'retests.help': 'Retestes passam pelo mesmo escopo, catálogo aprovado e gate de aprovação de qualquer campanha. Só um veredito detectado de uma execução real fecha uma lacuna; dry runs e resultados inconclusivos nunca fecham. Raio de impacto alto nunca é retestado sem supervisão.',

    // lista de missões
    'missions.new': 'Nova missão',
    'missions.intro': 'Uma missão dá ao agente um objetivo e um orçamento. Ela encadeia injects aprovados em um host canário, lê o veredito do SIEM de cada um e decide o próximo, até o objetivo ser coberto ou o orçamento acabar. Injects de raio médio ainda precisam da aprovação de um revisor.',
    'missions.dry': '(dry)', 'missions.empty': 'Nenhuma missão ainda.',

    // nova missão
    'missionNew.goal': 'Objetivo', 'missionNew.goalPlaceholder': 'ex.: Medir nossa detecção de técnicas de execução e descoberta neste host',
    'missionNew.targetHost': 'Host alvo (apenas canário)', 'missionNew.modeExecute': 'execução — dispara injects no host canário', 'missionNew.modeMeasure': 'medição — só consulta o SIEM, nada é disparado',
    'missionNew.dryRun': 'Dry run (nada é enviado ao ThreatOps)', 'missionNew.budget': 'Orçamento (limites rígidos)',
    'missionNew.maxSteps': 'Máx. de passos', 'missionNew.maxMinutes': 'Máx. de minutos', 'missionNew.repeats': 'Repetições / inject', 'missionNew.highestBlast': 'Maior raio de impacto que o agente pode escolher',
    'missionNew.blastLow': 'baixo — roda sem aprovação adicional', 'missionNew.blastMedium': 'médio — cada passo médio aguarda um revisor', 'missionNew.blastNote': 'Injects de raio de impacto alto nunca são escolhidos de forma autônoma.',
    'missionNew.willExecute': 'O agente vai executar de fato simulações aprovadas em {host} até o objetivo ser coberto ou o orçamento acabar. Você pode abortar a qualquer momento.', 'missionNew.start': 'Iniciar missão',

    // detalhe da missão
    'missionDetail.title': 'Missão', 'missionDetail.invalidId': 'id de missão inválido',
    'missionDetail.abortConfirm': 'Abortar esta missão? A campanha atual também é abortada; uma simulação já iniciada no ThreatOps não pode ser cancelada.',
    'missionDetail.dryRun': ' · dry run', 'missionDetail.plannerBy': 'planejador', 'missionDetail.host': 'host', 'missionDetail.byUser': 'por {by}',
    'missionDetail.stopped': 'Parada: {reason}', 'missionDetail.summary': 'Resumo: {summary}',
    'missionDetail.plannerCalls': 'Chamadas ao planejador', 'missionDetail.rejected': 'Decisões rejeitadas', 'missionDetail.maxBlast': 'Raio máx.', 'missionDetail.llmTokens': 'Tokens de LLM',
    'missionDetail.stepInProgress': 'Um passo está em andamento. Se estiver aguardando um revisor, ele aparece em Aprovações.',
    'missionDetail.evidenceGraph': 'Grafo de evidências', 'missionDetail.decisions': 'Decisões', 'missionDetail.running': 'executando…', 'missionDetail.noDecisions': 'Nenhuma decisão ainda.',

    // aprovações
    'approvals.notReviewer': 'Apenas revisores e admins podem decidir. Você pode acompanhar o status aqui.', 'approvals.empty': 'Nada aguardando aprovação.',
    'approvals.expiresIn': 'expira em {left}', 'approvals.expired': 'expirada', 'approvals.requestedBy': 'Solicitada por {by} · {at}', 'approvals.viewCampaign': 'Ver campanha',
    'approvals.ownRequest': 'Você solicitou isto; outra pessoa precisa decidir.', 'approvals.rejectTitle': 'Rejeitar aprovação', 'approvals.reasonRequired': 'Motivo (obrigatório)',

    // auditoria
    'audit.verify': 'Verificar cadeia', 'audit.valid': 'Cadeia válida ({n} entradas verificadas).', 'audit.broken': 'Cadeia QUEBRADA na seq {seq}. Trate o log de auditoria como adulterado e escale.',
    'audit.entityId': 'id da entidade',

    // configurações
    'settings.adminOnly': 'As configurações estão disponíveis apenas para administradores.',
    'settings.readonly': 'As configurações são somente leitura aqui, por decisão de projeto. O escopo canário, os segredos e a política de aprovação são definidos na configuração de implantação e exigem reinício, então uma sessão sequestrada nunca consegue ampliar o que o CyclOps pode tocar.',
    'settings.connections': 'Conexões', 'settings.scope': 'Escopo', 'settings.connectivity': 'Conectividade', 'settings.testConnections': 'Testar conexões',
    'settings.baseUrl': 'URL base', 'settings.apiKey': 'Chave de API', 'settings.timeout': 'Timeout', 'settings.maxRetries': 'Máx. de tentativas',
    'settings.user': 'Usuário', 'settings.pwd': 'Senha', 'settings.rateLimit': 'Limite de taxa', 'settings.configured': 'configurado', 'settings.missing': 'ausente',
    'settings.canaryScope': 'Escopo canário', 'settings.hosts': 'Hosts', 'settings.users': 'Usuários', 'settings.maxEvents': 'Máx. de eventos / campanha',
    'settings.ok': 'OK', 'settings.failed': 'FALHOU', 'settings.seeServerLogs': ' — {error} (ver logs do servidor)',
  },
} as const

export type Key = keyof (typeof messages)['en']

// translate looks the key up in the requested language, falling back to English
// and then to the key itself. {name} placeholders are replaced from params.
export function translate(lang: Lang, key: string, params?: Params): string {
  const table = messages[lang] as Record<string, string>
  const raw = table[key] ?? (messages.en as Record<string, string>)[key] ?? key
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (m, k) => (k in params ? String(params[k]) : m))
}
