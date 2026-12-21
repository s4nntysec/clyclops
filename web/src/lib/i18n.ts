export type Lang = 'en' | 'pt-BR'

export const messages = {
  en: {
    'nav.dashboard': 'Dashboard', 'nav.campaigns': 'Campaigns', 'nav.techniques': 'Techniques', 'nav.coverage': 'Coverage', 'nav.retests': 'Retests', 'nav.gaps': 'Gaps',
    'nav.sigma': 'Sigma rules', 'nav.approvals': 'Approvals', 'nav.audit': 'Audit', 'nav.missions': 'Missions', 'nav.injects': 'Injects', 'nav.settings': 'Settings',
    'auth.login': 'Sign in', 'auth.logout': 'Sign out', 'auth.username': 'Username', 'auth.password': 'Password',
    'common.noData': 'No data', 'common.loading': 'Loading…', 'common.cancel': 'Cancel', 'common.confirm': 'Confirm',
    'verdict.detected': 'Detected', 'verdict.partial': 'Partial', 'verdict.miss': 'Miss', 'verdict.inconclusive': 'Inconclusive',
    'status.planned': 'Planned', 'status.running': 'Running', 'status.completed': 'Completed', 'status.aborted': 'Aborted', 'status.error': 'Error',
    'gap.telemetry_gap': 'Telemetry gap', 'gap.rule_gap': 'Rule gap', 'gap.rule_silent': 'Rule silent', 'gap.tuning_gap': 'Tuning gap',
    'step.planned': 'Planned', 'step.running': 'Running', 'step.verdict': 'Verdict', 'step.gap': 'Gap', 'step.sigma': 'Sigma draft',
  },
  'pt-BR': {
    'nav.dashboard': 'Painel', 'nav.campaigns': 'Campanhas', 'nav.techniques': 'Técnicas', 'nav.coverage': 'Cobertura', 'nav.retests': 'Retestes', 'nav.gaps': 'Lacunas',
    'nav.sigma': 'Regras Sigma', 'nav.approvals': 'Aprovações', 'nav.audit': 'Auditoria', 'nav.missions': 'Missões', 'nav.injects': 'Injects', 'nav.settings': 'Configurações',
    'auth.login': 'Entrar', 'auth.logout': 'Sair', 'auth.username': 'Usuário', 'auth.password': 'Senha',
    'common.noData': 'Sem dados', 'common.loading': 'Carregando…', 'common.cancel': 'Cancelar', 'common.confirm': 'Confirmar',
    'verdict.detected': 'Detectado', 'verdict.partial': 'Parcial', 'verdict.miss': 'Não detectado', 'verdict.inconclusive': 'Inconclusivo',
    'status.planned': 'Planejada', 'status.running': 'Em execução', 'status.completed': 'Concluída', 'status.aborted': 'Abortada', 'status.error': 'Erro',
    'gap.telemetry_gap': 'Lacuna de telemetria', 'gap.rule_gap': 'Lacuna de regra', 'gap.rule_silent': 'Regra silenciosa', 'gap.tuning_gap': 'Lacuna de ajuste',
    'step.planned': 'Planejada', 'step.running': 'Executando', 'step.verdict': 'Veredito', 'step.gap': 'Lacuna', 'step.sigma': 'Rascunho Sigma',
  },
} as const

export type Key = keyof (typeof messages)['en']

export function translate(lang: Lang, key: string): string {
  const table = messages[lang] as Record<string, string>
  return table[key] ?? (messages.en as Record<string, string>)[key] ?? key
}
