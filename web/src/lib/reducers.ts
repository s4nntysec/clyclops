import type { CampaignStatus, GapType, SigmaStatus, SSEEvent, Verdict } from './types'

// Live state of one campaign, folded from SSE events.
export interface LiveState {
  status: CampaignStatus | null
  verdict: Verdict | null
  mttd: number | null
  t0: string | null
  gaps: { gap_type: GapType; technique_id: string }[]
  sigma: { sigma_rule_id: string; title: string; status: SigmaStatus }[]
  done: boolean
}

export const initialLive: LiveState = { status: null, verdict: null, mttd: null, t0: null, gaps: [], sigma: [], done: false }

const TERMINAL: CampaignStatus[] = ['completed', 'aborted', 'error']

// A terminal status is never overwritten by a late/duplicate "running"
// (EventSource reconnects replay a snapshot), and gaps/sigma are de-duplicated
// for the same reason.
export function reduceLive(s: LiveState, e: SSEEvent): LiveState {
  switch (e.type) {
    case 'status': {
      if (s.status && TERMINAL.includes(s.status) && !TERMINAL.includes(e.data.status)) return s
      return {
        ...s,
        status: e.data.status,
        verdict: e.data.verdict ?? s.verdict,
        mttd: e.data.mttd_seconds ?? s.mttd,
        t0: e.data.t0 ?? s.t0,
      }
    }
    case 'gap':
      if (s.gaps.some((g) => g.gap_type === e.data.gap_type && g.technique_id === e.data.technique_id)) return s
      return { ...s, gaps: [...s.gaps, e.data] }
    case 'sigma':
      if (s.sigma.some((x) => x.sigma_rule_id === e.data.sigma_rule_id)) {
        return { ...s, sigma: s.sigma.map((x) => (x.sigma_rule_id === e.data.sigma_rule_id ? e.data : x)) }
      }
      return { ...s, sigma: [...s.sigma, e.data] }
    case 'done':
      return { ...s, done: true }
  }
}

export type StepState = 'done' | 'active' | 'pending' | 'failed' | 'skipped'
export interface Step { key: string; state: StepState }

// Timeline: planned -> running -> verdict -> gap -> sigma draft.
export function timeline(s: LiveState): Step[] {
  const st = s.status
  const finished = st === 'completed'
  const failed = st === 'aborted' || st === 'error'
  const ran = st === 'running' || finished || (failed && s.t0 !== null)
  const step = (key: string, state: StepState): Step => ({ key, state })
  const gapNeeded = s.verdict === 'miss' || s.verdict === 'partial'
  return [
    step('planned', st === null ? 'active' : 'done'),
    step('running', st === 'running' ? 'active' : ran ? 'done' : failed ? 'skipped' : 'pending'),
    step('verdict', finished ? (s.verdict ? 'done' : 'skipped') : failed ? 'failed' : 'pending'),
    step('gap', s.gaps.length > 0 ? 'done' : finished && !gapNeeded ? 'skipped' : finished && s.done ? 'skipped' : 'pending'),
    step('sigma', s.sigma.length > 0 ? 'done' : finished && s.done ? 'skipped' : 'pending'),
  ]
}
