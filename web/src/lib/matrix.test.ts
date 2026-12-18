import { describe, expect, it } from 'vitest'
import { buildMatrix } from './matrix'
import type { Campaign, Inject } from './types'

const inj = (id: string, tech: string, tactic: string, approved = true): Inject => ({
  id, technique_id: tech, technique_name: tech, tactic, description: '', data_sources: [], expected_event_ids: [],
  detection_window_seconds: 60, blast_radius: 'low', approved, cost_estimate: 'low',
})
const camp = (tech: string, verdict: Campaign['verdict'], at: string, status: Campaign['status'] = 'completed'): Campaign => ({
  id: tech + at, technique_id: tech, inject_id: 'i', target_host: 'h', target_user: null, status, mode: 'execute',
  initiated_by: 'u', authorized_by: null, t0: null, t_expected_end: null, verdict, mttd_seconds: 5, created_at: at, updated_at: at,
})

describe('buildMatrix', () => {
  const injects = [inj('a', 'T1', 'execution'), inj('b', 'T2', 'execution'), inj('c', 'T3', 'impact'), inj('d', 'T4', 'impact', false)]
  it('uses the latest conclusive campaign and ignores inconclusive/unfinished ones', () => {
    const m = buildMatrix(injects, [
      camp('T1', 'miss', '2026-01-01T00:00:00Z'),
      camp('T1', 'detected', '2026-02-01T00:00:00Z'),
      camp('T1', 'inconclusive', '2026-03-01T00:00:00Z'),
      camp('T2', 'miss', '2026-03-01T00:00:00Z', 'error'),
    ])
    const exec = m.find((c) => c.tactic === 'execution')!
    expect(exec.techniques.find((t) => t.technique_id === 'T1')).toMatchObject({ cell: 'detected', mttd: 5 })
    expect(exec.techniques.find((t) => t.technique_id === 'T2')!.cell).toBe('untested')
  })
  it('hides unapproved injects, groups by tactic and sorts worst first', () => {
    const m = buildMatrix(injects, [camp('T2', 'miss', '2026-01-01T00:00:00Z'), camp('T1', 'detected', '2026-01-01T00:00:00Z')])
    expect(m.map((c) => c.tactic)).toEqual(['execution', 'impact'])
    expect(m[0].techniques.map((t) => t.technique_id)).toEqual(['T2', 'T1'])
    expect(m[1].techniques.map((t) => t.technique_id)).toEqual(['T3'])
  })
  it('does not duplicate a technique that has two injects', () => {
    expect(buildMatrix([inj('a', 'T1', 'x'), inj('b', 'T1', 'x')], [])[0].techniques).toHaveLength(1)
  })
})
