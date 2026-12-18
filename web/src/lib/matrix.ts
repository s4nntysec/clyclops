import type { Campaign, Inject, Verdict } from './types'

export type Cell = 'detected' | 'partial' | 'miss' | 'untested'
export interface MatrixTechnique {
  technique_id: string; name: string; cell: Cell; last_campaign: string | null; mttd: number | null
}
export interface MatrixColumn { tactic: string; techniques: MatrixTechnique[] }

const SEVERITY: Record<Cell, number> = { miss: 3, partial: 2, detected: 1, untested: 0 }

// Colour of a technique = its most recent CONCLUSIVE campaign (inconclusive and
// non-measured runs say nothing about detection, so they never colour a cell).
export function buildMatrix(injects: Inject[], campaigns: Campaign[]): MatrixColumn[] {
  const latest = new Map<string, Campaign>()
  for (const c of campaigns) {
    if (c.status !== 'completed' || !c.verdict || c.verdict === 'inconclusive') continue
    const prev = latest.get(c.technique_id)
    if (!prev || Date.parse(c.created_at) > Date.parse(prev.created_at)) latest.set(c.technique_id, c)
  }
  const cols = new Map<string, Map<string, MatrixTechnique>>()
  for (const inj of injects) {
    if (!inj.approved) continue
    const col = cols.get(inj.tactic) ?? new Map<string, MatrixTechnique>()
    cols.set(inj.tactic, col)
    if (col.has(inj.technique_id)) continue
    const c = latest.get(inj.technique_id)
    col.set(inj.technique_id, {
      technique_id: inj.technique_id, name: inj.technique_name,
      cell: c ? (c.verdict as Verdict as Cell) : 'untested',
      last_campaign: c?.id ?? null, mttd: c?.mttd_seconds ?? null,
    })
  }
  return [...cols.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([tactic, m]) => ({
      tactic,
      techniques: [...m.values()].sort((a, b) => SEVERITY[b.cell] - SEVERITY[a.cell] || a.technique_id.localeCompare(b.technique_id)),
    }))
}
