import type { CellState, CoverageCell } from './types'

export interface CoverageTechnique {
  technique_id: string; name: string
  /** Worst state across the technique's data-source cells. */
  state: CellState
  open: boolean
  cells: CoverageCell[]
}
export interface CoverageColumn { tactic: string; techniques: CoverageTechnique[] }

// A technique tile shows its worst cell: a single gap or expired measurement
// must not hide behind detected siblings, and "partly untested" beats "all detected".
const SEVERITY: Record<CellState, number> = { tested_gap: 4, stale: 3, untested: 2, fixed: 1, tested_detected: 0 }

export function worstState(cells: CoverageCell[]): CellState {
  let w: CellState = 'tested_detected'
  let first = true
  for (const c of cells) {
    if (first || SEVERITY[c.state] > SEVERITY[w]) w = c.state
    first = false
  }
  return w
}

// Groups one host's cells into tactic columns (kill-chain order from the API,
// unknown tactics last) with one tile per technique, worst first.
export function buildHostMatrix(cells: CoverageCell[], tacticOrder: string[]): CoverageColumn[] {
  const byTactic = new Map<string, Map<string, CoverageCell[]>>()
  for (const c of cells) {
    const col = byTactic.get(c.tactic) ?? new Map<string, CoverageCell[]>()
    byTactic.set(c.tactic, col)
    col.set(c.technique_id, [...(col.get(c.technique_id) ?? []), c])
  }
  const rank = (t: string) => { const i = tacticOrder.indexOf(t); return i < 0 ? tacticOrder.length : i }
  return [...byTactic.entries()]
    .sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b))
    .map(([tactic, techs]) => ({
      tactic,
      techniques: [...techs.entries()]
        .map(([technique_id, cs]): CoverageTechnique => ({
          technique_id, name: cs[0].technique_name, state: worstState(cs), open: cs.some((c) => c.open),
          cells: [...cs].sort((a, b) => a.data_source.localeCompare(b.data_source)),
        }))
        .sort((a, b) => SEVERITY[b.state] - SEVERITY[a.state] || a.technique_id.localeCompare(b.technique_id)),
    }))
}
