import { describe, expect, it } from 'vitest'
import { buildHostMatrix, worstState } from './coverage'
import type { CellState, CoverageCell } from './types'

const cell = (tech: string, tactic: string, ds: string, state: CellState, open = false): CoverageCell => ({
  host: 'h', technique_id: tech, technique_name: tech + '-name', tactic, data_source: ds, state, attempts: 0, inject_ids: ['i'], open,
})
const ORDER = ['execution', 'persistence', 'discovery']

describe('worstState', () => {
  it('a gap or expired cell is never hidden by detected siblings', () => {
    expect(worstState([cell('T', 'x', 'a', 'tested_detected'), cell('T', 'x', 'b', 'tested_gap')])).toBe('tested_gap')
    expect(worstState([cell('T', 'x', 'a', 'tested_detected'), cell('T', 'x', 'b', 'stale')])).toBe('stale')
    expect(worstState([cell('T', 'x', 'a', 'tested_detected'), cell('T', 'x', 'b', 'untested')])).toBe('untested')
    expect(worstState([cell('T', 'x', 'a', 'tested_detected'), cell('T', 'x', 'b', 'fixed')])).toBe('fixed')
    expect(worstState([cell('T', 'x', 'a', 'tested_detected')])).toBe('tested_detected')
  })
})

describe('buildHostMatrix', () => {
  const cells = [
    cell('T1033', 'discovery', 'p', 'tested_detected'),
    cell('T1059', 'execution', 'p', 'tested_detected'), cell('T1059', 'execution', 's', 'tested_gap', false),
    cell('T1087', 'discovery', 'p', 'untested', true),
    cell('T9', 'weird', 'p', 'untested', true),
  ]
  it('orders tactics by kill chain with unknown ones last', () => {
    expect(buildHostMatrix(cells, ORDER).map((c) => c.tactic)).toEqual(['execution', 'discovery', 'weird'])
  })
  it('one tile per technique, worst first, keeping every data-source cell', () => {
    const disc = buildHostMatrix(cells, ORDER).find((c) => c.tactic === 'discovery')!
    expect(disc.techniques.map((t) => t.technique_id)).toEqual(['T1087', 'T1033'])
    const exec = buildHostMatrix(cells, ORDER)[0].techniques[0]
    expect(exec).toMatchObject({ technique_id: 'T1059', state: 'tested_gap', name: 'T1059-name' })
    expect(exec.cells.map((c) => c.data_source)).toEqual(['p', 's'])
  })
  it('a tile is open when any of its cells is open', () => {
    const t = buildHostMatrix([cell('T', 'execution', 'a', 'tested_detected'), cell('T', 'execution', 'b', 'untested', true)], ORDER)[0].techniques[0]
    expect(t.open).toBe(true)
  })
  it('handles an empty host', () => { expect(buildHostMatrix([], ORDER)).toEqual([]) })
})
