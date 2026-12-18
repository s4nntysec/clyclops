import { describe, expect, it } from 'vitest'
import { initialLive, reduceLive, timeline } from './reducers'
import type { SSEEvent } from './types'

const st = (status: any, extra: object = {}): SSEEvent => ({ type: 'status', data: { status, ...extra } })

describe('reduceLive', () => {
  it('folds status/gap/sigma/done', () => {
    let s = reduceLive(initialLive, st('running', { t0: 'T' }))
    s = reduceLive(s, st('completed', { verdict: 'miss', mttd_seconds: 9 }))
    s = reduceLive(s, { type: 'gap', data: { gap_type: 'rule_gap', technique_id: 'T1' } })
    s = reduceLive(s, { type: 'sigma', data: { sigma_rule_id: 'r', title: 't', status: 'draft' } })
    s = reduceLive(s, { type: 'done', data: {} })
    expect(s).toMatchObject({ status: 'completed', verdict: 'miss', mttd: 9, t0: 'T', done: true })
    expect(s.gaps).toHaveLength(1)
    expect(s.sigma).toHaveLength(1)
  })
  it('never moves a finished campaign back to running (reconnect replay)', () => {
    let s = reduceLive(initialLive, st('completed', { verdict: 'detected' }))
    s = reduceLive(s, st('running'))
    expect(s.status).toBe('completed')
  })
  it('is idempotent for replayed gaps and updates a sigma rule in place', () => {
    const g: SSEEvent = { type: 'gap', data: { gap_type: 'rule_gap', technique_id: 'T1' } }
    let s = reduceLive(reduceLive(initialLive, g), g)
    expect(s.gaps).toHaveLength(1)
    s = reduceLive(s, { type: 'sigma', data: { sigma_rule_id: 'r', title: 't', status: 'draft' } })
    s = reduceLive(s, { type: 'sigma', data: { sigma_rule_id: 'r', title: 't', status: 'approved' } })
    expect(s.sigma).toEqual([{ sigma_rule_id: 'r', title: 't', status: 'approved' }])
  })
  it('keeps the verdict when a later status omits it', () => {
    let s = reduceLive(initialLive, st('completed', { verdict: 'partial' }))
    s = reduceLive(s, st('completed'))
    expect(s.verdict).toBe('partial')
  })
})

describe('timeline', () => {
  const states = (s: ReturnType<typeof timeline>) => s.map((x) => x.state)
  it('starts at planned', () => {
    expect(states(timeline(initialLive))).toEqual(['active', 'pending', 'pending', 'pending', 'pending'])
  })
  it('running', () => {
    expect(states(timeline(reduceLive(initialLive, st('running', { t0: 'T' }))))).toEqual(['done', 'active', 'pending', 'pending', 'pending'])
  })
  it('detected has no gap or sigma step', () => {
    let s = reduceLive(initialLive, st('completed', { verdict: 'detected' }))
    s = reduceLive(s, { type: 'done', data: {} })
    expect(states(timeline(s))).toEqual(['done', 'done', 'done', 'skipped', 'skipped'])
  })
  it('miss with gap and sigma completes the chain', () => {
    let s = reduceLive(initialLive, st('completed', { verdict: 'miss' }))
    s = reduceLive(s, { type: 'gap', data: { gap_type: 'rule_gap', technique_id: 'T1' } })
    s = reduceLive(s, { type: 'sigma', data: { sigma_rule_id: 'r', title: 't', status: 'draft' } })
    expect(states(timeline(s))).toEqual(['done', 'done', 'done', 'done', 'done'])
  })
  it('aborted before start skips running; error after start does not', () => {
    expect(states(timeline(reduceLive(initialLive, st('aborted'))))[1]).toBe('skipped')
    expect(states(timeline(reduceLive(initialLive, st('error', { t0: 'T' }))))).toEqual(['done', 'done', 'failed', 'pending', 'pending'])
  })
})
