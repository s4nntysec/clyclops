import { describe, expect, it } from 'vitest'
import { countdown, isHttpsUrl, pct, seconds } from './format'
import { toQueryString } from './api'

describe('format', () => {
  it('null rate is a dash, zero is 0%', () => {
    expect(pct(null)).toBe('—')
    expect(pct(0)).toBe('0%')
    expect(pct(0.8567)).toBe('85.7%')
  })
  it('seconds', () => {
    expect(seconds(null)).toBe('—')
    expect(seconds(59)).toBe('59s')
    expect(seconds(125)).toBe('2m 5s')
  })
  it('countdown', () => {
    const now = Date.parse('2026-01-01T00:00:00Z')
    expect(countdown('2025-12-31T23:59:00Z', now)).toBe('expired')
    expect(countdown('2026-01-01T00:00:30Z', now)).toBe('30s')
    expect(countdown('2026-01-01T00:05:10Z', now)).toBe('5m 10s')
    expect(countdown('2026-01-01T03:10:00Z', now)).toBe('3h 10m')
    expect(countdown('garbage', now)).toBe('—')
  })
  it('only https URLs without credentials are accepted', () => {
    expect(isHttpsUrl('https://git.example/pr/1')).toBe(true)
    for (const bad of ['http://x.example', 'javascript:alert(1)', 'https://u:p@x.example', '', 'not a url']) expect(isHttpsUrl(bad)).toBe(false)
  })
  it('query strings skip empty values and encode the rest', () => {
    expect(toQueryString({ a: 1, b: '', c: undefined, d: 'x y' })).toBe('?a=1&d=x+y')
    expect(toQueryString()).toBe('')
  })
})
