// pct renders a rate in [0,1]. null means "no conclusive data" and is shown as
// an em dash: it must never be confused with a real 0%.
export function pct(rate: number | null | undefined): string {
  return rate === null || rate === undefined ? '—' : `${Math.round(rate * 1000) / 10}%`
}

export function seconds(s: number | null | undefined): string {
  if (s === null || s === undefined) return '—'
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  return `${m}m ${s % 60}s`
}

export function countdown(expiresAt: string, now: number): string {
  const ms = Date.parse(expiresAt) - now
  if (Number.isNaN(ms)) return '—'
  if (ms <= 0) return 'expired'
  const t = Math.floor(ms / 1000)
  const h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60
  return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${s}s` : `${s}s`
}

export function isHttpsUrl(v: string): boolean {
  try {
    const u = new URL(v.trim())
    return u.protocol === 'https:' && u.host !== '' && u.username === '' && u.password === ''
  } catch { return false }
}

export function dt(s: string | null | undefined): string {
  if (!s) return '—'
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString()
}
