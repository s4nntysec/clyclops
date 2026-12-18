'use client'
import { useT } from './providers'
import type { GapType } from '@/lib/types'

export const GAP_COLORS: Record<GapType, string> = {
  telemetry_gap: 'hsl(0 78% 62%)', rule_gap: 'hsl(25 95% 58%)', rule_silent: 'hsl(48 95% 58%)', tuning_gap: 'hsl(203 100% 60%)',
}
const ORDER: GapType[] = ['telemetry_gap', 'rule_gap', 'rule_silent', 'tuning_gap']

// Bar breakdown (accessible, no chart lib). Counts are open (unresolved) gaps.
export function GapBreakdown({ counts }: { counts: Partial<Record<GapType, number>> }) {
  const t = useT()
  const total = ORDER.reduce((n, k) => n + (counts[k] ?? 0), 0)
  if (total === 0) return <p className="text-sm text-muted-foreground">{t('common.noData')}</p>
  return (
    <ul className="space-y-2">
      {ORDER.map((k) => {
        const n = counts[k] ?? 0
        return (
          <li key={k} className="text-sm">
            <div className="mb-0.5 flex justify-between"><span>{t(`gap.${k}`)}</span><span className="tabular-nums">{n}</span></div>
            <div className="h-2 rounded bg-muted"><div className="h-2 rounded" style={{ width: `${(n / total) * 100}%`, background: GAP_COLORS[k] }} /></div>
          </li>
        )
      })}
    </ul>
  )
}

export function GapDonut({ counts }: { counts: Partial<Record<GapType, number>> }) {
  const total = ORDER.reduce((n, k) => n + (counts[k] ?? 0), 0)
  const r = 40, c = 2 * Math.PI * r
  let off = 0
  return (
    <svg viewBox="0 0 110 110" className="h-32 w-32" role="img" aria-label={`${total} open gaps`}>
      <circle cx="55" cy="55" r={r} fill="none" stroke="hsl(var(--muted))" strokeWidth="14" />
      {total > 0 && ORDER.map((k) => {
        const len = ((counts[k] ?? 0) / total) * c
        const el = <circle key={k} cx="55" cy="55" r={r} fill="none" stroke={GAP_COLORS[k]} strokeWidth="14"
          strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-off} transform="rotate(-90 55 55)" />
        off += len
        return len > 0 ? el : null
      })}
      <text x="55" y="60" textAnchor="middle" className="fill-foreground text-lg font-semibold">{total}</text>
    </svg>
  )
}
