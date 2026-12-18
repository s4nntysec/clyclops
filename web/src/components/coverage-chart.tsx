'use client'
import { pct } from '@/lib/format'
import type { TrendPoint } from '@/lib/types'

// Gauge for a rate in [0,1]; null renders an empty ring and "No data", never 0%.
export function RateGauge({ rate }: { rate: number | null }) {
  const r = 44, c = 2 * Math.PI * r
  const filled = rate === null ? 0 : Math.max(0, Math.min(1, rate)) * c
  return (
    <svg viewBox="0 0 110 110" className="h-32 w-32" role="img" aria-label={rate === null ? 'No data' : `Detection rate ${pct(rate)}`}>
      <circle cx="55" cy="55" r={r} fill="none" stroke="hsl(var(--muted))" strokeWidth="10" />
      {rate !== null && (
        <circle cx="55" cy="55" r={r} fill="none" stroke={rate >= 0.8 ? 'hsl(var(--success))' : rate >= 0.5 ? 'hsl(var(--warning))' : 'hsl(var(--destructive))'} strokeWidth="10"
          strokeDasharray={`${filled} ${c}`} strokeLinecap="round" transform="rotate(-90 55 55)" />
      )}
      <text x="55" y="60" textAnchor="middle" className="fill-foreground text-lg font-semibold">{pct(rate)}</text>
    </svg>
  )
}

// Line chart of a rate over time. Buckets without data (null) break the line
// instead of being drawn as 0%.
export function TrendChart({ points }: { points: TrendPoint[] }) {
  const W = 600, H = 160, P = 24
  if (points.length === 0 || points.every((p) => p.value === null)) return <p className="text-sm text-muted-foreground">No data</p>
  const x = (i: number) => P + (points.length === 1 ? (W - 2 * P) / 2 : (i * (W - 2 * P)) / (points.length - 1))
  const y = (v: number) => H - P - v * (H - 2 * P)
  const segs: string[] = []
  let cur = ''
  points.forEach((p, i) => {
    if (p.value === null) { if (cur) segs.push(cur); cur = ''; return }
    cur += `${cur ? 'L' : 'M'}${x(i)},${y(p.value)} `
  })
  if (cur) segs.push(cur)
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="h-40 w-full" role="img" aria-label="Detection rate trend">
      {[0, 0.5, 1].map((g) => (
        <g key={g}>
          <line x1={P} x2={W - P} y1={y(g)} y2={y(g)} stroke="hsl(var(--muted))" />
          <text x={2} y={y(g) + 4} className="fill-muted-foreground text-[10px]">{g * 100}%</text>
        </g>
      ))}
      {segs.map((d, i) => <path key={i} d={d} fill="none" stroke="hsl(var(--accent))" strokeWidth="2" />)}
      {points.map((p, i) => p.value !== null && (
        <circle key={i} cx={x(i)} cy={y(p.value)} r="3" fill="hsl(var(--accent))"><title>{`${new Date(p.start).toLocaleDateString()}: ${pct(p.value)} (${p.samples})`}</title></circle>
      ))}
    </svg>
  )
}
