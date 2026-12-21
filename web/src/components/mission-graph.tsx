'use client'
import { useMemo, useState } from 'react'
import type { GraphNode, MissionGraph } from '@/lib/types'

const COLS: GraphNode['type'][] = ['mission', 'step', 'verdict', 'gap', 'sigma']
const COL_LABEL: Record<string, string> = { mission: 'Mission', step: 'Inject run', verdict: 'SIEM verdict', gap: 'Gap', sigma: 'Sigma draft' }
const W = 168, H = 44, GX = 70, GY = 16, PAD = 12

const FILL: Record<string, string> = {
  detected: '#16a34a', partial: '#d97706', miss: '#dc2626', inconclusive: '#6b7280', dry_run: '#6b7280', error: '#dc2626', skipped: '#6b7280',
  completed: '#16a34a', running: '#2563eb', exhausted: '#d97706', aborted: '#6b7280',
  telemetry_gap: '#dc2626', rule_gap: '#d97706', rule_silent: '#d97706', tuning_gap: '#ca8a04',
  draft: '#2563eb', pending_review: '#d97706', approved: '#16a34a', promoted: '#16a34a', rejected: '#dc2626',
}

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s)
const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(', ') : '—')

function Evidence({ n }: { n: GraphNode }) {
  const d = n.data ?? {}
  const rows: [string, string][] = []
  if (n.type === 'verdict') {
    rows.push(['Expected events', list(d.event_ids)], ['Found', list(d.found_ids)], ['Missing', list(d.missing_ids)],
      ['Window', `${d.window_seconds ?? '—'} s`], ['MTTD', d.mttd_seconds == null ? '—' : `${d.mttd_seconds} s`],
      ['Host', String(d.target_host ?? '—')], ['Matched events', String(d.events_found ?? 0)],
      ['Attribution', d.attribution === 'marker' ? `Implant marker (${d.marker_events ?? 0} event(s) tied to this run)` : 'Host + time window only'], ['Reason', String(d.reason ?? '—')])
  } else if (n.type === 'step') {
    rows.push(['Why this inject', String(d.why ?? '—')], ['Technique', String(d.technique_id ?? '—')])
  } else if (n.type === 'gap') {
    rows.push(['Technique', String(d.technique_id ?? '—')], ['Description', String(d.description ?? '—')], ['Resolved', d.resolved ? 'yes' : 'no'])
  } else if (n.type === 'mission') {
    rows.push(['Host', String(d.target_host ?? '—')], ['Planner', String(d.planner ?? '—')], ['Mode', `${d.mode}${d.dry_run ? ' (dry run)' : ''}`])
  } else rows.push(['Status', n.status ?? '—'])
  const events = Array.isArray(d.events) ? (d.events as Record<string, string | boolean>[]) : []
  return (
    <div className="space-y-2 text-sm">
      <div className="font-medium">{n.label}</div>
      <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1">{rows.map(([k, v]) => (<div key={k} className="contents"><dt className="text-muted-foreground">{k}</dt><dd className="break-words">{v}</dd></div>))}</dl>
      {n.type === 'verdict' && events.length > 0 && (
        <div><div className="mb-1 text-muted-foreground">Evidence (event headers only)</div>
          <ul className="space-y-0.5 font-mono text-xs">{events.map((e, i) => <li key={i}>{e.timestamp} · {e.event_id} · {e.host}{e.user ? ` · ${e.user}` : ''}{e.marker ? ' · ✓ marker' : ''}</li>)}</ul></div>)}
      {n.type === 'verdict' && !!d.siem_query && (
        <details><summary className="cursor-pointer text-muted-foreground">SIEM query used</summary>
          <pre className="mt-1 max-h-48 overflow-auto rounded bg-muted p-2 text-xs">{String(d.siem_query)}</pre></details>)}
    </div>
  )
}

export function MissionGraphView({ graph }: { graph: MissionGraph }) {
  const [sel, setSel] = useState<string>('m')
  const layout = useMemo(() => {
    const byCol = new Map<string, GraphNode[]>()
    for (const n of graph.nodes) byCol.set(n.type, [...(byCol.get(n.type) ?? []), n])
    const pos = new Map<string, { x: number; y: number }>()
    const rows = Math.max(1, ...COLS.map((c) => byCol.get(c)?.length ?? 0))
    const height = PAD * 2 + rows * (H + GY) - GY
    COLS.forEach((c, ci) => {
      const ns = byCol.get(c) ?? []
      const total = ns.length * (H + GY) - GY
      ns.forEach((n, i) => pos.set(n.id, { x: PAD + ci * (W + GX), y: PAD + (height - PAD * 2 - total) / 2 + i * (H + GY) }))
    })
    return { pos, width: PAD * 2 + COLS.length * W + (COLS.length - 1) * GX, height }
  }, [graph])
  const node = graph.nodes.find((n) => n.id === sel) ?? graph.nodes[0]
  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_22rem]">
      <div className="overflow-x-auto rounded-lg border border-border bg-card/40 p-2">
        <svg width={layout.width} height={layout.height + 20} role="img" aria-label="Mission evidence graph">
          {COLS.map((c, i) => <text key={c} x={PAD + i * (W + GX)} y={10} fontSize={10} fill="#94a3b8">{COL_LABEL[c]}</text>)}
          <g transform="translate(0,20)">
            {graph.edges.map((e, i) => {
              const a = layout.pos.get(e.from), b = layout.pos.get(e.to)
              if (!a || !b) return null
              const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2, mx = (x1 + x2) / 2
              return <path key={i} d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" stroke="#475569" strokeWidth={1.2} />
            })}
            {graph.nodes.map((n) => {
              const p = layout.pos.get(n.id); if (!p) return null
              const color = FILL[n.status ?? ''] ?? '#334155'
              return (
                <g key={n.id} transform={`translate(${p.x},${p.y})`} onClick={() => setSel(n.id)} className="cursor-pointer" role="button" tabIndex={0}
                  onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && setSel(n.id)} aria-label={`${n.type} ${n.label}`}>
                  <rect width={W} height={H} rx={8} fill="#0b1220" stroke={n.id === sel ? '#38bdf8' : color} strokeWidth={n.id === sel ? 2.5 : 1.5} />
                  <rect width={5} height={H} rx={2} fill={color} />
                  <text x={14} y={19} fontSize={12} fill="#e2e8f0">{clip(n.label, 22)}</text>
                  <text x={14} y={34} fontSize={10} fill="#94a3b8">{n.status ?? n.type}</text>
                </g>)
            })}
          </g>
        </svg>
      </div>
      <div className="rounded-lg border border-border bg-card/60 p-3">{node ? <Evidence n={node} /> : null}</div>
    </div>
  )
}
