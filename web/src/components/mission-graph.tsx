'use client'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { GraphNode, MissionGraph } from '@/lib/types'

// Left-to-right exploration flow: mission -> inject run -> SIEM verdict -> gap -> Sigma draft.
const COLS: GraphNode['type'][] = ['mission', 'step', 'verdict', 'gap', 'sigma']
const COL_LABEL: Record<string, string> = { mission: 'Mission', step: 'Inject run', verdict: 'SIEM verdict', gap: 'Gap', sigma: 'Sigma draft' }

// One accent colour per node *type* (used in the legend and the node icon).
const TYPE_COLOR: Record<string, string> = { mission: '#6366f1', step: '#3b82f6', verdict: '#0ea5e9', gap: '#f43f5e', sigma: '#8b5cf6' }

// Status colours tint the node's left accent and the status chip.
const FILL: Record<string, string> = {
  detected: '#16a34a', partial: '#d97706', miss: '#dc2626', inconclusive: '#6b7280', dry_run: '#6b7280', error: '#dc2626', skipped: '#6b7280',
  completed: '#16a34a', running: '#2563eb', exhausted: '#d97706', aborted: '#6b7280',
  telemetry_gap: '#dc2626', rule_gap: '#d97706', rule_silent: '#d97706', tuning_gap: '#ca8a04',
  draft: '#2563eb', pending_review: '#d97706', approved: '#16a34a', promoted: '#16a34a', rejected: '#dc2626',
}

// Edge type is derived from the transition it connects — no backend change needed.
const EDGE: Record<string, { label: string; color: string }> = {
  'mission>step': { label: 'spawns', color: '#10b981' },
  'step>verdict': { label: 'yields', color: '#f59e0b' },
  'verdict>gap': { label: 'reveals', color: '#f43f5e' },
  'gap>sigma': { label: 'drafts', color: '#8b5cf6' },
}
const edgeKind = (from?: GraphNode, to?: GraphNode) => (from && to ? EDGE[`${from.type}>${to.type}`] : undefined)

// Minimal type glyphs (drawn inside the node icon chip).
const GLYPH: Record<string, string> = {
  mission: 'M4 3v12M4 3h7l-1.5 2.5L11 8H4', // flag
  step: 'M5 4l8 5-8 5V4z', // play
  verdict: 'M9 2l6 2v4c0 3.5-2.4 6.4-6 8-3.6-1.6-6-4.5-6-8V4l6-2z', // shield
  gap: 'M9 2l7 13H2L9 2zM9 7v4M9 13.2v.1', // alert triangle
  sigma: 'M5 3h5l4 4v9H5V3zM10 3v4h4', // document
}

const W = 196, H = 60, GX = 96, GY = 24, PAD = 32, HEAD = 26
const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v))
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
      <div className="flex items-center gap-2">
        <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: FILL[n.status ?? ''] ?? TYPE_COLOR[n.type] }} />
        <span className="font-medium">{n.label}</span>
        <span className="ml-auto rounded bg-muted px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-muted-foreground">{COL_LABEL[n.type]}</span>
      </div>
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

function LegendSwatch({ color, kind }: { color: string; kind: 'node' | 'edge' }) {
  return kind === 'node'
    ? <span className="inline-block h-3 w-3 rounded-[3px]" style={{ background: color }} />
    : <svg width={22} height={8} aria-hidden><line x1={1} y1={4} x2={21} y2={4} stroke={color} strokeWidth={2.5} strokeLinecap="round" /></svg>
}

export function MissionGraphView({ graph }: { graph: MissionGraph }) {
  const [sel, setSel] = useState<string>('m')
  const [view, setView] = useState({ x: 0, y: 0, k: 1 })
  const [size, setSize] = useState({ w: 800, h: 520 })
  const wrapRef = useRef<HTMLDivElement>(null)
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null)
  const fitted = useRef(false)

  const byId = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph])
  const layout = useMemo(() => {
    const byCol = new Map<string, GraphNode[]>()
    for (const n of graph.nodes) byCol.set(n.type, [...(byCol.get(n.type) ?? []), n])
    const pos = new Map<string, { x: number; y: number }>()
    const rows = Math.max(1, ...COLS.map((c) => byCol.get(c)?.length ?? 0))
    const height = PAD * 2 + HEAD + rows * (H + GY) - GY
    COLS.forEach((c, ci) => {
      const ns = byCol.get(c) ?? []
      const total = ns.length * (H + GY) - GY
      ns.forEach((n, i) => pos.set(n.id, { x: PAD + ci * (W + GX), y: PAD + HEAD + (height - PAD * 2 - HEAD - total) / 2 + i * (H + GY) }))
    })
    const cols = COLS.filter((c) => (byCol.get(c)?.length ?? 0) > 0)
    return { pos, cols, width: PAD * 2 + COLS.length * W + (COLS.length - 1) * GX, height }
  }, [graph])

  const fit = useCallback(() => {
    const k = clamp(Math.min(size.w / layout.width, size.h / layout.height) * 0.92, 0.2, 1.5)
    setView({ k, x: (size.w - layout.width * k) / 2, y: (size.h - layout.height * k) / 2 })
  }, [size, layout])

  useLayoutEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }))
    ro.observe(el)
    setSize({ w: el.clientWidth, h: el.clientHeight })
    return () => ro.disconnect()
  }, [])
  useEffect(() => { if (!fitted.current && size.w > 1) { fitted.current = true; fit() } }, [size, fit])

  // Native non-passive wheel listener so zoom never scrolls the page.
  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = el.getBoundingClientRect()
      const px = e.clientX - r.left, py = e.clientY - r.top
      setView((v) => {
        const k = clamp(v.k * Math.exp(-e.deltaY * 0.0015), 0.2, 2.5)
        const s = k / v.k
        return { k, x: px - s * (px - v.x), y: py - s * (py - v.y) }
      })
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  const zoom = (f: number) => setView((v) => {
    const k = clamp(v.k * f, 0.2, 2.5), s = k / v.k, cx = size.w / 2, cy = size.h / 2
    return { k, x: cx - s * (cx - v.x), y: cy - s * (cy - v.y) }
  })
  const onDown = (e: React.PointerEvent) => {
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }
    ;(e.target as Element).setPointerCapture?.(e.pointerId)
  }
  const onMove = (e: React.PointerEvent) => {
    const d = drag.current
    if (!d) return
    const dx = e.clientX - d.x, dy = e.clientY - d.y
    if (!d.moved && Math.hypot(dx, dy) < 3) return
    d.moved = true
    setView((v) => ({ ...v, x: d.vx + dx, y: d.vy + dy }))
  }
  const onUp = () => { drag.current = null }

  // Minimap geometry.
  const MM = { w: 168, h: 112, pad: 6 }
  const ms = Math.min((MM.w - MM.pad * 2) / layout.width, (MM.h - MM.pad * 2) / layout.height)
  const vp = { x: (-view.x) / view.k, y: (-view.y) / view.k, w: size.w / view.k, h: size.h / view.k }

  const node = byId.get(sel) ?? graph.nodes[0]
  const usedEdges = useMemo(() => {
    const set = new Set<string>()
    for (const e of graph.edges) { const k = edgeKind(byId.get(e.from), byId.get(e.to)); if (k) set.add(k.label) }
    return set
  }, [graph, byId])

  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_22rem]">
      <div
        ref={wrapRef}
        onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerLeave={onUp}
        className="relative h-[540px] touch-none select-none overflow-hidden rounded-xl border border-border bg-background"
        style={{ cursor: drag.current ? 'grabbing' : 'grab', backgroundImage: 'radial-gradient(hsl(var(--border)) 1px, transparent 1px)', backgroundSize: '22px 22px' }}
      >
        {/* Legend */}
        <div className="pointer-events-none absolute left-3 top-3 z-10 rounded-lg border border-border bg-card/85 px-3 py-2 text-xs backdrop-blur">
          <div className="mb-1.5 flex flex-wrap gap-x-3 gap-y-1">
            {COLS.map((c) => <span key={c} className="inline-flex items-center gap-1.5"><LegendSwatch kind="node" color={TYPE_COLOR[c]} />{COL_LABEL[c]}</span>)}
          </div>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">
            {Object.values(EDGE).filter((e) => usedEdges.has(e.label)).map((e) => (
              <span key={e.label} className="inline-flex items-center gap-1.5"><LegendSwatch kind="edge" color={e.color} />{e.label}</span>))}
          </div>
        </div>

        <svg width={size.w} height={size.h} role="img" aria-label="Mission exploration graph">
          <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
            {/* column headers */}
            {layout.cols.map((c) => {
              const ci = COLS.indexOf(c)
              return <text key={c} x={PAD + ci * (W + GX)} y={PAD} fontSize={11} className="fill-muted-foreground" style={{ fontWeight: 600 }}>{COL_LABEL[c]}</text>
            })}
            {/* edges */}
            {graph.edges.map((e, i) => {
              const a = layout.pos.get(e.from), b = layout.pos.get(e.to)
              if (!a || !b) return null
              const k = edgeKind(byId.get(e.from), byId.get(e.to))
              const color = k?.color ?? '#64748b'
              const active = e.from === sel || e.to === sel
              const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2, mx = (x1 + x2) / 2
              return (
                <g key={i}>
                  <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" stroke={color}
                    strokeWidth={active ? 2.4 : 1.4} strokeOpacity={active ? 1 : 0.55} />
                  {e.label && active && (
                    <text x={mx} y={(y1 + y2) / 2 - 3} fontSize={9} textAnchor="middle" fill={color}>{e.label}</text>)}
                </g>)
            })}
            {/* nodes */}
            {graph.nodes.map((n) => {
              const p = layout.pos.get(n.id); if (!p) return null
              const status = FILL[n.status ?? ''] ?? TYPE_COLOR[n.type]
              const on = n.id === sel
              return (
                <g key={n.id} transform={`translate(${p.x},${p.y})`} onClick={() => setSel(n.id)} className="cursor-pointer"
                  role="button" tabIndex={0} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && setSel(n.id)} aria-label={`${n.type} ${n.label}`}>
                  <rect width={W} height={H} rx={11} className="fill-card" stroke={on ? 'hsl(var(--ring))' : status} strokeWidth={on ? 2.5 : 1.4} />
                  <rect width={6} height={H} rx={3} fill={status} />
                  <rect x={13} y={11} width={22} height={22} rx={6} fill={TYPE_COLOR[n.type]} fillOpacity={0.16} />
                  <path d={GLYPH[n.type]} transform="translate(16,14) scale(0.78)" fill="none" stroke={TYPE_COLOR[n.type]} strokeWidth={1.6} strokeLinejoin="round" strokeLinecap="round" />
                  <text x={44} y={26} fontSize={12.5} className="fill-foreground" style={{ fontWeight: 600 }}>{clip(n.label, 18)}</text>
                  <text x={44} y={44} fontSize={10.5} fill={status}>{clip(n.status ?? COL_LABEL[n.type], 20)}</text>
                </g>)
            })}
          </g>
        </svg>

        {/* controls */}
        <div className="absolute bottom-3 left-3 z-10 flex flex-col overflow-hidden rounded-lg border border-border bg-card/85 text-sm backdrop-blur">
          <button onClick={() => zoom(1.25)} className="h-8 w-8 border-b border-border hover:bg-muted" aria-label="Zoom in">＋</button>
          <button onClick={() => zoom(0.8)} className="h-8 w-8 border-b border-border hover:bg-muted" aria-label="Zoom out">－</button>
          <button onClick={fit} className="flex h-8 w-8 items-center justify-center hover:bg-muted" aria-label="Fit to view">⤢</button>
        </div>

        {/* minimap */}
        <div className="absolute bottom-3 right-3 z-10 rounded-lg border border-border bg-card/85 p-1 backdrop-blur">
          <svg width={MM.w} height={MM.h}>
            <g transform={`translate(${MM.pad},${MM.pad}) scale(${ms})`}>
              {graph.nodes.map((n) => {
                const p = layout.pos.get(n.id); if (!p) return null
                return <rect key={n.id} x={p.x} y={p.y} width={W} height={H} rx={6} fill={FILL[n.status ?? ''] ?? TYPE_COLOR[n.type]} fillOpacity={0.9} />
              })}
              <rect x={vp.x} y={vp.y} width={vp.w} height={vp.h} fill="hsl(var(--ring) / 0.12)" stroke="hsl(var(--ring))" strokeWidth={2 / ms} />
            </g>
          </svg>
        </div>
      </div>

      <div className="rounded-xl border border-border bg-card/60 p-3">{node ? <Evidence n={node} /> : null}</div>
    </div>
  )
}
