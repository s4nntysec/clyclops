'use client'
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { buildHostMatrix } from '@/lib/coverage'
import type { CellState } from '@/lib/types'
import { Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useT } from '@/components/providers'

const COLOR: Record<CellState, string> = {
  tested_detected: 'bg-success/25 border-success/60', fixed: 'bg-success/15 border-success/60 border-dashed',
  tested_gap: 'bg-destructive/25 border-destructive/60', stale: 'bg-warning/25 border-warning/60',
  untested: 'bg-muted/60 border-border',
}
const LABEL: Record<CellState, string> = {
  tested_detected: 'Detected', fixed: 'Fixed', tested_gap: 'Gap', stale: 'Stale (re-measure)', untested: 'Not tested',
}
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—')

export default function Coverage() {
  const t = useT()
  const q = useQuery({ queryKey: ['coverage'], queryFn: () => api.coverage.get(), refetchInterval: 30_000 })
  const [picked, setPicked] = useState<string | null>(null)
  const hosts = q.data?.hosts ?? []
  const host = hosts.find((h) => h.host === picked) ?? hosts[0]
  const cols = useMemo(() => buildHostMatrix(host?.cells ?? [], q.data?.tactics ?? []), [host, q.data])
  if (q.isLoading) return <Loading />
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.coverage')} />
      <ErrorBox error={q.error} />
      {hosts.length === 0 && !q.error && <p className="text-sm text-muted-foreground">No hosts in the canary scope yet.</p>}
      {hosts.length > 0 && (
        <div className="flex flex-wrap gap-2" role="tablist" aria-label="hosts">
          {hosts.map((h) => (
            <button key={h.host} role="tab" aria-selected={h.host === host?.host} onClick={() => setPicked(h.host)}
              className={`rounded-md border px-3 py-1.5 text-sm ${h.host === host?.host ? 'border-primary/60 bg-primary/20' : 'border-border text-muted-foreground hover:bg-muted'}`}>
              <span className="font-mono">{h.host}</span>
              <span className="ml-2 text-xs">{h.summary.coverage_pct}% · {h.summary.open} open</span>
            </button>
          ))}
        </div>
      )}
      {host && (
        <Card>
          <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {(Object.keys(COLOR) as CellState[]).map((s) => (
              <span key={s} className="flex items-center gap-1"><span className={`h-3 w-3 rounded border ${COLOR[s]}`} />{LABEL[s]}</span>))}
            <span className="ml-auto">{host.platform || 'platform unknown'} · {host.summary.total} cells (technique × data source) · {host.summary.coverage_pct}% covered</span>
          </div>
          {cols.length === 0 ? <p className="text-sm text-muted-foreground">No approved injects apply to this host.</p> : (
            <div className="grid gap-3 overflow-x-auto" style={{ gridTemplateColumns: `repeat(${cols.length}, minmax(10rem, 1fr))` }}>
              {cols.map((col) => (
                <div key={col.tactic} className="space-y-1.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{col.tactic.replaceAll('_', ' ')}</h3>
                  {col.techniques.map((tech) => (
                    <div key={tech.technique_id} className={`rounded-md border p-2 text-xs ${COLOR[tech.state]} ${tech.open ? 'ring-1 ring-primary/50' : ''}`}
                      title={tech.cells.map((c) => `${c.data_source}: ${LABEL[c.state]}${c.last_tested ? ` · tested ${when(c.last_tested)}` : ''}${c.state === 'tested_detected' || c.state === 'fixed' ? ` · valid until ${when(c.next_due)}` : ''}`).join('\n')}>
                      <div className="font-mono">{tech.technique_id}</div>
                      <div className="truncate">{tech.name}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {tech.cells.map((c) => (
                          <span key={c.data_source} className={`rounded border px-1 text-[10px] ${COLOR[c.state]}`}>{c.data_source}<span className="sr-only">: {LABEL[c.state]}</span></span>))}
                      </div>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}
          <p className="mt-3 text-xs text-muted-foreground">
            A ringed tile still has an open cell: the mission agent works through these (never-measured first, then expired, then known gaps after a cooldown).
            Detected cells are not offered again until they expire. Inconclusive runs and dry runs never change a cell.
          </p>
        </Card>
      )}
    </div>
  )
}
