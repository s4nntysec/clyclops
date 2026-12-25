'use client'
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { buildHostMatrix } from '@/lib/coverage'
import type { CellState } from '@/lib/types'
import { Card, EmptyState, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useT } from '@/components/providers'

const COLOR: Record<CellState, string> = {
  tested_detected: 'bg-success/25 border-success/60', fixed: 'bg-success/15 border-success/60 border-dashed',
  tested_gap: 'bg-destructive/25 border-destructive/60', stale: 'bg-warning/25 border-warning/60',
  untested: 'bg-muted/60 border-border',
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
      <PageHeader title={t('nav.coverage')}>
        {host && (
          <a className="text-sm underline text-muted-foreground hover:text-foreground"
            href={`/api/v1/coverage/export?host=${encodeURIComponent(host.host)}`} download>
            {t('coverage.exportStix')}
          </a>
        )}
      </PageHeader>
      <ErrorBox error={q.error} />
      {hosts.length === 0 && !q.error && <EmptyState title={t('coverage.noHosts')} />}
      {hosts.length > 0 && (
        <div className="flex flex-wrap gap-2" role="tablist" aria-label={t('col.host')}>
          {hosts.map((h) => (
            <button key={h.host} role="tab" aria-selected={h.host === host?.host} onClick={() => setPicked(h.host)}
              className={`rounded-md border px-3 py-1.5 text-sm ${h.host === host?.host ? 'border-primary/60 bg-primary/20' : 'border-border text-muted-foreground hover:bg-muted'}`}>
              <span className="font-mono">{h.host}</span>
              <span className="ml-2 text-xs">{h.summary.coverage_pct}% · {t('coverage.openN', { n: h.summary.open })}</span>
            </button>
          ))}
        </div>
      )}
      {host && (
        <Card>
          <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {(Object.keys(COLOR) as CellState[]).map((s) => (
              <span key={s} className="flex items-center gap-1"><span className={`h-3 w-3 rounded border ${COLOR[s]}`} />{t(`cell.${s}`)}</span>))}
            <span className="ml-auto">{t('coverage.cellsSummary', { platform: host.platform || t('common.unknownPlatform'), total: host.summary.total, pct: host.summary.coverage_pct })}</span>
          </div>
          {cols.length === 0 ? <p className="text-sm text-muted-foreground">{t('coverage.noInjects')}</p> : (
            <div className="grid gap-3 overflow-x-auto" style={{ gridTemplateColumns: `repeat(${cols.length}, minmax(10rem, 1fr))` }}>
              {cols.map((col) => (
                <div key={col.tactic} className="space-y-1.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{col.tactic.replaceAll('_', ' ')}</h3>
                  {col.techniques.map((tech) => (
                    <div key={tech.technique_id} className={`rounded-md border p-2 text-xs ${COLOR[tech.state]} ${tech.open ? 'ring-1 ring-primary/50' : ''}`}
                      title={tech.cells.map((c) => `${c.data_source}: ${t(`cell.${c.state}`)}${c.last_tested ? t('coverage.testedAt', { when: when(c.last_tested) }) : ''}${c.state === 'tested_detected' || c.state === 'fixed' ? t('coverage.validUntil', { when: when(c.next_due) }) : ''}`).join('\n')}>
                      <div className="font-mono">{tech.technique_id}</div>
                      <div className="truncate">{tech.name}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {tech.cells.map((c) => (
                          <span key={c.data_source} className={`rounded border px-1 text-[10px] ${COLOR[c.state]}`}>{c.data_source}<span className="sr-only">: {t(`cell.${c.state}`)}</span></span>))}
                      </div>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}
          <p className="mt-3 text-xs text-muted-foreground">{t('coverage.help')}</p>
        </Card>
      )}
    </div>
  )
}
