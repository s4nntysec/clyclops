'use client'
import Link from 'next/link'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { RetestStatus } from '@/lib/types'
import { Badge, Button, Card, ErrorBox, Loading, PageHeader, type Tone } from '@/components/ui'
import { useT } from '@/components/providers'
import { useUser } from '@/lib/user'

const TONE: Record<RetestStatus, Tone> = {
  fixed: 'green', still_gap: 'red', pending: 'blue', running: 'blue', inconclusive: 'yellow', cancelled: 'gray', error: 'red',
}
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : '—')
const hours = (s: number | null) => (s == null ? '—' : `${(s / 3600).toFixed(1)} h`)

export default function Retests() {
  const t = useT()
  const user = useUser()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['retests'], queryFn: () => api.retests.list(), refetchInterval: 30_000 })
  const start = useMutation({ mutationFn: (id: string) => api.retests.start(id), onSuccess: () => qc.invalidateQueries({ queryKey: ['retests'] }) })
  if (q.isLoading) return <Loading />
  const m = q.data?.metrics
  const items = q.data?.items ?? []
  const canAct = user?.role === 'operator' || user?.role === 'admin'
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.retests')} />
      <ErrorBox error={q.error} />
      <ErrorBox error={start.error} />
      {m && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Card title="Fixed"><div className="text-2xl font-semibold">{m.fixed}</div></Card>
          <Card title="Still open"><div className="text-2xl font-semibold">{m.still_gap}</div></Card>
          <Card title="Mean time to close"><div className="text-2xl font-semibold">{hours(m.mean_seconds_to_close)}</div></Card>
          <Card title="Regressions"><div className="text-2xl font-semibold">{m.regressions}</div></Card>
        </div>
      )}
      <Card>
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No retests yet. A retest is scheduled automatically when a Sigma rule is promoted: the same inject is measured again on the same host after a deploy delay.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-muted-foreground">
              <tr><th className="py-1">Inject</th><th>Host</th><th>Status</th><th>Attempts</th><th>Due / finished</th><th>Note</th><th /></tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.id} className="border-t border-border align-top">
                  <td className="py-1.5"><span className="font-mono">{r.inject_id}</span><div className="text-xs text-muted-foreground">{r.technique_id}</div></td>
                  <td className="font-mono">{r.target_host}</td>
                  <td><Badge tone={TONE[r.status]}>{r.status.replace('_', ' ')}</Badge></td>
                  <td>{r.attempts}</td>
                  <td className="text-xs">{r.status === 'pending' ? when(r.not_before) : when(r.finished_at)}</td>
                  <td className="max-w-xs text-xs text-muted-foreground">
                    {r.note}
                    {r.campaign_id && <> · <Link className="underline" href={`/campaigns/detail/?id=${r.campaign_id}`}>campaign</Link></>}
                  </td>
                  <td>
                    {canAct && r.status === 'pending' && (
                      <Button variant="ghost" disabled={start.isPending} onClick={() => start.mutate(r.id)}>Retest now</Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="mt-3 text-xs text-muted-foreground">
          Retests go through the same scope, approved catalog and approval gate as any campaign. Only a detected verdict from a real execution closes a gap; dry runs and inconclusive results never do.
          High blast radius is never retested unattended.
        </p>
      </Card>
    </div>
  )
}
