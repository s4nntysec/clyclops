'use client'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { RateGauge, TrendChart } from '@/components/coverage-chart'
import { GapBreakdown, GapDonut } from '@/components/gap-breakdown'
import { StatusBadge, VerdictBadge } from '@/components/campaign-status'
import { dt, seconds } from '@/lib/format'
import { useT } from '@/components/providers'

export default function Dashboard() {
  const t = useT()
  const sum = useQuery({ queryKey: ['summary', 30], queryFn: () => api.scoreboard.summary(30) })
  const trend = useQuery({ queryKey: ['trend', 30], queryFn: () => api.scoreboard.trend({ metric: 'detection_rate', days: 30, granularity: 'daily' }) })
  const recent = useQuery({ queryKey: ['campaigns', 'recent'], queryFn: () => api.campaigns.list({ limit: 10 }), refetchInterval: 15_000 })

  if (sum.isLoading) return <Loading />
  if (sum.error || !sum.data) return <ErrorBox error={sum.error} />
  const s = sum.data
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.dashboard')} />
      <div className="grid gap-4 md:grid-cols-4">
        <Card title="Detection rate (30d)">
          <div className="flex flex-col items-center"><RateGauge rate={s.detection_rate} />
            <p className="mt-1 text-xs text-slate-500">{s.has_data ? `${s.detected}/${s.conclusive} conclusive campaigns` : 'No conclusive campaigns yet'}</p></div>
        </Card>
        <Card title="MTTD">
          <dl className="space-y-2 text-sm"><div className="flex justify-between"><dt>P50</dt><dd className="font-mono">{seconds(s.mttd_p50_seconds)}</dd></div>
            <div className="flex justify-between"><dt>P95</dt><dd className="font-mono">{seconds(s.mttd_p95_seconds)}</dd></div></dl>
        </Card>
        <Card title="Campaigns">
          <p className="text-3xl font-semibold">{s.campaigns_last_7d}</p><p className="text-xs text-slate-500">last 7 days</p>
          <p className="mt-2 text-xs text-slate-500">{s.inconclusive} inconclusive (excluded from the rate)</p>
        </Card>
        <Card title="Open gaps"><div className="flex items-center gap-3"><GapDonut counts={s.open_gaps} /><div className="min-w-0 flex-1"><GapBreakdown counts={s.open_gaps} /></div></div></Card>
      </div>
      <Card title="Detection rate — last 30 days">
        {trend.isLoading ? <Loading /> : trend.error ? <ErrorBox error={trend.error} /> : <TrendChart points={trend.data?.items ?? []} />}
      </Card>
      <Card title="Latest campaigns">
        {recent.isLoading ? <Loading /> : recent.error ? <ErrorBox error={recent.error} /> : (
          <table><thead><tr><th>Technique</th><th>Host</th><th>Status</th><th>Verdict</th><th>Created</th></tr></thead>
            <tbody>{recent.data?.items.map((c) => (
              <tr key={c.id}><td><Link href={`/campaigns/detail/?id=${c.id}`}>{c.technique_id}</Link></td><td>{c.target_host}</td>
                <td><StatusBadge status={c.status} /></td><td><VerdictBadge verdict={c.verdict} /></td><td>{dt(c.created_at)}</td></tr>
            ))}</tbody></table>
        )}
      </Card>
    </div>
  )
}
