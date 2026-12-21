'use client'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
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
      <PageHeader title={t('nav.dashboard')}>
        <a className="text-sm underline text-muted-foreground hover:text-foreground" href="/api/v1/report?days=30" download>Download report (Markdown)</a>
      </PageHeader>
      <div className="grid gap-4 md:grid-cols-4">
        <Card title="Detection rate (30d)">
          <div className="flex flex-col items-center"><RateGauge rate={s.detection_rate} />
            <p className="mt-1 text-xs text-muted-foreground">{s.has_data ? `${s.detected}/${s.conclusive} conclusive campaigns` : 'No conclusive campaigns yet'}</p></div>
        </Card>
        <Card title="MTTD">
          <dl className="space-y-2 text-sm"><div className="flex justify-between"><dt>P50</dt><dd className="font-mono">{seconds(s.mttd_p50_seconds)}</dd></div>
            <div className="flex justify-between"><dt>P95</dt><dd className="font-mono">{seconds(s.mttd_p95_seconds)}</dd></div></dl>
        </Card>
        <Card title="Campaigns">
          <p className="text-3xl font-semibold">{s.campaigns_last_7d}</p><p className="text-xs text-muted-foreground">last 7 days</p>
          <p className="mt-2 text-xs text-muted-foreground">{s.inconclusive} inconclusive (excluded from the rate)</p>
        </Card>
        <Card title="Open gaps"><div className="flex items-center gap-3"><GapDonut counts={s.open_gaps} /><div className="min-w-0 flex-1"><GapBreakdown counts={s.open_gaps} /></div></div></Card>
      </div>
      <Card title="Detection rate — last 30 days">
        {trend.isLoading ? <Loading /> : trend.error ? <ErrorBox error={trend.error} /> : <TrendChart points={trend.data?.items ?? []} />}
      </Card>
      <Card title="Latest campaigns">
        {recent.isLoading ? <Loading /> : recent.error ? <ErrorBox error={recent.error} /> : (
          <Table><TableHeader><TableRow><TableHead>Technique</TableHead><TableHead>Host</TableHead><TableHead>Status</TableHead><TableHead>Verdict</TableHead><TableHead>Created</TableHead></TableRow></TableHeader>
            <TableBody>{recent.data?.items.map((c) => (
              <TableRow key={c.id}><TableCell><Link href={`/campaigns/detail/?id=${c.id}`}>{c.technique_id}</Link></TableCell><TableCell>{c.target_host}</TableCell>
                <TableCell><StatusBadge status={c.status} /></TableCell><TableCell><VerdictBadge verdict={c.verdict} /></TableCell><TableCell>{dt(c.created_at)}</TableCell></TableRow>
            ))}</TableBody></Table>
        )}
      </Card>
    </div>
  )
}
