'use client'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { GapBreakdown } from '@/components/gap-breakdown'
import { dt } from '@/lib/format'
import { useT } from '@/components/providers'

export default function Gaps() {
  const t = useT()
  const sum = useQuery({ queryKey: ['summary', 30], queryFn: () => api.scoreboard.summary(30) })
  const gaps = useQuery({ queryKey: ['coverage-gaps'], queryFn: api.plan.gaps })
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.gaps')} />
      <ErrorBox error={sum.error ?? gaps.error} />
      <Card title="Open gaps by type">{sum.isLoading ? <Loading /> : <GapBreakdown counts={sum.data?.open_gaps ?? {}} />}</Card>
      <Card title="Techniques without proven coverage">
        {gaps.isLoading ? <Loading /> : (
          <table><thead><tr><th>Technique</th><th>Tactic</th><th>Why</th><th>Last tested</th></tr></thead>
            <tbody>{gaps.data?.items.map((g) => (
              <tr key={g.technique_id}><td className="font-mono">{g.technique_id}<div className="font-sans text-xs text-slate-500">{g.technique_name}</div></td>
                <td>{g.tactic}</td><td>{g.reason}</td><td>{dt(g.last_tested)}</td></tr>))}</tbody></table>)}
      </Card>
    </div>
  )
}
