'use client'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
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
      <Card title={t('gaps.byType')}>{sum.isLoading ? <Loading /> : <GapBreakdown counts={sum.data?.open_gaps ?? {}} />}</Card>
      <Card title={t('gaps.noProven')}>
        {gaps.isLoading ? <Loading /> : (
          <Table><TableHeader><TableRow><TableHead>{t('col.technique')}</TableHead><TableHead>{t('col.tactic')}</TableHead><TableHead>{t('col.why')}</TableHead><TableHead>{t('col.lastTested')}</TableHead></TableRow></TableHeader>
            <TableBody>{gaps.data?.items.map((g) => (
              <TableRow key={g.technique_id}><TableCell className="font-mono">{g.technique_id}<div className="font-sans text-xs text-muted-foreground">{g.technique_name}</div></TableCell>
                <TableCell>{g.tactic}</TableCell><TableCell>{g.reason}</TableCell><TableCell>{dt(g.last_tested)}</TableCell></TableRow>))}</TableBody></Table>)}
      </Card>
    </div>
  )
}
