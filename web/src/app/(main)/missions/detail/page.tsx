'use client'
import Link from 'next/link'
import { Suspense } from 'react'
import { useSearchParams } from 'next/navigation'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Badge, Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { MISSION_TONE } from '@/lib/tones'
import { dt } from '@/lib/format'
import { useUser } from '@/lib/user'
import { MissionGraphView } from '@/components/mission-graph'

const UUID = /^[0-9a-f-]{36}$/i

function Detail() {
  const id = useSearchParams().get('id') ?? ''
  const qc = useQueryClient()
  const user = useUser()
  const q = useQuery({ queryKey: ['mission', id], enabled: UUID.test(id), queryFn: () => api.missions.get(id),
    refetchInterval: (query) => (query.state.data?.mission.status === 'running' ? 3_000 : false) })
  const graph = useQuery({ queryKey: ['mission-graph', id, q.data?.mission.updated_at, q.data?.steps.length], enabled: !!q.data, queryFn: () => api.missions.graph(id) })
  const abort = useMutation({ mutationFn: () => api.missions.abort(id), onSuccess: () => qc.invalidateQueries({ queryKey: ['mission', id] }) })
  if (!UUID.test(id)) return <ErrorBox error={new Error('invalid mission id')} />
  if (q.isLoading) return <Loading />
  if (!q.data) return <ErrorBox error={q.error} />
  const { mission: m, steps } = q.data
  const canAbort = m.status === 'running' && (user?.role === 'operator' || user?.role === 'admin')
  const b = m.budget
  return (
    <div className="space-y-4">
      <PageHeader title="Mission">
        {canAbort && <Button variant="danger" disabled={abort.isPending} onClick={() => confirm('Abort this mission? Its current campaign is aborted too; a simulation already started in ThreatOps cannot be recalled.') && abort.mutate()}>Abort</Button>}
      </PageHeader>
      <ErrorBox error={abort.error} />
      <Card>
        <p className="mb-2 text-base">{m.goal}</p>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-sm text-muted-foreground">
          <Badge tone={MISSION_TONE[m.status] ?? 'gray'}>{m.status}</Badge>
          <span>host <b className="text-foreground">{m.target_host}</b></span><span>{m.mode}{m.dry_run ? ' · dry run' : ''}</span>
          <span>planner <b className="text-foreground">{m.planner}</b></span><span>by {m.initiated_by}</span><span>{dt(m.created_at)}</span>
        </div>
        {m.stop_reason && <p className="mt-2 text-sm">Stopped: {m.stop_reason}</p>}
        {m.usage.summary && <p className="mt-1 text-sm text-muted-foreground">Summary: {m.usage.summary}</p>}
      </Card>
      <div className="grid gap-4 sm:grid-cols-5">
        {([['Steps', `${m.usage.steps ?? 0} / ${b.max_steps ?? '–'}`], ['Planner calls', `${m.usage.planner_calls ?? 0} / ${b.max_planner_calls ?? '–'}`],
          ['Rejected decisions', `${m.usage.rejected_decisions ?? 0}`], ['Max blast', b.max_blast_radius ?? '–'],
          ['LLM tokens', `${m.usage.tokens_total ?? 0} / ${b.max_tokens ?? '–'}`]] as const).map(([k, v]) => (
          <Card key={k}><div className="text-xs text-muted-foreground">{k}</div><div className="text-xl font-semibold">{v}</div></Card>))}
      </div>
      {m.status === 'running' && steps.some((s) => s.action === 'run' && !s.outcome) && (
        <Banner tone="blue">A step is in progress. If it is waiting for a reviewer, it appears under Approvals.</Banner>)}
      {graph.data && graph.data.nodes.length > 1 && <Card title="Evidence graph"><MissionGraphView graph={graph.data} /></Card>}
      <Card title="Decisions">
        <Table><TableHeader><TableRow><TableHead>#</TableHead><TableHead>Action</TableHead><TableHead>Inject</TableHead><TableHead>Why</TableHead><TableHead>Outcome</TableHead><TableHead>Campaign</TableHead></TableRow></TableHeader>
          <TableBody>{steps.map((s) => (
            <TableRow key={s.seq}>
              <TableCell>{s.seq}</TableCell><TableCell>{s.action}</TableCell><TableCell>{s.inject_id ?? '—'}</TableCell>
              <TableCell className="max-w-md text-sm">{s.rationale}</TableCell>
              <TableCell>{s.outcome ?? (s.action === 'run' ? 'running…' : '—')}</TableCell>
              <TableCell>{s.campaign_id ? <Link href={`/campaigns/detail/?id=${s.campaign_id}`}>open</Link> : '—'}</TableCell>
            </TableRow>))}
            {steps.length === 0 && <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">No decisions yet.</TableCell></TableRow>}
          </TableBody></Table>
      </Card>
    </div>
  )
}

export default function MissionDetail() { return <Suspense fallback={<Loading />}><Detail /></Suspense> }
