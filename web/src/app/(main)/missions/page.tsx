'use client'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Badge, Button, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { MISSION_TONE } from '@/lib/tones'
import { dt } from '@/lib/format'
import { useT } from '@/components/providers'
import { useUser } from '@/lib/user'

export default function Missions() {
  const t = useT()
  const user = useUser()
  const q = useQuery({ queryKey: ['missions'], queryFn: api.missions.list, refetchInterval: 5_000 })
  const canStart = user?.role === 'operator' || user?.role === 'admin'
  return (
    <div>
      <PageHeader title={t('nav.missions')}>{canStart && <Link href="/missions/new/"><Button>New mission</Button></Link>}</PageHeader>
      <p className="mb-4 max-w-3xl text-sm text-muted-foreground">
        A mission gives the agent a goal and a budget. It chains approved injects on one canary host, reads the SIEM verdict of each
        one and decides the next, until the goal is covered or the budget runs out. Medium-blast injects still need a reviewer’s approval.
      </p>
      <ErrorBox error={q.error} />
      {q.isLoading ? <Loading /> : (
        <Table><TableHeader><TableRow><TableHead>Goal</TableHead><TableHead>Host</TableHead><TableHead>Status</TableHead><TableHead>Steps</TableHead><TableHead>Planner</TableHead><TableHead>By</TableHead><TableHead>Started</TableHead></TableRow></TableHeader>
          <TableBody>{q.data?.items.map((m) => (
            <TableRow key={m.id}>
              <TableCell className="max-w-xs truncate"><Link href={`/missions/detail/?id=${m.id}`}>{m.goal}</Link></TableCell>
              <TableCell>{m.target_host}{m.dry_run && <span className="ml-1 text-xs text-muted-foreground">(dry)</span>}</TableCell>
              <TableCell><Badge tone={MISSION_TONE[m.status] ?? 'gray'}>{m.status}</Badge></TableCell>
              <TableCell>{m.usage.steps ?? 0} / {m.budget.max_steps ?? '–'}</TableCell>
              <TableCell className="text-xs">{m.planner}</TableCell><TableCell>{m.initiated_by}</TableCell><TableCell>{dt(m.created_at)}</TableCell>
            </TableRow>))}
            {q.data?.items.length === 0 && <TableRow><TableCell colSpan={7} className="text-center text-muted-foreground">No missions yet.</TableCell></TableRow>}
          </TableBody></Table>)}
    </div>
  )
}
