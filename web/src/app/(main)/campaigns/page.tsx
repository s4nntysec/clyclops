'use client'
import Link from 'next/link'
import { Suspense, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Button, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { StatusBadge, VerdictBadge } from '@/components/campaign-status'
import { dt } from '@/lib/format'
import { useT } from '@/components/providers'

const STATUSES = ['planned', 'running', 'completed', 'aborted', 'error']
const PAGE = 20

function Campaigns() {
  const t = useT()
  const qc = useQueryClient()
  const sp = useSearchParams()
  const [status, setStatus] = useState('')
  const [tech, setTech] = useState(sp.get('technique_id') ?? '')
  const [offset, setOffset] = useState(0)
  const validTech = tech === '' || /^T\d{4}(\.\d{3})?$/.test(tech)
  const q = useQuery({
    queryKey: ['campaigns', status, tech, offset], enabled: validTech, refetchInterval: 10_000,
    queryFn: () => api.campaigns.list({ status, technique_id: tech, limit: PAGE, offset }),
  })
  const abort = useMutation({ mutationFn: (id: string) => api.campaigns.abort(id), onSuccess: () => qc.invalidateQueries({ queryKey: ['campaigns'] }) })

  return (
    <div>
      <PageHeader title={t('nav.campaigns')}><Link href="/campaigns/new/"><Button>New campaign</Button></Link></PageHeader>
      <div className="mb-3 flex gap-3">
        <select aria-label="status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0) }}>
          <option value="">All statuses</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
        <Input aria-label="technique" placeholder="T1059.001" value={tech} onChange={(e) => { setTech(e.target.value.trim()); setOffset(0) }} />
        {!validTech && <span className="self-center text-xs text-red-400">Use the form T1059 or T1059.001</span>}
      </div>
      <ErrorBox error={q.error ?? abort.error} />
      {q.isLoading ? <Loading /> : (
        <>
          <Table><TableHeader><TableRow><TableHead>Technique</TableHead><TableHead>Inject</TableHead><TableHead>Host</TableHead><TableHead>Mode</TableHead><TableHead>Status</TableHead><TableHead>Verdict</TableHead><TableHead>By</TableHead><TableHead>Created</TableHead><TableHead /></TableRow></TableHeader>
            <TableBody>{q.data?.items.map((c) => (
              <TableRow key={c.id}>
                <TableCell><Link href={`/campaigns/detail/?id=${c.id}`}>{c.technique_id}</Link></TableCell><TableCell>{c.inject_id}</TableCell><TableCell>{c.target_host}</TableCell><TableCell>{c.mode}</TableCell>
                <TableCell><StatusBadge status={c.status} /></TableCell><TableCell><VerdictBadge verdict={c.verdict} /></TableCell><TableCell>{c.initiated_by}</TableCell><TableCell>{dt(c.created_at)}</TableCell>
                <TableCell>{(c.status === 'running' || c.status === 'planned') && (
                  <Button variant="danger" disabled={abort.isPending} onClick={() => confirm(`Abort campaign on ${c.target_host}? A simulation already started in OpenAEV cannot be recalled.`) && abort.mutate(c.id)}>Abort</Button>)}</TableCell>
              </TableRow>))}</TableBody></Table>
          <div className="mt-3 flex items-center justify-between text-sm text-muted-foreground">
            <span>{q.data?.total ?? 0} total</span>
            <span className="flex gap-2"><Button variant="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</Button>
              <Button variant="ghost" disabled={offset + PAGE >= (q.data?.total ?? 0)} onClick={() => setOffset(offset + PAGE)}>Next</Button></span>
          </div>
        </>
      )}
    </div>
  )
}
export default function Page() { return <Suspense fallback={<Loading />}><Campaigns /></Suspense> }
