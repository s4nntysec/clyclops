'use client'
import Link from 'next/link'
import { Suspense, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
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
        <input aria-label="technique" placeholder="T1059.001" value={tech} onChange={(e) => { setTech(e.target.value.trim()); setOffset(0) }} />
        {!validTech && <span className="self-center text-xs text-red-400">Use the form T1059 or T1059.001</span>}
      </div>
      <ErrorBox error={q.error ?? abort.error} />
      {q.isLoading ? <Loading /> : (
        <>
          <table><thead><tr><th>Technique</th><th>Inject</th><th>Host</th><th>Mode</th><th>Status</th><th>Verdict</th><th>By</th><th>Created</th><th /></tr></thead>
            <tbody>{q.data?.items.map((c) => (
              <tr key={c.id}>
                <td><Link href={`/campaigns/detail/?id=${c.id}`}>{c.technique_id}</Link></td><td>{c.inject_id}</td><td>{c.target_host}</td><td>{c.mode}</td>
                <td><StatusBadge status={c.status} /></td><td><VerdictBadge verdict={c.verdict} /></td><td>{c.initiated_by}</td><td>{dt(c.created_at)}</td>
                <td>{(c.status === 'running' || c.status === 'planned') && (
                  <Button variant="danger" disabled={abort.isPending} onClick={() => confirm(`Abort campaign on ${c.target_host}? A simulation already started in OpenAEV cannot be recalled.`) && abort.mutate(c.id)}>Abort</Button>)}</td>
              </tr>))}</tbody></table>
          <div className="mt-3 flex items-center justify-between text-sm text-slate-400">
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
