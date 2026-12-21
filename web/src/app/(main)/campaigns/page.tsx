'use client'
import Link from 'next/link'
import { Suspense, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Button, EmptyState, ErrorBox, Loading, PageHeader } from '@/components/ui'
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
      <PageHeader title={t('nav.campaigns')}><Link href="/campaigns/new/"><Button>{t('campaigns.new')}</Button></Link></PageHeader>
      <div className="mb-3 flex flex-wrap gap-3">
        <select aria-label={t('col.status')} value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0) }}>
          <option value="">{t('common.allStatuses')}</option>{STATUSES.map((s) => <option key={s} value={s}>{t(`status.${s}`)}</option>)}</select>
        <Input aria-label={t('col.technique')} placeholder="T1059.001" value={tech} onChange={(e) => { setTech(e.target.value.trim()); setOffset(0) }} />
        {!validTech && <span className="self-center text-xs text-red-400">{t('campaigns.techHint')}</span>}
      </div>
      <ErrorBox error={q.error ?? abort.error} />
      {q.isLoading ? <Loading /> : q.data && q.data.items.length === 0 ? <EmptyState title={t('campaigns.empty')} /> : (
        <>
          <Table><TableHeader><TableRow><TableHead>{t('col.technique')}</TableHead><TableHead>{t('col.inject')}</TableHead><TableHead>{t('col.host')}</TableHead><TableHead>{t('col.mode')}</TableHead><TableHead>{t('col.status')}</TableHead><TableHead>{t('col.verdict')}</TableHead><TableHead>{t('col.by')}</TableHead><TableHead>{t('col.created')}</TableHead><TableHead /></TableRow></TableHeader>
            <TableBody>{q.data?.items.map((c) => (
              <TableRow key={c.id}>
                <TableCell><Link href={`/campaigns/detail/?id=${c.id}`}>{c.technique_id}</Link></TableCell><TableCell>{c.inject_id}</TableCell><TableCell>{c.target_host}</TableCell><TableCell>{c.mode}</TableCell>
                <TableCell><StatusBadge status={c.status} /></TableCell><TableCell><VerdictBadge verdict={c.verdict} /></TableCell><TableCell>{c.initiated_by}</TableCell><TableCell>{dt(c.created_at)}</TableCell>
                <TableCell>{(c.status === 'running' || c.status === 'planned') && (
                  <Button variant="danger" disabled={abort.isPending} onClick={() => confirm(t('campaigns.abortConfirm', { host: c.target_host })) && abort.mutate(c.id)}>{t('common.abort')}</Button>)}</TableCell>
              </TableRow>))}</TableBody></Table>
          <div className="mt-3 flex items-center justify-between text-sm text-muted-foreground">
            <span>{t('common.totalN', { n: q.data?.total ?? 0 })}</span>
            <span className="flex gap-2"><Button variant="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t('common.previous')}</Button>
              <Button variant="ghost" disabled={offset + PAGE >= (q.data?.total ?? 0)} onClick={() => setOffset(offset + PAGE)}>{t('common.next')}</Button></span>
          </div>
        </>
      )}
    </div>
  )
}
export default function Page() { return <Suspense fallback={<Loading />}><Campaigns /></Suspense> }
