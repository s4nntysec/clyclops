'use client'
import Link from 'next/link'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Badge, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { SIGMA_TONE } from '@/lib/tones'
import { dt } from '@/lib/format'
import { useT } from '@/components/providers'

export default function SigmaList() {
  const t = useT()
  const [status, setStatus] = useState('')
  const q = useQuery({ queryKey: ['sigma', status], queryFn: () => api.sigma.list(status) })
  return (
    <div>
      <PageHeader title={t('nav.sigma')} />
      <select aria-label="status" className="mb-3" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="">All</option>{Object.keys(SIGMA_TONE).map((s) => <option key={s}>{s}</option>)}</select>
      <ErrorBox error={q.error} />
      {q.isLoading ? <Loading /> : (
        <Table><TableHeader><TableRow><TableHead>Title</TableHead><TableHead>Technique</TableHead><TableHead>Status</TableHead><TableHead>Reviewed by</TableHead><TableHead>Created</TableHead></TableRow></TableHeader>
          <TableBody>{q.data?.items.map((r) => (
            <TableRow key={r.id}><TableCell><Link href={`/sigma/detail/?id=${r.id}`}>{r.title}</Link></TableCell><TableCell>{r.technique_id}</TableCell>
              <TableCell><Badge tone={SIGMA_TONE[r.status]}>{r.status}</Badge></TableCell><TableCell>{r.reviewed_by ?? '—'}</TableCell><TableCell>{dt(r.created_at)}</TableCell></TableRow>))}</TableBody></Table>)}
    </div>
  )
}
