'use client'
import Link from 'next/link'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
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
        <table><thead><tr><th>Title</th><th>Technique</th><th>Status</th><th>Reviewed by</th><th>Created</th></tr></thead>
          <tbody>{q.data?.items.map((r) => (
            <tr key={r.id}><td><Link href={`/sigma/detail/?id=${r.id}`}>{r.title}</Link></td><td>{r.technique_id}</td>
              <td><Badge tone={SIGMA_TONE[r.status]}>{r.status}</Badge></td><td>{r.reviewed_by ?? '—'}</td><td>{dt(r.created_at)}</td></tr>))}</tbody></table>)}
    </div>
  )
}
