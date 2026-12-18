'use client'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Banner, Button, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { dt } from '@/lib/format'
import { useUser } from '../layout'
import { useT } from '@/components/providers'

export default function Audit() {
  const t = useT()
  const user = useUser()
  const [entityType, setEntityType] = useState('')
  const [entityId, setEntityId] = useState('')
  const q = useQuery({ queryKey: ['audit', entityType, entityId], queryFn: () => api.audit.list({ entity_type: entityType, entity_id: entityId, limit: 200 }) })
  const verify = useMutation({ mutationFn: api.audit.verify })
  const canVerify = user?.role === 'reviewer' || user?.role === 'admin'
  return (
    <div className="space-y-3">
      <PageHeader title={t('nav.audit')}>{canVerify && <Button disabled={verify.isPending} onClick={() => verify.mutate()}>Verify chain</Button>}</PageHeader>
      {verify.data && (verify.data.valid
        ? <Banner tone="green">Chain valid ({verify.data.entries_checked} entries checked).</Banner>
        : <Banner tone="red">Chain BROKEN at seq {verify.data.broken_at_seq}. Treat the audit log as tampered and escalate.</Banner>)}
      <ErrorBox error={q.error ?? verify.error} />
      <div className="flex gap-3">
        <select aria-label="entity type" value={entityType} onChange={(e) => setEntityType(e.target.value)}>
          <option value="">All entities</option>{['campaign', 'sigma_rule', 'approval', 'plan_item', 'session'].map((s) => <option key={s}>{s}</option>)}</select>
        <input aria-label="entity id" placeholder="entity id" value={entityId} onChange={(e) => setEntityId(e.target.value.trim())} className="w-80" />
      </div>
      {q.isLoading ? <Loading /> : (
        <table><thead><tr><th>#</th><th>When</th><th>Actor</th><th>Action</th><th>Entity</th><th>Detail</th></tr></thead>
          <tbody>{q.data?.items.map((e) => (
            <tr key={e.seq}><td>{e.seq}</td><td>{dt(e.created_at)}</td><td>{e.actor}</td><td>{e.action}</td>
              <td className="font-mono text-xs">{e.entity_type}<div className="text-slate-500">{e.entity_id}</div></td>
              <td className="max-w-md truncate font-mono text-xs text-slate-400" title={JSON.stringify(e.payload)}>{JSON.stringify(e.payload)}</td></tr>))}</tbody></table>)}
    </div>
  )
}
