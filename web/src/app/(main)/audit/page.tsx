'use client'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Banner, Button, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { dt } from '@/lib/format'
import { useUser } from '@/lib/user'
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
      <PageHeader title={t('nav.audit')}>{canVerify && <Button disabled={verify.isPending} onClick={() => verify.mutate()}>{t('audit.verify')}</Button>}</PageHeader>
      {verify.data && (verify.data.valid
        ? <Banner tone="green">{t('audit.valid', { n: verify.data.entries_checked })}</Banner>
        : <Banner tone="red">{t('audit.broken', { seq: verify.data.broken_at_seq ?? '' })}</Banner>)}
      <ErrorBox error={q.error ?? verify.error} />
      <div className="flex flex-wrap gap-3">
        <select aria-label={t('col.entity')} value={entityType} onChange={(e) => setEntityType(e.target.value)}>
          <option value="">{t('common.allEntities')}</option>{['campaign', 'sigma_rule', 'approval', 'plan_item', 'session'].map((s) => <option key={s}>{s}</option>)}</select>
        <Input aria-label={t('audit.entityId')} placeholder={t('audit.entityId')} value={entityId} onChange={(e) => setEntityId(e.target.value.trim())} className="w-80 max-w-full" />
      </div>
      {q.isLoading ? <Loading /> : (
        <Table><TableHeader><TableRow><TableHead>#</TableHead><TableHead>{t('col.when')}</TableHead><TableHead>{t('col.actor')}</TableHead><TableHead>{t('col.action')}</TableHead><TableHead>{t('col.entity')}</TableHead><TableHead>{t('col.detail')}</TableHead></TableRow></TableHeader>
          <TableBody>{q.data?.items.map((e) => (
            <TableRow key={e.seq}><TableCell>{e.seq}</TableCell><TableCell>{dt(e.created_at)}</TableCell><TableCell>{e.actor}</TableCell><TableCell>{e.action}</TableCell>
              <TableCell className="font-mono text-xs">{e.entity_type}<div className="text-muted-foreground">{e.entity_id}</div></TableCell>
              <TableCell className="max-w-md truncate font-mono text-xs text-muted-foreground" title={JSON.stringify(e.payload)}>{JSON.stringify(e.payload)}</TableCell></TableRow>))}</TableBody></Table>)}
    </div>
  )
}
