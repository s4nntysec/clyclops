'use client'
import Link from 'next/link'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Banner, Button, Card, EmptyState, ErrorBox, Loading, Modal, PageHeader } from '@/components/ui'
import { countdown, dt } from '@/lib/format'
import { useUser } from '@/lib/user'
import { useT } from '@/components/providers'

export default function Approvals() {
  const t = useT()
  const user = useUser()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['approvals'], queryFn: api.approvals.pending, refetchInterval: 30_000 })
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(i) }, [])
  const [rejecting, setRejecting] = useState<string | null>(null)
  const [reason, setReason] = useState('')
  const [warning, setWarning] = useState<string | null>(null)
  const settle = (r: { warning?: string }) => { setWarning(r.warning ?? null); setRejecting(null); setReason(''); qc.invalidateQueries({ queryKey: ['approvals'] }) }
  const approve = useMutation({ mutationFn: (id: string) => api.approvals.approve(id), onSuccess: settle })
  const reject = useMutation({ mutationFn: (id: string) => api.approvals.reject(id, reason.trim()), onSuccess: settle })
  const reviewer = user?.role === 'reviewer' || user?.role === 'admin'

  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.approvals')} />
      {!reviewer && <Banner tone="yellow">{t('approvals.notReviewer')}</Banner>}
      {warning && <Banner tone="yellow">{warning}</Banner>}
      <ErrorBox error={q.error ?? approve.error} />
      {q.isLoading ? <Loading /> : q.data?.items.length === 0 ? <EmptyState title={t('approvals.empty')} /> : (
        <div className="grid gap-3 md:grid-cols-2">
          {q.data?.items.map((a) => {
            const left = countdown(a.expires_at, now)
            const own = a.requested_by === user?.username
            return (
              <Card key={a.id}>
                <div className="flex justify-between text-sm"><span className="font-medium">{a.entity_type}</span><span className={left === 'expired' ? 'text-red-400' : 'text-amber-300'}>{t('approvals.expiresIn', { left })}</span></div>
                <p className="mt-1 text-sm text-muted-foreground">{t('approvals.requestedBy', { by: a.requested_by, at: dt(a.requested_at) })}</p>
                {a.entity_type === 'campaign' && <p className="mt-1 text-sm"><Link href={`/campaigns/detail/?id=${a.entity_id}`}>{t('approvals.viewCampaign')}</Link></p>}
                {reviewer && (own ? <p className="mt-3 text-xs text-muted-foreground">{t('approvals.ownRequest')}</p> : (
                  <div className="mt-3 flex gap-2"><Button disabled={approve.isPending || left === 'expired'} onClick={() => approve.mutate(a.id)}>{t('common.approve')}</Button>
                    <Button variant="danger" onClick={() => setRejecting(a.id)}>{t('common.reject')}</Button></div>))}
              </Card>)
          })}
        </div>)}
      {rejecting && (
        <Modal title={t('approvals.rejectTitle')} onClose={() => setRejecting(null)}>
          <Label htmlFor="r">{t('approvals.reasonRequired')}</Label>
          <Input id="r" className="mt-1 w-full" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} autoFocus />
          <ErrorBox error={reject.error} />
          <div className="mt-4 flex justify-end gap-2"><Button variant="ghost" onClick={() => setRejecting(null)}>{t('common.cancel')}</Button>
            <Button variant="danger" disabled={!reason.trim() || reject.isPending} onClick={() => reject.mutate(rejecting)}>{t('common.reject')}</Button></div>
        </Modal>)}
    </div>
  )
}
