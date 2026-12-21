'use client'
import { Suspense, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge, Banner, Button, Card, ErrorBox, Loading, Modal, PageHeader } from '@/components/ui'
import { SigmaViewer } from '@/components/sigma-viewer'
import { isHttpsUrl } from '@/lib/format'
import { useUser } from '@/lib/user'
import { useT } from '@/components/providers'
import { SIGMA_TONE } from '@/lib/tones'

function Detail() {
  const t = useT()
  const id = useSearchParams().get('id')
  const user = useUser()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sigma', 'one', id], queryFn: () => api.sigma.get(id!), enabled: !!id })
  const [modal, setModal] = useState<'reject' | 'promote' | null>(null)
  const [text, setText] = useState('')
  const done = () => { setModal(null); setText(''); qc.invalidateQueries({ queryKey: ['sigma'] }) }
  const approve = useMutation({ mutationFn: () => api.sigma.approve(id!), onSuccess: done })
  const reject = useMutation({ mutationFn: () => api.sigma.reject(id!, text.trim()), onSuccess: done })
  const promote = useMutation({ mutationFn: () => api.sigma.promote(id!, text.trim()), onSuccess: done })

  if (!id) return <ErrorBox error={new Error(t('sigma.missingId'))} />
  if (q.isLoading) return <Loading />
  if (q.error || !q.data) return <ErrorBox error={q.error} />
  const r = q.data
  const reviewer = user?.role === 'reviewer' || user?.role === 'admin'
  const canReview = reviewer && (r.status === 'draft' || r.status === 'pending_review')
  const canReject = reviewer && ['draft', 'pending_review', 'approved'].includes(r.status)
  const canPromote = user?.role === 'admin' && r.status === 'approved'

  return (
    <div className="space-y-4">
      <PageHeader title={r.title}>
        {canReview && <Button disabled={approve.isPending} onClick={() => approve.mutate()}>{t('common.approve')}</Button>}
        {canPromote && <Button onClick={() => setModal('promote')}>{t('common.promote')}</Button>}
        {canReject && <Button variant="danger" onClick={() => setModal('reject')}>{t('common.reject')}</Button>}
      </PageHeader>
      <Banner tone="yellow">{t('sigma.neverDeploys')}</Banner>
      <ErrorBox error={approve.error} />
      <div className="flex flex-wrap items-center gap-3 text-sm"><Badge tone={SIGMA_TONE[r.status]}>{r.status}</Badge>
        <span className="text-muted-foreground">{r.technique_id} · {t('sigma.generatedBy', { by: r.generated_by })}{r.reviewed_by ? t('sigma.reviewedBy', { by: r.reviewed_by }) : ''}</span>
        {r.pr_url && isHttpsUrl(r.pr_url) && <a href={r.pr_url} target="_blank" rel="noopener noreferrer">{t('sigma.pullRequest')}</a>}</div>
      <Card title={t('sigma.ruleDraft')}><SigmaViewer yaml={r.sigma_yaml ?? ''} /></Card>
      {modal && (
        <Modal title={modal === 'reject' ? t('sigma.rejectTitle') : t('sigma.promoteTitle')} onClose={() => setModal(null)}>
          <Label htmlFor="t">{modal === 'reject' ? t('sigma.reason') : t('sigma.prUrl')}</Label>
          <Input id="t" className="mt-1 w-full" value={text} onChange={(e) => setText(e.target.value)} maxLength={modal === 'reject' ? 1000 : 2000} autoFocus />
          <ErrorBox error={reject.error ?? promote.error} />
          <div className="mt-4 flex justify-end gap-2"><Button variant="ghost" onClick={() => setModal(null)}>{t('common.cancel')}</Button>
            {modal === 'reject'
              ? <Button variant="danger" disabled={!text.trim() || reject.isPending} onClick={() => reject.mutate()}>{t('common.reject')}</Button>
              : <Button disabled={!isHttpsUrl(text) || promote.isPending} onClick={() => promote.mutate()}>{t('common.promote')}</Button>}</div>
        </Modal>)}
    </div>
  )
}
export default function Page() { return <Suspense fallback={<Loading />}><Detail /></Suspense> }
