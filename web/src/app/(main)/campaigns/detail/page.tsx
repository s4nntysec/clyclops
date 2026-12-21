'use client'
import Link from 'next/link'
import { Suspense } from 'react'
import { useSearchParams } from 'next/navigation'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Badge, Banner, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { StatusBadge, Timeline, VerdictBadge } from '@/components/campaign-status'
import { useSSE } from '@/lib/sse'
import { timeline } from '@/lib/reducers'
import { dt, seconds } from '@/lib/format'
import { useT } from '@/components/providers'

function Detail() {
  const t = useT()
  const id = useSearchParams().get('id')
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['campaign', id], queryFn: () => api.campaigns.get(id!), enabled: !!id })
  // Every SSE event invalidates the REST view so persisted data stays the source of truth.
  const live = useSSE(id, () => { qc.invalidateQueries({ queryKey: ['campaign', id] }) })

  if (!id) return <ErrorBox error={new Error(t('campDetail.missingId'))} />
  if (q.isLoading) return <Loading />
  if (q.error || !q.data) return <ErrorBox error={q.error} />
  const { campaign: c, verdict, gaps, sigma_rules, approval } = q.data
  const status = live.status ?? c.status
  const v = live.verdict ?? c.verdict
  const mttd = live.mttd ?? c.mttd_seconds
  const steps = timeline({ ...live, status, verdict: v, gaps: gaps.length ? gaps.map((g) => ({ gap_type: g.gap_type, technique_id: g.technique_id })) : live.gaps,
    sigma: sigma_rules.length ? sigma_rules.map((r) => ({ sigma_rule_id: r.id, title: r.title, status: r.status })) : live.sigma, done: live.done || ['completed', 'aborted', 'error'].includes(c.status), t0: live.t0 ?? c.t0 })

  return (
    <div className="space-y-4">
      <PageHeader title={`${c.technique_id} on ${c.target_host}`}><StatusBadge status={status} /><VerdictBadge verdict={v} /></PageHeader>
      <Card><Timeline steps={steps} /></Card>
      {status === 'planned' && approval?.status === 'pending' && <Banner tone="yellow">{t('campDetail.waitingApproval')} — <Link href="/approvals/">{t('campDetail.seeApprovals')}</Link>.</Banner>}
      {(approval?.status === 'rejected' || approval?.status === 'expired') && <Banner tone="red">{t('campDetail.approvalSettled', { status: approval.status, reason: approval.reason ? `: ${approval.reason}` : '' })}</Banner>}
      {v === 'detected' && <Banner tone="green">{mttd !== null ? t('campDetail.detectedIn', { time: seconds(mttd) }) : t('campDetail.detected')}</Banner>}
      {(v === 'miss' || v === 'partial') && <Banner tone="red">{v === 'miss' ? t('campDetail.notDetected') : t('campDetail.partiallyDetected')} {t('campDetail.missTail')}</Banner>}
      {v === 'inconclusive' && <Banner tone="yellow">{t('campDetail.inconclusive')}</Banner>}
      <div className="grid gap-4 md:grid-cols-3">
        <Card title={t('col.campaign')} className="md:col-span-2">
          <dl className="grid grid-cols-2 gap-2 text-sm">
            {[[t('col.inject'), c.inject_id], [t('col.mode'), c.mode], [t('campDetail.initiatedBy'), c.initiated_by], [t('campDetail.authorizedBy'), c.authorized_by ?? '—'],
              ['T0', dt(c.t0)], [t('campDetail.expectedEnd'), dt(c.t_expected_end)], [t('col.created'), dt(c.created_at)], ['MTTD', seconds(mttd)]].map(([k, val]) => (
              <div key={k}><dt className="text-xs text-muted-foreground">{k}</dt><dd>{val}</dd></div>))}
          </dl>
        </Card>
        <Card title={t('campDetail.siemResult')}>{verdict ? (
          <dl className="space-y-1 text-sm"><div><dt className="text-xs text-muted-foreground">{t('col.verdict')}</dt><dd>{t(`verdict.${verdict.verdict}`)}</dd></div>
            <div><dt className="text-xs text-muted-foreground">{t('campDetail.matchingEvents')}</dt><dd>{verdict.events_found}</dd></div>
            <div><dt className="text-xs text-muted-foreground">{t('campDetail.queriedAt')}</dt><dd>{dt(verdict.t_queried)}</dd></div></dl>
        ) : <p className="text-sm text-muted-foreground">{t('campDetail.noVerdict')}</p>}</Card>
      </div>
      <Card title={t('nav.gaps')}>{gaps.length === 0 ? <p className="text-sm text-muted-foreground">{t('common.none')}</p> : (
        <ul className="space-y-2 text-sm">{gaps.map((g) => <li key={g.id}><Badge tone="red">{t(`gap.${g.gap_type}`)}</Badge> <span className="text-muted-foreground">{g.description}</span></li>)}</ul>)}</Card>
      <Card title={t('campDetail.sigmaDrafts')}>{sigma_rules.length === 0 ? <p className="text-sm text-muted-foreground">{t('common.none')}</p> : (
        <ul className="space-y-2 text-sm">{sigma_rules.map((r) => <li key={r.id}><Link href={`/sigma/detail/?id=${r.id}`}>{r.title}</Link> <Badge>{r.status}</Badge></li>)}</ul>)}</Card>
    </div>
  )
}
export default function Page() { return <Suspense fallback={<Loading />}><Detail /></Suspense> }
