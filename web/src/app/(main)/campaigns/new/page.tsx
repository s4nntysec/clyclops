'use client'
import { useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Label } from '@/components/ui/label'
import { Checkbox } from '@/components/ui/checkbox'
import { Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useT } from '@/components/providers'

export default function NewCampaign() {
  const t = useT()
  const router = useRouter()
  const cat = useQuery({ queryKey: ['catalog'], queryFn: api.catalog.list, staleTime: 300_000 })
  const scope = useQuery({ queryKey: ['scope'], queryFn: api.scope.get, staleTime: 300_000 })
  const [tactic, setTactic] = useState('')
  const [injectId, setInjectId] = useState('')
  const [host, setHost] = useState('')
  const [mode, setMode] = useState<'execute' | 'measure'>('measure')
  const [dryRun, setDryRun] = useState(true)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  const injects = useMemo(() => (cat.data?.items ?? []).filter((i) => i.approved && (!tactic || i.tactic === tactic)), [cat.data, tactic])
  const tactics = useMemo(() => [...new Set((cat.data?.items ?? []).filter((i) => i.approved).map((i) => i.tactic))].sort(), [cat.data])
  const inject = injects.find((i) => i.id === injectId)
  const hosts = scope.data?.canary_hosts ?? []
  const hostOK = hosts.includes(host)
  const needsApproval = !!inject && mode === 'execute' && !dryRun && inject.blast_radius !== 'low'

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!inject || !hostOK) return
    setBusy(true); setError(null)
    try {
      const r = await api.campaigns.create({ inject_id: inject.id, target_host: host, mode, dry_run: dryRun })
      router.push(`/campaigns/detail/?id=${r.campaign_id}`)
    } catch (err) { setError(err); setBusy(false) }
  }

  if (cat.isLoading || scope.isLoading) return <Loading />
  return (
    <div className="max-w-xl">
      <PageHeader title={t('campaigns.new')} />
      <Card>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-1"><Label htmlFor="tac">{t('col.tactic')}</Label>
            <select id="tac" className="w-full" value={tactic} onChange={(e) => { setTactic(e.target.value); setInjectId('') }}>
              <option value="">{t('common.allTactics')}</option>{tactics.map((tc) => <option key={tc}>{tc}</option>)}</select></div>
          <div className="space-y-1"><Label htmlFor="inj">{t('col.inject')}</Label>
            <select id="inj" className="w-full" value={injectId} onChange={(e) => setInjectId(e.target.value)} required>
              <option value="">{t('common.select')}</option>{injects.map((i) => <option key={i.id} value={i.id}>{i.technique_id} — {i.technique_name} ({i.blast_radius})</option>)}</select>
            {inject && <p className="text-xs text-muted-foreground">{inject.description} {t('campNew.injectMeta', { events: inject.expected_event_ids.join(', '), window: inject.detection_window_seconds })}</p>}</div>
          <div className="space-y-1"><Label htmlFor="host">{t('campNew.targetHost')}</Label>
            <select id="host" className="w-full" value={host} onChange={(e) => setHost(e.target.value)} required>
              <option value="">{t('common.select')}</option>{hosts.map((h) => <option key={h}>{h}</option>)}</select>
            {hosts.length === 0 && <p className="text-xs text-red-400">{t('campNew.noCanary')}</p>}</div>
          <div className="space-y-1"><Label htmlFor="mode">{t('col.mode')}</Label>
            <select id="mode" className="w-full" value={mode} onChange={(e) => setMode(e.target.value as 'execute' | 'measure')}>
              <option value="measure">{t('campNew.modeMeasure')}</option>
              <option value="execute">{t('campNew.modeExecute')}</option></select></div>
          <div className="flex items-center gap-2"><Checkbox id="dry" checked={dryRun} onCheckedChange={(v) => setDryRun(v === true)} />
            <Label htmlFor="dry">{t('campNew.dryRun')}</Label></div>
          {needsApproval && <Banner tone="yellow">{t('campNew.needsApproval', { blast: inject?.blast_radius ?? '' })}</Banner>}
          {mode === 'execute' && !dryRun && !needsApproval && inject && <Banner tone="yellow">{t('campNew.willExecute', { host: host || t('common.theHost') })}</Banner>}
          <ErrorBox error={error} />
          <Button type="submit" disabled={busy || !inject || !hostOK}>{t('campNew.create')}</Button>
        </form>
      </Card>
    </div>
  )
}
