'use client'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Badge, Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useUser } from '../layout'
import { useT } from '@/components/providers'

export default function Settings() {
  const t = useT()
  const user = useUser()
  const [tab, setTab] = useState<'connections' | 'scope'>('connections')
  const q = useQuery({ queryKey: ['settings'], queryFn: api.settings.get, enabled: user?.role === 'admin' })
  const health = useMutation({ mutationFn: api.settings.health })
  if (user?.role !== 'admin') return <Banner tone="yellow">Settings are available to administrators only.</Banner>
  if (q.isLoading) return <Loading />
  if (q.error || !q.data) return <ErrorBox error={q.error} />
  const s = q.data
  const row = (k: string, v: React.ReactNode) => <div key={k} className="flex justify-between border-b border-slate-800 py-1.5 text-sm"><dt className="text-slate-400">{k}</dt><dd>{v}</dd></div>
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.settings')} />
      <Banner tone="yellow">Settings are read-only here by design. The canary scope, secrets and approval policy are set in the deployment configuration and need a restart, so a hijacked session can never widen what CyclOps may touch.</Banner>
      <div className="flex gap-2">{(['connections', 'scope'] as const).map((k) => (
        <button key={k} onClick={() => setTab(k)} className={`rounded px-3 py-1.5 text-sm ${tab === k ? 'bg-slate-800 text-white' : 'text-slate-400'}`}>{k === 'connections' ? 'Connections' : 'Scope'}</button>))}</div>
      {tab === 'connections' ? (
        <>
          <Card title="OpenAEV"><dl>{row('Base URL', s.openaev.base_url)}{row('API key', s.openaev.api_key_configured ? <Badge tone="green">configured</Badge> : <Badge tone="red">missing</Badge>)}
            {row('Timeout', `${s.openaev.timeout_seconds}s`)}{row('Max retries', s.openaev.max_retries)}</dl></Card>
          <Card title="FortiSIEM"><dl>{row('Base URL', s.siem.base_url)}{row('User', s.siem.username)}{row('Password', s.siem.password_configured ? <Badge tone="green">configured</Badge> : <Badge tone="red">missing</Badge>)}
            {row('Timeout', `${s.siem.timeout_seconds}s`)}{row('Rate limit', `${s.siem.rate_limit_rps} req/s`)}</dl></Card>
          <Card title="Connectivity">
            <Button disabled={health.isPending} onClick={() => health.mutate()}>Test connections</Button>
            <ErrorBox error={health.error} />
            {health.data && <ul className="mt-3 space-y-1 text-sm">{Object.entries(health.data).map(([k, v]) => (
              <li key={k}><Badge tone={v.ok ? 'green' : 'red'}>{v.ok ? 'OK' : 'FAILED'}</Badge> {k}{v.error ? ` — ${v.error} (see server logs)` : ''}</li>))}</ul>}
          </Card>
        </>
      ) : (
        <Card title="Canary scope"><dl>{row('Hosts', s.scope.canary_hosts.join(', ') || '—')}{row('Users', s.scope.canary_users.join(', ') || '—')}
          {row('Max events / campaign', s.scope.max_events_per_campaign)}</dl></Card>)}
    </div>
  )
}
