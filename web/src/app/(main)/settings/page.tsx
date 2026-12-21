'use client'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Badge, Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useUser } from '@/lib/user'
import { useT } from '@/components/providers'

export default function Settings() {
  const t = useT()
  const user = useUser()
  const q = useQuery({ queryKey: ['settings'], queryFn: api.settings.get, enabled: user?.role === 'admin' })
  const health = useMutation({ mutationFn: api.settings.health })
  if (user?.role !== 'admin') return <Banner tone="yellow">{t('settings.adminOnly')}</Banner>
  if (q.isLoading) return <Loading />
  if (q.error || !q.data) return <ErrorBox error={q.error} />
  const s = q.data
  const row = (k: string, v: React.ReactNode) => <div key={k} className="flex justify-between border-b border-border py-1.5 text-sm"><dt className="text-muted-foreground">{k}</dt><dd>{v}</dd></div>
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.settings')} />
      <Banner tone="yellow">{t('settings.readonly')}</Banner>
      <Tabs defaultValue="connections">
        <TabsList><TabsTrigger value="connections">{t('settings.connections')}</TabsTrigger><TabsTrigger value="scope">{t('settings.scope')}</TabsTrigger></TabsList>
        <TabsContent value="connections" className="space-y-4">
          <Card title="OpenAEV"><dl>{row(t('settings.baseUrl'), s.openaev.base_url)}{row(t('settings.apiKey'), s.openaev.api_key_configured ? <Badge tone="green">{t('settings.configured')}</Badge> : <Badge tone="red">{t('settings.missing')}</Badge>)}
            {row(t('settings.timeout'), `${s.openaev.timeout_seconds}s`)}{row(t('settings.maxRetries'), s.openaev.max_retries)}</dl></Card>
          <Card title="FortiSIEM"><dl>{row(t('settings.baseUrl'), s.siem.base_url)}{row(t('settings.user'), s.siem.username)}{row(t('settings.pwd'), s.siem.password_configured ? <Badge tone="green">{t('settings.configured')}</Badge> : <Badge tone="red">{t('settings.missing')}</Badge>)}
            {row(t('settings.timeout'), `${s.siem.timeout_seconds}s`)}{row(t('settings.rateLimit'), `${s.siem.rate_limit_rps} req/s`)}</dl></Card>
          <Card title={t('settings.connectivity')}>
            <Button disabled={health.isPending} onClick={() => health.mutate()}>{t('settings.testConnections')}</Button>
            <ErrorBox error={health.error} />
            {health.data && <ul className="mt-3 space-y-1 text-sm">{Object.entries(health.data).map(([k, v]) => (
              <li key={k}><Badge tone={v.ok ? 'green' : 'red'}>{v.ok ? t('settings.ok') : t('settings.failed')}</Badge> {k}{v.error ? t('settings.seeServerLogs', { error: v.error }) : ''}</li>))}</ul>}
          </Card>
        </TabsContent>
        <TabsContent value="scope"><Card title={t('settings.canaryScope')}><dl>{row(t('settings.hosts'), s.scope.canary_hosts.join(', ') || '—')}{row(t('settings.users'), s.scope.canary_users.join(', ') || '—')}
          {row(t('settings.maxEvents'), s.scope.max_events_per_campaign)}</dl></Card></TabsContent>
      </Tabs>
    </div>
  )
}
