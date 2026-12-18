'use client'
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { Contract } from '@/lib/types'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Badge, Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useT } from '@/components/providers'
import { useUser } from '@/lib/user'

const TACTICS = ['initial_access', 'execution', 'persistence', 'privilege_escalation', 'defense_evasion', 'credential_access',
  'discovery', 'lateral_movement', 'collection', 'command_and_control', 'exfiltration', 'impact']

function NewInject({ contracts, onDone }: { contracts: Contract[]; onDone: () => void }) {
  const [f, setF] = useState({ id: '', technique_id: '', technique_name: '', tactic: 'discovery', description: '', events: '',
    window: 120, blast: 'low' as 'low' | 'medium', contract: '', platform: 'linux' })
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((p) => ({ ...p, [k]: v }))
  const create = useMutation({
    mutationFn: () => api.catalog.create({ id: f.id.trim(), technique_id: f.technique_id.trim(), technique_name: f.technique_name.trim(), tactic: f.tactic,
      description: f.description.trim(), expected_event_ids: f.events.split(',').map((x) => x.trim()).filter(Boolean),
      detection_window_seconds: f.window, blast_radius: f.blast, injector_contract_id: f.contract, platform: f.platform }),
    onSuccess: onDone,
  })
  const picked = contracts.find((c) => c.id === f.contract)
  return (
    <Card title="New inject">
      <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); create.mutate() }}>
        <div className="space-y-1 sm:col-span-2"><Label htmlFor="contract">ThreatOps contract (what actually runs)</Label>
          <select id="contract" className="w-full" required value={f.contract} onChange={(e) => set('contract', e.target.value)}>
            <option value="">Select…</option>
            {contracts.filter((c) => c.executable).map((c) => <option key={c.id} value={c.id}>{c.label} — {(c.platforms ?? []).join('/')}</option>)}</select>
          <p className="text-xs text-muted-foreground">Injects never carry commands: they only point at a contract already vetted in ThreatOps.{picked ? '' : ' Only executable (implant) contracts are listed.'}</p></div>
        <div className="space-y-1"><Label htmlFor="iid">Id</Label><Input id="iid" required placeholder="linux-enum-accounts" value={f.id} onChange={(e) => set('id', e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="tid">Technique id</Label><Input id="tid" required placeholder="T1087.001" value={f.technique_id} onChange={(e) => set('technique_id', e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="tn">Technique name</Label><Input id="tn" required value={f.technique_name} onChange={(e) => set('technique_name', e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="tac">Tactic</Label>
          <select id="tac" className="w-full" value={f.tactic} onChange={(e) => set('tactic', e.target.value)}>{TACTICS.map((t) => <option key={t}>{t}</option>)}</select></div>
        <div className="space-y-1 sm:col-span-2"><Label htmlFor="desc">Description</Label><Input id="desc" maxLength={500} value={f.description} onChange={(e) => set('description', e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="ev">Expected SIEM events (comma separated)</Label><Input id="ev" required placeholder="4688, 1" value={f.events} onChange={(e) => set('events', e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="win">Detection window (s)</Label><Input id="win" type="number" min={30} value={f.window} onChange={(e) => set('window', +e.target.value)} /></div>
        <div className="space-y-1"><Label htmlFor="pf">Target OS</Label>
          <select id="pf" className="w-full" value={f.platform} onChange={(e) => set('platform', e.target.value)}><option value="linux">linux</option><option value="windows">windows</option><option value="macos">macos</option><option value="any">any</option></select></div>
        <div className="space-y-1"><Label htmlFor="bl">Blast radius</Label>
          <select id="bl" className="w-full" value={f.blast} onChange={(e) => set('blast', e.target.value as 'low' | 'medium')}><option value="low">low</option><option value="medium">medium (needs approval to run)</option></select></div>
        <div className="sm:col-span-2 space-y-2">
          <Banner tone="blue">New injects start <b>unapproved</b>. A reviewer other than you must approve them before the agent or anyone can run them.</Banner>
          <ErrorBox error={create.error} />
          <Button type="submit" disabled={create.isPending}>Create inject</Button></div>
      </form>
    </Card>
  )
}

export default function Injects() {
  const t = useT()
  const user = useUser()
  const qc = useQueryClient()
  const [adding, setAdding] = useState(false)
  const cat = useQuery({ queryKey: ['catalog'], queryFn: api.catalog.list })
  const contracts = useQuery({ queryKey: ['contracts'], queryFn: api.catalog.contracts, enabled: adding, staleTime: 300_000, retry: false })
  const refresh = () => { qc.invalidateQueries({ queryKey: ['catalog'] }); setAdding(false) }
  const act = useMutation({ mutationFn: async (a: { op: 'approve' | 'revoke' | 'remove'; id: string }) => { await api.catalog[a.op](a.id) }, onSuccess: refresh })
  const canCreate = user?.role === 'operator' || user?.role === 'admin'
  const canReview = user?.role === 'reviewer' || user?.role === 'admin'
  const items = useMemo(() => [...(cat.data?.items ?? [])].sort((a, b) => a.tactic.localeCompare(b.tactic) || a.id.localeCompare(b.id)), [cat.data])
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.injects')}>{canCreate && <Button onClick={() => setAdding((v) => !v)}>{adding ? 'Close' : 'New inject'}</Button>}</PageHeader>
      {adding && (contracts.isLoading ? <Loading /> : contracts.error ? <ErrorBox error={contracts.error} /> : <NewInject contracts={contracts.data?.items ?? []} onDone={refresh} />)}
      <ErrorBox error={act.error ?? cat.error} />
      {cat.isLoading ? <Loading /> : (
        <Table><TableHeader><TableRow><TableHead>Id</TableHead><TableHead>Technique</TableHead><TableHead>Tactic</TableHead><TableHead>Blast</TableHead><TableHead>Status</TableHead><TableHead>OS</TableHead><TableHead>Runs on</TableHead><TableHead>Source</TableHead><TableHead /></TableRow></TableHeader>
          <TableBody>{items.map((i) => (
            <TableRow key={i.id}>
              <TableCell>{i.id}</TableCell><TableCell>{i.technique_id} <span className="text-muted-foreground">{i.technique_name}</span></TableCell><TableCell>{i.tactic}</TableCell>
              <TableCell><Badge tone={i.blast_radius === 'low' ? 'green' : i.blast_radius === 'medium' ? 'yellow' : 'red'}>{i.blast_radius}</Badge></TableCell>
              <TableCell>{i.approved ? <Badge tone="green">approved{i.approved_by ? ` by ${i.approved_by}` : ''}</Badge> : <Badge tone="yellow">pending approval</Badge>}</TableCell>
              <TableCell className="text-xs">{i.platform || 'any'}</TableCell>
              <TableCell className="text-xs">{i.executable ? 'ThreatOps contract' : 'not mapped'}</TableCell>
              <TableCell className="text-xs">{i.source === 'custom' ? `custom · ${i.created_by}` : 'catalog file'}</TableCell>
              <TableCell className="space-x-2 whitespace-nowrap">
                {i.source === 'custom' && canReview && !i.approved && i.created_by !== user?.username && <Button disabled={act.isPending} onClick={() => act.mutate({ op: 'approve', id: i.id })}>Approve</Button>}
                {i.source === 'custom' && canReview && i.approved && <Button variant="ghost" disabled={act.isPending} onClick={() => act.mutate({ op: 'revoke', id: i.id })}>Revoke</Button>}
                {i.source === 'custom' && user?.role === 'admin' && <Button variant="danger" disabled={act.isPending} onClick={() => confirm(`Delete inject ${i.id}?`) && act.mutate({ op: 'remove', id: i.id })}>Delete</Button>}
              </TableCell>
            </TableRow>))}</TableBody></Table>)}
    </div>
  )
}
