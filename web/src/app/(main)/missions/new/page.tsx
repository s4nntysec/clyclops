'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Banner, Button, Card, ErrorBox, Loading, PageHeader } from '@/components/ui'

export default function NewMission() {
  const router = useRouter()
  const scope = useQuery({ queryKey: ['scope'], queryFn: api.scope.get, staleTime: 300_000 })
  const [goal, setGoal] = useState('')
  const [host, setHost] = useState('')
  const [mode, setMode] = useState<'execute' | 'measure'>('execute')
  const [dry, setDry] = useState(true)
  const [blast, setBlast] = useState<'low' | 'medium'>('low')
  const [steps, setSteps] = useState(5)
  const [minutes, setMinutes] = useState(60)
  const [repeats, setRepeats] = useState(1)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const hosts = scope.data?.canary_hosts ?? []
  const real = mode === 'execute' && !dry

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      const r = await api.missions.start({ goal, target_host: host, mode, dry_run: dry,
        budget: { max_steps: steps, max_duration_seconds: minutes * 60, max_repeats_per_inject: repeats, max_blast_radius: blast } })
      router.push(`/missions/detail/?id=${r.mission_id}`)
    } catch (err) { setError(err); setBusy(false) }
  }

  if (scope.isLoading) return <Loading />
  return (
    <div className="max-w-xl">
      <PageHeader title="New mission" />
      <Card>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-1"><Label htmlFor="goal">Goal</Label>
            <textarea id="goal" className="min-h-20 w-full" maxLength={500} required value={goal} onChange={(e) => setGoal(e.target.value)}
              placeholder="e.g. Measure our detection of execution and discovery techniques on this host" /></div>
          <div className="space-y-1"><Label htmlFor="host">Target host (canary only)</Label>
            <select id="host" className="w-full" value={host} onChange={(e) => setHost(e.target.value)} required>
              <option value="">Select…</option>{hosts.map((h) => <option key={h}>{h}</option>)}</select></div>
          <div className="space-y-1"><Label htmlFor="mode">Mode</Label>
            <select id="mode" className="w-full" value={mode} onChange={(e) => setMode(e.target.value as 'execute' | 'measure')}>
              <option value="execute">execute — fire injects on the canary host</option>
              <option value="measure">measure — only check the SIEM, nothing is fired</option></select></div>
          <div className="flex items-center gap-2"><Checkbox id="dry" checked={dry} onCheckedChange={(v) => setDry(v === true)} />
            <Label htmlFor="dry">Dry run (nothing is sent to ThreatOps)</Label></div>
          <fieldset className="space-y-3 rounded-lg border border-border p-3"><legend className="px-1 text-sm text-muted-foreground">Budget (hard limits)</legend>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1"><Label htmlFor="steps">Max steps</Label><Input id="steps" type="number" min={1} max={25} value={steps} onChange={(e) => setSteps(+e.target.value)} /></div>
              <div className="space-y-1"><Label htmlFor="min">Max minutes</Label><Input id="min" type="number" min={1} max={240} value={minutes} onChange={(e) => setMinutes(+e.target.value)} /></div>
              <div className="space-y-1"><Label htmlFor="rep">Repeats / inject</Label><Input id="rep" type="number" min={1} max={3} value={repeats} onChange={(e) => setRepeats(+e.target.value)} /></div>
            </div>
            <div className="space-y-1"><Label htmlFor="blast">Highest blast radius the agent may pick</Label>
              <select id="blast" className="w-full" value={blast} onChange={(e) => setBlast(e.target.value as 'low' | 'medium')}>
                <option value="low">low — runs without further approval</option>
                <option value="medium">medium — each medium step waits for a reviewer</option></select>
              <p className="text-xs text-muted-foreground">High blast radius injects are never chosen autonomously.</p></div>
          </fieldset>
          {real && <Banner tone="yellow">The agent will really execute approved simulations on {host || 'the host'} until the goal is covered or the budget ends. You can abort at any time.</Banner>}
          <ErrorBox error={error} />
          <Button type="submit" disabled={busy || !goal.trim() || !host}>Start mission</Button>
        </form>
      </Card>
    </div>
  )
}
