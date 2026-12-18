'use client'
import { Badge, type Tone } from './ui'
import { useT } from './providers'
import type { CampaignStatus, Verdict } from '@/lib/types'
import type { Step } from '@/lib/reducers'

const VERDICT_TONE: Record<Verdict, Tone> = { detected: 'green', partial: 'yellow', miss: 'red', inconclusive: 'gray' }
const STATUS_TONE: Record<CampaignStatus, Tone> = { planned: 'gray', running: 'blue', completed: 'green', aborted: 'yellow', error: 'red' }

export function VerdictBadge({ verdict }: { verdict: Verdict | null | undefined }) {
  const t = useT()
  return verdict ? <Badge tone={VERDICT_TONE[verdict]}>{t(`verdict.${verdict}`)}</Badge> : <span className="text-muted-foreground">—</span>
}

export function StatusBadge({ status }: { status: CampaignStatus }) {
  const t = useT()
  return <Badge tone={STATUS_TONE[status]}>{t(`status.${status}`)}</Badge>
}

const DOT: Record<Step['state'], string> = {
  done: 'bg-success border-success', active: 'bg-accent border-accent animate-pulse',
  pending: 'border-muted-foreground/50', failed: 'bg-destructive border-destructive', skipped: 'border-border opacity-50',
}

export function Timeline({ steps }: { steps: Step[] }) {
  const t = useT()
  return (
    <ol className="flex items-center gap-2" aria-label="progress">
      {steps.map((s, i) => (
        <li key={s.key} className="flex items-center gap-2">
          <span className={`h-3 w-3 rounded-full border-2 ${DOT[s.state]}`} aria-hidden />
          <span className={`text-xs ${s.state === 'pending' || s.state === 'skipped' ? 'text-muted-foreground' : 'text-foreground'}`}>
            {t(`step.${s.key}`)}<span className="sr-only"> ({s.state})</span>
          </span>
          {i < steps.length - 1 && <span className="h-px w-6 bg-border" aria-hidden />}
        </li>
      ))}
    </ol>
  )
}
