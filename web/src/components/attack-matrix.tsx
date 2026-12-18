'use client'
import Link from 'next/link'
import type { MatrixColumn, Cell } from '@/lib/matrix'
import { seconds } from '@/lib/format'

const COLOR: Record<Cell, string> = {
  detected: 'bg-success/25 border-success/60 hover:bg-success/35', partial: 'bg-warning/25 border-warning/60 hover:bg-warning/35',
  miss: 'bg-destructive/25 border-destructive/60 hover:bg-destructive/35', untested: 'bg-muted/60 border-border',
}
const LABEL: Record<Cell, string> = { detected: 'Detected', partial: 'Partial', miss: 'Miss', untested: 'Not tested' }

export function AttackMatrix({ columns }: { columns: MatrixColumn[] }) {
  if (columns.length === 0) return <p className="text-sm text-muted-foreground">No techniques in the catalog.</p>
  return (
    <div className="grid gap-3 overflow-x-auto" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(9rem, 1fr))` }}>
      {columns.map((col) => (
        <div key={col.tactic} className="space-y-1.5">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{col.tactic}</h3>
          {col.techniques.map((t) => {
            const tip = `${t.technique_id} — ${t.name}\n${LABEL[t.cell]}${t.mttd !== null ? ` · MTTD ${seconds(t.mttd)}` : ''}`
            const cls = `block rounded-md border p-2 text-xs transition-colors text-foreground ${COLOR[t.cell]}`
            return t.last_campaign ? (
              <Link key={t.technique_id} href={`/campaigns/?technique_id=${t.technique_id}`} title={tip} className={cls}>
                <div className="font-mono">{t.technique_id}</div><div className="truncate">{t.name}</div>
                <span className="sr-only">{LABEL[t.cell]}</span>
              </Link>
            ) : (
              <div key={t.technique_id} title={tip} className={cls}>
                <div className="font-mono">{t.technique_id}</div><div className="truncate">{t.name}</div>
                <span className="sr-only">{LABEL[t.cell]}</span>
              </div>
            )
          })}
        </div>
      ))}
    </div>
  )
}
