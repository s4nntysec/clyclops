'use client'
import Link from 'next/link'
import type { MatrixColumn, Cell } from '@/lib/matrix'
import { seconds } from '@/lib/format'

const COLOR: Record<Cell, string> = {
  detected: 'bg-emerald-800 border-emerald-600', partial: 'bg-amber-700 border-amber-500',
  miss: 'bg-red-800 border-red-600', untested: 'bg-slate-800 border-slate-700',
}
const LABEL: Record<Cell, string> = { detected: 'Detected', partial: 'Partial', miss: 'Miss', untested: 'Not tested' }

export function AttackMatrix({ columns }: { columns: MatrixColumn[] }) {
  if (columns.length === 0) return <p className="text-sm text-slate-500">No techniques in the catalog.</p>
  return (
    <div className="grid gap-3 overflow-x-auto" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(9rem, 1fr))` }}>
      {columns.map((col) => (
        <div key={col.tactic} className="space-y-1.5">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">{col.tactic}</h3>
          {col.techniques.map((t) => {
            const tip = `${t.technique_id} — ${t.name}\n${LABEL[t.cell]}${t.mttd !== null ? ` · MTTD ${seconds(t.mttd)}` : ''}`
            const cls = `block rounded border p-2 text-xs text-slate-100 ${COLOR[t.cell]}`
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
