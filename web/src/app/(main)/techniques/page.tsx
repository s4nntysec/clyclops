'use client'
import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { AttackMatrix } from '@/components/attack-matrix'
import { buildMatrix } from '@/lib/matrix'
import { Card, ErrorBox, Loading, PageHeader } from '@/components/ui'
import { useT } from '@/components/providers'

export default function Techniques() {
  const t = useT()
  const cat = useQuery({ queryKey: ['catalog'], queryFn: api.catalog.list })
  const camps = useQuery({ queryKey: ['campaigns', 'matrix'], queryFn: () => api.campaigns.list({ status: 'completed', limit: 200 }) })
  const cols = useMemo(() => buildMatrix(cat.data?.items ?? [], camps.data?.items ?? []), [cat.data, camps.data])
  if (cat.isLoading || camps.isLoading) return <Loading />
  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.techniques')} />
      <ErrorBox error={cat.error ?? camps.error} />
      <Card>
        <div className="mb-3 flex gap-3 text-xs text-muted-foreground">
          {[['bg-success/60', 'Detected'], ['bg-warning/60', 'Partial'], ['bg-destructive/60', 'Miss'], ['bg-muted', 'Not tested']].map(([c, l]) => (
            <span key={l} className="flex items-center gap-1"><span className={`h-3 w-3 rounded ${c}`} />{l}</span>))}
        </div>
        <AttackMatrix columns={cols} />
        <p className="mt-3 text-xs text-muted-foreground">Based on each technique’s latest conclusive campaign (of the last 200 completed). Inconclusive runs never colour a cell.</p>
      </Card>
    </div>
  )
}
