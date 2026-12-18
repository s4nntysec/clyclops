'use client'
// Thin app-level layer over the shadcn/ui primitives in ./ui/*. Pages import
// from here so the look can change in one place.
import { AlertCircle, CheckCircle2, Info, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge as ShBadge } from '@/components/ui/badge'
import { Button as ShButton } from '@/components/ui/button'
import { Card as ShCard, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

const TONES = {
  green: 'border-success/40 bg-success/15 text-success',
  red: 'border-destructive/40 bg-destructive/15 text-red-300',
  yellow: 'border-warning/40 bg-warning/15 text-warning',
  gray: 'border-border bg-muted text-muted-foreground',
  blue: 'border-primary/50 bg-primary/20 text-blue-300',
} as const
export type Tone = keyof typeof TONES

export function Badge({ tone = 'gray', children }: { tone?: Tone; children: React.ReactNode }) {
  return <ShBadge variant="outline" className={cn('font-medium', TONES[tone])}>{children}</ShBadge>
}

export function Card({ title, children, className = '' }: { title?: string; children: React.ReactNode; className?: string }) {
  return (
    <ShCard className={cn('border-border/70 bg-card/80 backdrop-blur', className)}>
      {title && <CardHeader className="pb-2"><CardTitle className="text-sm font-medium text-muted-foreground">{title}</CardTitle></CardHeader>}
      <CardContent className={title ? '' : 'pt-6'}>{children}</CardContent>
    </ShCard>
  )
}

export function Button({ variant = 'primary', ...p }: Omit<React.ComponentProps<typeof ShButton>, 'variant'> & { variant?: 'primary' | 'danger' | 'ghost' }) {
  const map = { primary: 'default', danger: 'destructive', ghost: 'secondary' } as const
  return <ShButton variant={map[variant]} size="sm" {...p} />
}

const BANNER = {
  green: { icon: CheckCircle2, cls: TONES.green }, red: { icon: AlertCircle, cls: TONES.red },
  yellow: { icon: TriangleAlert, cls: TONES.yellow }, blue: { icon: Info, cls: TONES.blue },
}
export function Banner({ tone, children }: { tone: 'green' | 'red' | 'yellow' | 'blue'; children: React.ReactNode }) {
  const { icon: Icon, cls } = BANNER[tone]
  return (
    <Alert className={cn('flex items-start gap-3 py-2.5', cls)}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <AlertDescription className="text-sm text-foreground/90">{children}</AlertDescription>
    </Alert>
  )
}

export function ErrorBox({ error }: { error: unknown }) {
  return error ? <Banner tone="red">{error instanceof Error ? error.message : 'Something went wrong'}</Banner> : null
}

export function Loading({ text = 'Loading…' }: { text?: string }) {
  return (
    <div className="space-y-2" role="status" aria-label={text}>
      <Skeleton className="h-6 w-1/3" /><Skeleton className="h-24 w-full" /><span className="sr-only">{text}</span>
    </div>
  )
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="border-border bg-card sm:max-w-md">
        <DialogHeader><DialogTitle>{title}</DialogTitle></DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  )
}

export function PageHeader({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="mb-5 flex items-center justify-between">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <div className="flex gap-2">{children}</div>
    </div>
  )
}
