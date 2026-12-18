'use client'
import { useEffect, useRef } from 'react'

const TONES = {
  green: 'bg-emerald-900/60 text-emerald-300 border-emerald-700',
  red: 'bg-red-900/60 text-red-300 border-red-700',
  yellow: 'bg-amber-900/60 text-amber-300 border-amber-700',
  gray: 'bg-slate-800 text-slate-300 border-slate-600',
  blue: 'bg-sky-900/60 text-sky-300 border-sky-700',
} as const
export type Tone = keyof typeof TONES

export function Badge({ tone = 'gray', children }: { tone?: Tone; children: React.ReactNode }) {
  return <span className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}>{children}</span>
}

export function Card({ title, children, className = '' }: { title?: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border border-slate-800 bg-slate-900/60 p-4 ${className}`}>
      {title && <h2 className="mb-3 text-sm font-semibold text-slate-300">{title}</h2>}
      {children}
    </section>
  )
}

export function Button({ variant = 'primary', ...p }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'danger' | 'ghost' }) {
  const v = { primary: 'bg-sky-600 hover:bg-sky-500', danger: 'bg-red-700 hover:bg-red-600', ghost: 'bg-slate-800 hover:bg-slate-700' }[variant]
  return <button {...p} className={`rounded px-3 py-1.5 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50 ${v} ${p.className ?? ''}`} />
}

export function Banner({ tone, children }: { tone: 'green' | 'red' | 'yellow'; children: React.ReactNode }) {
  return <div role="status" className={`rounded border px-3 py-2 text-sm ${TONES[tone]}`}>{children}</div>
}

export function ErrorBox({ error }: { error: unknown }) {
  return error ? <Banner tone="red">{error instanceof Error ? error.message : 'Something went wrong'}</Banner> : null
}

export function Loading({ text = 'Loading…' }: { text?: string }) {
  return <p className="text-sm text-slate-500">{text}</p>
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    ref.current?.focus()
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={onClose}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title}
        className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-5" onClick={(e) => e.stopPropagation()}>
        <h3 className="mb-3 text-base font-semibold">{title}</h3>
        {children}
      </div>
    </div>
  )
}

export function PageHeader({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="mb-4 flex items-center justify-between">
      <h1 className="text-xl font-semibold">{title}</h1>
      <div className="flex gap-2">{children}</div>
    </div>
  )
}
