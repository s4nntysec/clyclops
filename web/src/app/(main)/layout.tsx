'use client'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { useEffect, useRef, useState } from 'react'
import { Activity, Bot, FlaskConical, ClipboardCheck, FileCode2, Grid3x3, LayoutDashboard, LogOut, Menu, Radar, RefreshCw, ScrollText, Settings, ShieldAlert, X } from 'lucide-react'
import { LogoTile } from '@/components/logo'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, APIError } from '@/lib/api'
import { UserCtx } from '@/lib/user'
import type { User } from '@/lib/types'
import { useLang, useT } from '@/components/providers'
import { Loading } from '@/components/ui'

const NAV = [
  ['dashboard', '/dashboard/', LayoutDashboard], ['campaigns', '/campaigns/', Activity], ['missions', '/missions/', Bot], ['injects', '/injects/', FlaskConical], ['techniques', '/techniques/', Grid3x3], ['coverage', '/coverage/', Radar], ['retests', '/retests/', RefreshCw],
  ['gaps', '/gaps/', ShieldAlert], ['sigma', '/sigma/', FileCode2], ['approvals', '/approvals/', ClipboardCheck],
  ['audit', '/audit/', ScrollText], ['settings', '/settings/', Settings],
] as const

function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <LogoTile className="h-9 w-9" mark="h-5 w-5" />
      <span className="flex flex-col leading-none">
        <span className="text-[0.6rem] font-semibold uppercase tracking-[0.22em] text-muted-foreground">Soow Sigma</span>
        <span className="font-display text-lg font-semibold tracking-tight">CyclOps</span>
      </span>
    </div>
  )
}

function SidebarBody({ user, count, path, onNavigate, closeRef }: {
  user: User; count: number; path: string; onNavigate: () => void; closeRef?: React.Ref<HTMLButtonElement>
}) {
  const t = useT()
  const { lang, setLang } = useLang()
  const router = useRouter()
  const qc = useQueryClient()
  async function logout() {
    try { await api.auth.logout() } catch { /* the cookie is cleared server-side; leave regardless */ }
    qc.clear()
    router.replace('/login/')
  }
  return (
    <>
      <div className="mb-6 flex items-center justify-between px-2 pt-1">
        <Brand />
        {closeRef !== undefined && (
          <button ref={closeRef} onClick={onNavigate} aria-label={t('nav.closeMenu')} className="rounded-md p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground md:hidden"><X className="h-5 w-5" /></button>
        )}
      </div>
      <nav className="flex-1 space-y-1 overflow-y-auto" aria-label="main">
        {NAV.filter(([k]) => k !== 'settings' || user.role === 'admin').map(([k, href, Icon]) => {
          const active = path.startsWith(href.slice(0, -1))
          return (
            <Link key={k} href={href} onClick={onNavigate} aria-current={active ? 'page' : undefined}
              className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm no-underline transition-colors ${active ? 'bg-primary/20 text-foreground ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-muted hover:text-foreground'}`}>
              <Icon className={`h-4 w-4 ${active ? 'text-accent' : ''}`} aria-hidden />
              <span className="flex-1">{t(`nav.${k}`)}</span>
              {k === 'approvals' && count > 0 && <span className="rounded-full bg-warning px-1.5 text-xs font-semibold text-black" aria-label={t('nav.pending', { n: count })}>{count}</span>}
            </Link>
          )
        })}
      </nav>
      <div className="mt-2 space-y-2 border-t border-border pt-3 text-sm">
        <div className="px-2"><div className="font-medium">{user.username}</div><div className="text-xs capitalize text-muted-foreground">{user.role}</div></div>
        <div className="flex items-center gap-2 px-1">
          <select aria-label={t('nav.language')} className="h-8 flex-1 px-2 text-xs" value={lang} onChange={(e) => setLang(e.target.value as 'en' | 'pt-BR')}>
            <option value="en">English</option><option value="pt-BR">Português</option>
          </select>
          <button onClick={logout} title={t('auth.logout')} aria-label={t('auth.logout')} className="rounded-md p-2 text-muted-foreground hover:bg-muted hover:text-foreground"><LogOut className="h-4 w-4" /></button>
        </div>
      </div>
    </>
  )
}

export default function MainLayout({ children }: { children: React.ReactNode }) {
  const t = useT()
  const router = useRouter()
  const path = usePathname()
  const [open, setOpen] = useState(false)
  const closeBtn = useRef<HTMLButtonElement>(null)
  const me = useQuery({ queryKey: ['me'], queryFn: api.auth.me, retry: false, staleTime: 60_000 })
  const pending = useQuery({ queryKey: ['approvals'], queryFn: api.approvals.pending, enabled: !!me.data, refetchInterval: 30_000 })

  useEffect(() => {
    if (me.error instanceof APIError && me.error.status === 401) router.replace('/login/')
  }, [me.error, router])

  // Close the mobile drawer on navigation and lock body scroll / focus the close button while it is open.
  useEffect(() => { setOpen(false) }, [path])
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('keydown', onKey)
    document.body.style.overflow = 'hidden'
    closeBtn.current?.focus()
    return () => { document.removeEventListener('keydown', onKey); document.body.style.overflow = '' }
  }, [open])

  if (me.isLoading || !me.data) return <main className="p-8"><Loading /></main>
  const user = me.data
  const count = pending.data?.items.length ?? 0

  return (
    <UserCtx.Provider value={user}>
      <a href="#main" className="sr-only rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50">{t('nav.skip')}</a>
      <div className="flex min-h-screen">
        {/* Desktop sidebar */}
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-border bg-card/70 p-3 backdrop-blur md:flex">
          <SidebarBody user={user} count={count} path={path} onNavigate={() => {}} />
        </aside>

        {/* Mobile drawer */}
        {open && (
          <div className="fixed inset-0 z-40 md:hidden">
            <button aria-label={t('nav.closeMenu')} tabIndex={-1} className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setOpen(false)} />
            <aside className="absolute left-0 top-0 flex h-full w-72 max-w-[85vw] flex-col border-r border-border bg-card p-3 shadow-xl" aria-label="main navigation">
              <SidebarBody user={user} count={count} path={path} onNavigate={() => setOpen(false)} closeRef={closeBtn} />
            </aside>
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          {/* Mobile top bar */}
          <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-border bg-card/70 px-4 py-2.5 backdrop-blur md:hidden">
            <button onClick={() => setOpen(true)} aria-label={t('nav.openMenu')} aria-expanded={open} className="rounded-md p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"><Menu className="h-5 w-5" /></button>
            <Brand />
            {count > 0 && <span className="ml-auto rounded-full bg-warning px-1.5 text-xs font-semibold text-black" aria-label={t('nav.pending', { n: count })}>{count}</span>}
          </header>
          <main id="main" tabIndex={-1} className="min-w-0 flex-1 p-4 outline-none sm:p-6 lg:p-8">{children}</main>
        </div>
      </div>
    </UserCtx.Provider>
  )
}
