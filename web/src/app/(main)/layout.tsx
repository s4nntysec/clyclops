'use client'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { useEffect } from 'react'
import { Activity, Bot, FlaskConical, ClipboardCheck, Eye, FileCode2, Grid3x3, LayoutDashboard, LogOut, Radar, RefreshCw, ScrollText, Settings, ShieldAlert } from 'lucide-react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, APIError } from '@/lib/api'
import { UserCtx } from '@/lib/user'
import { useLang, useT } from '@/components/providers'
import { Loading } from '@/components/ui'

const NAV = [
  ['dashboard', '/dashboard/', LayoutDashboard], ['campaigns', '/campaigns/', Activity], ['missions', '/missions/', Bot], ['injects', '/injects/', FlaskConical], ['techniques', '/techniques/', Grid3x3], ['coverage', '/coverage/', Radar], ['retests', '/retests/', RefreshCw],
  ['gaps', '/gaps/', ShieldAlert], ['sigma', '/sigma/', FileCode2], ['approvals', '/approvals/', ClipboardCheck],
  ['audit', '/audit/', ScrollText], ['settings', '/settings/', Settings],
] as const

export default function MainLayout({ children }: { children: React.ReactNode }) {
  const t = useT()
  const { lang, setLang } = useLang()
  const router = useRouter()
  const path = usePathname()
  const qc = useQueryClient()
  const me = useQuery({ queryKey: ['me'], queryFn: api.auth.me, retry: false, staleTime: 60_000 })
  const pending = useQuery({ queryKey: ['approvals'], queryFn: api.approvals.pending, enabled: !!me.data, refetchInterval: 30_000 })

  useEffect(() => {
    if (me.error instanceof APIError && me.error.status === 401) router.replace('/login/')
  }, [me.error, router])

  if (me.isLoading || !me.data) return <main className="p-8"><Loading /></main>
  const user = me.data
  const count = pending.data?.items.length ?? 0

  async function logout() {
    try { await api.auth.logout() } catch { /* the cookie is cleared server-side; leave regardless */ }
    qc.clear()
    router.replace('/login/')
  }

  return (
    <UserCtx.Provider value={user}>
      <div className="flex min-h-screen">
        <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-border bg-card/70 p-3 backdrop-blur">
          <div className="mb-6 flex items-center gap-2.5 px-2 pt-1">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-primary to-accent shadow shadow-primary/40"><Eye className="h-4 w-4 text-white" aria-hidden /></div>
            <span className="text-lg font-semibold tracking-tight">CyclOps</span>
          </div>
          <nav className="flex-1 space-y-1" aria-label="main">
            {NAV.filter(([k]) => k !== 'settings' || user.role === 'admin').map(([k, href, Icon]) => {
              const active = path.startsWith(href.slice(0, -1))
              return (
                <Link key={k} href={href}
                  className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm no-underline transition-colors ${active ? 'bg-primary/20 text-foreground ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-muted hover:text-foreground'}`}>
                  <Icon className={`h-4 w-4 ${active ? 'text-accent' : ''}`} aria-hidden />
                  <span className="flex-1">{t(`nav.${k}`)}</span>
                  {k === 'approvals' && count > 0 && <span className="rounded-full bg-warning px-1.5 text-xs font-semibold text-black" aria-label={`${count} pending`}>{count}</span>}
                </Link>
              )
            })}
          </nav>
          <div className="space-y-2 border-t border-border pt-3 text-sm">
            <div className="px-2"><div className="font-medium">{user.username}</div><div className="text-xs capitalize text-muted-foreground">{user.role}</div></div>
            <div className="flex items-center gap-2 px-1">
              <select aria-label="language" className="h-8 flex-1 px-2 text-xs" value={lang} onChange={(e) => setLang(e.target.value as 'en' | 'pt-BR')}>
                <option value="en">English</option><option value="pt-BR">Português</option>
              </select>
              <button onClick={logout} title={t('auth.logout')} aria-label={t('auth.logout')} className="rounded-md p-2 text-muted-foreground hover:bg-muted hover:text-foreground"><LogOut className="h-4 w-4" /></button>
            </div>
          </div>
        </aside>
        <main className="min-w-0 flex-1 p-8">{children}</main>
      </div>
    </UserCtx.Provider>
  )
}
