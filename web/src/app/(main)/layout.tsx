'use client'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { createContext, useContext, useEffect } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, APIError } from '@/lib/api'
import type { User } from '@/lib/types'
import { useLang, useT } from '@/components/providers'
import { Loading } from '@/components/ui'

const UserCtx = createContext<User | null>(null)
export const useUser = () => useContext(UserCtx)

const NAV = [
  ['dashboard', '/dashboard/'], ['campaigns', '/campaigns/'], ['techniques', '/techniques/'], ['gaps', '/gaps/'],
  ['sigma', '/sigma/'], ['approvals', '/approvals/'], ['audit', '/audit/'], ['settings', '/settings/'],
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
        <aside className="w-52 shrink-0 border-r border-slate-800 bg-slate-900/50 p-3">
          <div className="mb-4 px-2 text-lg font-semibold">CyclOps</div>
          <nav className="space-y-1" aria-label="main">
            {NAV.filter(([k]) => k !== 'settings' || user.role === 'admin').map(([k, href]) => (
              <Link key={k} href={href}
                className={`flex items-center justify-between rounded px-2 py-1.5 text-sm ${path.startsWith(href.slice(0, -1)) ? 'bg-slate-800 text-white' : 'text-slate-300 hover:bg-slate-800/60'}`}>
                {t(`nav.${k}`)}
                {k === 'approvals' && count > 0 && <span className="rounded-full bg-amber-600 px-1.5 text-xs text-white" aria-label={`${count} pending`}>{count}</span>}
              </Link>
            ))}
          </nav>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex items-center justify-end gap-4 border-b border-slate-800 px-6 py-2 text-sm">
            <select aria-label="language" value={lang} onChange={(e) => setLang(e.target.value as 'en' | 'pt-BR')}>
              <option value="en">EN</option><option value="pt-BR">PT</option>
            </select>
            <span className="text-slate-400">{user.username} <span className="text-slate-600">({user.role})</span></span>
            <button onClick={logout} className="text-sky-400 hover:text-sky-300">{t('auth.logout')}</button>
          </header>
          <main className="flex-1 p-6">{children}</main>
        </div>
      </div>
    </UserCtx.Provider>
  )
}
