'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { Loader2 } from 'lucide-react'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { ErrorBox } from '@/components/ui'
import { LogoTile } from '@/components/logo'
import { useT } from '@/components/providers'

export default function LoginPage() {
  const t = useT()
  const router = useRouter()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      await api.auth.login(username, password) // the server sets the HttpOnly session cookie
      setPassword('')
      router.replace('/dashboard/')
    } catch (err) { setError(err) } finally { setBusy(false) }
  }

  return (
    <main className="grid min-h-screen lg:grid-cols-2">
      {/* Brand panel — the SOOW SIGMA geometric field */}
      <section className="relative hidden flex-col justify-between overflow-hidden bg-black p-12 lg:flex">
        <div aria-hidden className="pointer-events-none absolute inset-0">
          <div className="absolute -left-24 -top-20 h-80 w-80 rounded-full bg-[hsl(var(--brand))]" />
          <div className="absolute left-8 top-40 h-28 w-28 rounded-tr-full bg-[hsl(var(--brand-bright))]/80" />
          <div className="absolute right-20 top-28 h-44 w-44 rounded-full border-[16px] border-[hsl(var(--brand-bright))]/60" />
          <div className="absolute -bottom-16 right-6 h-72 w-72 rounded-tl-full bg-gradient-to-br from-[hsl(var(--brand-bright))] to-[hsl(var(--brand-deep))]" />
          <div className="absolute bottom-28 left-12 h-24 w-24 rounded-full bg-[hsl(var(--brand))]" />
          <div className="absolute bottom-28 left-[5.25rem] h-24 w-24 rounded-full border-[6px] border-white/50" />
        </div>

        <div className="relative flex items-center gap-3">
          <LogoTile className="h-11 w-11" mark="h-6 w-6" />
          <span className="font-display text-xl font-bold tracking-tight text-white">
            SOOW<span className="align-super text-xs text-[hsl(var(--brand-bright))]">°</span>SIGMA
          </span>
        </div>

        <div className="relative space-y-3">
          <h1 className="font-display text-5xl font-bold leading-[1.02] tracking-tight text-white">CyclOps</h1>
          <p className="max-w-xs text-base text-[hsl(var(--brand-bright))]">{t('auth.tagline')}</p>
        </div>

        <div className="relative flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.3em] text-white/60">
          tech
          <span className="inline-flex" aria-hidden>
            <span className="h-3 w-3 rounded-full bg-[hsl(var(--brand-bright))]" />
            <span className="-ml-1.5 h-3 w-3 rounded-full border border-white/70" />
          </span>
          people
        </div>
      </section>

      {/* Sign-in */}
      <section className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <LogoTile className="h-10 w-10" mark="h-5 w-5" />
            <span className="flex flex-col leading-none">
              <span className="text-[0.6rem] font-semibold uppercase tracking-[0.22em] text-muted-foreground">Soow Sigma</span>
              <span className="font-display text-lg font-semibold tracking-tight">CyclOps</span>
            </span>
          </div>

          <div className="mb-6">
            <h2 className="font-display text-2xl font-semibold tracking-tight">{t('auth.login')}</h2>
            <p className="mt-1 text-sm text-muted-foreground">{t('auth.tagline')}</p>
          </div>

          <form onSubmit={submit} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="u">{t('auth.username')}</Label>
              <Input id="u" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={128} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="p">{t('auth.password')}</Label>
              <Input id="p" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={72} />
            </div>
            <ErrorBox error={error} />
            <Button type="submit" disabled={busy} className="h-10 w-full">
              {busy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('auth.login')}
            </Button>
          </form>
        </div>
      </section>
    </main>
  )
}
