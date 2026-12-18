'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { api } from '@/lib/api'
import { Button, ErrorBox } from '@/components/ui'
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
    <main className="flex min-h-screen items-center justify-center p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-6">
        <h1 className="text-2xl font-semibold">CyclOps</h1>
        <p className="text-sm text-slate-400">Detection validation platform</p>
        <div className="space-y-1"><label htmlFor="u">{t('auth.username')}</label>
          <input id="u" className="w-full" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={128} /></div>
        <div className="space-y-1"><label htmlFor="p">{t('auth.password')}</label>
          <input id="p" type="password" className="w-full" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={72} /></div>
        <ErrorBox error={error} />
        <Button type="submit" disabled={busy} className="w-full">{t('auth.login')}</Button>
      </form>
    </main>
  )
}
