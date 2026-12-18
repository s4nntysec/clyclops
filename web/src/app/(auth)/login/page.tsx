'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { Eye, Loader2 } from 'lucide-react'
import { api } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorBox } from '@/components/ui'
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
      <Card className="w-full max-w-sm border-border/70 bg-card/80 shadow-2xl shadow-primary/10 backdrop-blur">
        <CardHeader className="items-center space-y-3 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-primary to-accent shadow-lg shadow-primary/40">
            <Eye className="h-6 w-6 text-white" aria-hidden />
          </div>
          <CardTitle className="text-2xl tracking-tight">CyclOps</CardTitle>
          <CardDescription>Detection validation platform</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="space-y-4">
            <div className="space-y-1.5"><Label htmlFor="u">{t('auth.username')}</Label>
              <Input id="u" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={128} /></div>
            <div className="space-y-1.5"><Label htmlFor="p">{t('auth.password')}</Label>
              <Input id="p" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={72} /></div>
            <ErrorBox error={error} />
            <Button type="submit" disabled={busy} className="w-full">{busy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('auth.login')}</Button>
          </form>
        </CardContent>
      </Card>
    </main>
  )
}
