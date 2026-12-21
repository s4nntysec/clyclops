'use client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { APIError } from '@/lib/api'
import { translate, type Lang, type Params } from '@/lib/i18n'

const LangCtx = createContext<{ lang: Lang; setLang: (l: Lang) => void }>({ lang: 'en', setLang: () => {} })

export function useT() {
  const { lang } = useContext(LangCtx)
  return useCallback((key: string, params?: Params) => translate(lang, key, params), [lang])
}
export const useLang = () => useContext(LangCtx)

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = useState(
    () => new QueryClient({
      defaultOptions: {
        queries: {
          staleTime: 10_000,
          // 401/403/404 will not fix themselves: do not hammer the API.
          retry: (n, err) => !(err instanceof APIError && err.status < 500) && n < 2,
        },
      },
    }),
  )
  const [lang, setLangState] = useState<Lang>('en')
  useEffect(() => {
    const saved = localStorage.getItem('cyclops_lang')
    if (saved === 'en' || saved === 'pt-BR') setLangState(saved)
    else if (navigator.language.toLowerCase().startsWith('pt')) setLangState('pt-BR')
  }, [])
  const setLang = (l: Lang) => { setLangState(l); localStorage.setItem('cyclops_lang', l) }
  return (
    <LangCtx.Provider value={{ lang, setLang }}>
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    </LangCtx.Provider>
  )
}
