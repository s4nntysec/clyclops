'use client'
import { useEffect, useReducer } from 'react'
import { initialLive, reduceLive, type LiveState } from './reducers'
import type { SSEEvent } from './types'

// useSSE streams progress for one campaign. Auth rides on the session cookie
// (EventSource cannot set headers). The server sends a snapshot first and ends
// the stream with "done"; on a dropped connection the browser reconnects and
// receives a fresh snapshot, which the reducer folds idempotently.
export function useSSE(campaignId: string | null, onEvent?: (e: SSEEvent) => void): LiveState {
  const [state, dispatch] = useReducer(reduceLive, initialLive)
  useEffect(() => {
    if (!campaignId) return
    const es = new EventSource(`/api/v1/campaigns/${encodeURIComponent(campaignId)}/stream`)
    const handle = (type: SSEEvent['type']) => (m: MessageEvent) => {
      let data: unknown = {}
      try { data = JSON.parse(m.data) } catch { return }
      const e = { type, data } as SSEEvent
      dispatch(e)
      onEvent?.(e)
      if (type === 'done') es.close()
    }
    for (const t of ['status', 'gap', 'sigma', 'done'] as const) es.addEventListener(t, handle(t))
    return () => es.close()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [campaignId])
  return state
}
