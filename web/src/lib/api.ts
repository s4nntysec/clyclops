import type {
  Approval, Contract, AuditEntry, CampaignDetail, Campaign, ChainResult, CoverageGap, CoverageResponse, Health, RetestsResponse, Inject, Page,
  Mission, MissionBudget, MissionGraph, MissionStep, Scope, Settings, SigmaRule, Suggestion, Summary, Tactic, TrendPoint, User,
} from './types'

const API_BASE = '/api/v1'

export class APIError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

type Params = Record<string, string | number | undefined | null>

export function toQueryString(p?: Params): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(p ?? {})) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  const s = q.toString()
  return s ? `?${s}` : ''
}

// The session lives in an HttpOnly cookie set by the server: the token is never
// readable by (or stored in) JavaScript, so an XSS bug cannot steal it.
async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(API_BASE + path, {
    credentials: 'same-origin',
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  })
  if (res.status === 204) return undefined as T
  let body: unknown = null
  try { body = await res.json() } catch { /* non-JSON error body */ }
  if (!res.ok) {
    const msg = (body as { error?: string } | null)?.error ?? `request failed (${res.status})`
    throw new APIError(res.status, msg)
  }
  return body as T
}

const post = <T>(path: string, body?: unknown) =>
  apiFetch<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) })

export interface CreateCampaign {
  inject_id: string; target_host: string; target_user?: string; mode: 'execute' | 'measure'; dry_run: boolean
}
export interface CreateResult { campaign_id: string; status: string; approval_required: boolean; approval_id?: string }

export interface CreateInject {
  id: string; technique_id: string; technique_name: string; tactic: string; description: string
  expected_event_ids: string[]; detection_window_seconds: number; blast_radius: 'low' | 'medium'; injector_contract_id: string; platform: string
}
export interface StartMission {
  goal: string; target_host: string; mode: 'execute' | 'measure'; dry_run: boolean; budget: Partial<MissionBudget>
}

export const api = {
  auth: {
    login: (username: string, password: string) => post<{ user: User }>('/auth/login', { username, password }),
    logout: () => post<void>('/auth/logout'),
    me: () => apiFetch<User>('/auth/me'),
  },
  campaigns: {
    list: (p?: Params) => apiFetch<Page<Campaign>>('/campaigns' + toQueryString(p)),
    create: (b: CreateCampaign) => post<CreateResult>('/campaigns', b),
    get: (id: string) => apiFetch<CampaignDetail>(`/campaigns/${encodeURIComponent(id)}`),
    abort: (id: string) => apiFetch<void>(`/campaigns/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  },
  missions: {
    list: () => apiFetch<{ items: Mission[] }>('/missions'),
    get: (id: string) => apiFetch<{ mission: Mission; steps: MissionStep[] }>(`/missions/${encodeURIComponent(id)}`),
    graph: (id: string) => apiFetch<MissionGraph>(`/missions/${encodeURIComponent(id)}/graph`),
    start: (b: StartMission) => post<{ mission_id: string; status: string }>('/missions', b),
    abort: (id: string) => apiFetch<{ status: string }>(`/missions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  },
  approvals: {
    pending: () => apiFetch<{ items: Approval[] }>('/approvals'),
    approve: (id: string, reason?: string) => post<{ approval: Approval; warning?: string }>(`/approvals/${id}/approve`, { reason: reason ?? '' }),
    reject: (id: string, reason: string) => post<{ approval: Approval; warning?: string }>(`/approvals/${id}/reject`, { reason }),
  },
  sigma: {
    list: (status?: string) => apiFetch<{ items: SigmaRule[] }>('/sigma' + toQueryString({ status })),
    get: (id: string) => apiFetch<SigmaRule>(`/sigma/${encodeURIComponent(id)}`),
    approve: (id: string) => post<SigmaRule>(`/sigma/${id}/approve`),
    reject: (id: string, reason: string) => post<SigmaRule>(`/sigma/${id}/reject`, { reason }),
    promote: (id: string, pr_url: string) => post<SigmaRule>(`/sigma/${id}/promote`, { pr_url }),
  },
  scoreboard: {
    summary: (days = 30) => apiFetch<Summary>('/scoreboard' + toQueryString({ days })),
    tactics: (days = 30) => apiFetch<{ items: Tactic[] }>('/scoreboard/tactics' + toQueryString({ days })),
    trend: (p: { metric?: string; days?: number; granularity?: string }) =>
      apiFetch<{ items: TrendPoint[] }>('/scoreboard/trend' + toQueryString(p)),
  },
  catalog: {
    list: () => apiFetch<{ items: Inject[] }>('/catalog'),
    contracts: () => apiFetch<{ items: Contract[] }>('/catalog/contracts'),
    create: (b: CreateInject) => post<Inject>('/catalog', b),
    approve: (id: string) => post<Inject>(`/catalog/${encodeURIComponent(id)}/approve`),
    revoke: (id: string) => post<Inject>(`/catalog/${encodeURIComponent(id)}/revoke`),
    remove: (id: string) => apiFetch<void>(`/catalog/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  },
  coverage: { get: (host?: string) => apiFetch<CoverageResponse>('/coverage' + toQueryString({ host })) },
  retests: {
    list: () => apiFetch<RetestsResponse>('/retests'),
    start: (id: string) => post<{ id: string }>(`/retests/${encodeURIComponent(id)}/start`),
  },
  scope: { get: () => apiFetch<Scope>('/scope') },
  audit: {
    list: (p?: Params) => apiFetch<{ items: AuditEntry[] }>('/audit' + toQueryString(p)),
    verify: () => post<ChainResult>('/audit/verify'),
  },
  plan: {
    next: (limit = 10) => apiFetch<{ items: Suggestion[] }>('/plan' + toQueryString({ limit })),
    gaps: () => apiFetch<{ items: CoverageGap[] }>('/plan/gaps'),
    enqueue: (b: { inject_id: string; priority?: number; reason: string }) => post<{ id: string }>('/plan/enqueue', b),
  },
  settings: {
    get: () => apiFetch<Settings>('/settings'),
    health: () => apiFetch<Health>('/settings/healthcheck'),
  },
}
