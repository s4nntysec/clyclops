// Types mirror the snake_case views in internal/server/handlers/views.go.

export type Role = 'operator' | 'reviewer' | 'admin'
export type CampaignStatus = 'planned' | 'running' | 'completed' | 'aborted' | 'error'
export type Verdict = 'detected' | 'partial' | 'miss' | 'inconclusive'
export type GapType = 'telemetry_gap' | 'rule_gap' | 'rule_silent' | 'tuning_gap'
export type SigmaStatus = 'draft' | 'pending_review' | 'approved' | 'promoted' | 'rejected'

export interface User { id: string; username: string; role: Role }

export interface Campaign {
  id: string
  technique_id: string
  inject_id: string
  target_host: string
  target_user: string | null
  status: CampaignStatus
  mode: 'measure' | 'execute'
  initiated_by: string
  authorized_by: string | null
  t0: string | null
  t_expected_end: string | null
  verdict: Verdict | null
  mttd_seconds: number | null
  created_at: string
  updated_at: string
}
export interface VerdictInfo {
  id: string; verdict: Verdict; mttd_seconds: number | null; events_found: number
  target_host: string; t0: string; t_queried: string
}
export interface Gap {
  id: string; technique_id: string; gap_type: GapType; description: string
  sigma_rule_id: string | null; resolved: boolean; created_at: string
}
export interface SigmaRule {
  id: string; technique_id: string; title: string; status: SigmaStatus; generated_by: string
  reviewed_by: string | null; promoted_by: string | null; pr_url: string | null
  sigma_yaml?: string; created_at: string; updated_at: string
}
export interface Approval {
  id: string; entity_type: string; entity_id: string; requested_by: string; requested_at: string
  status: 'pending' | 'approved' | 'rejected' | 'expired'
  decided_by: string | null; decided_at: string | null; reason: string | null; expires_at: string
}
export interface CampaignDetail {
  campaign: Campaign; verdict: VerdictInfo | null; gaps: Gap[]; sigma_rules: SigmaRule[]; approval: Approval | null
}
export interface Page<T> { items: T[]; total: number; limit: number; offset: number }
export interface Inject {
  id: string; technique_id: string; technique_name: string; tactic: string; description: string
  data_sources: string[]; expected_event_ids: string[]; detection_window_seconds: number
  blast_radius: 'low' | 'medium' | 'high'; approved: boolean; cost_estimate: string
  source?: 'file' | 'custom'; created_by?: string; approved_by?: string; executable?: boolean; platform?: string
}
export interface Contract { id: string; label: string; platforms: string[] | null; injector_type: string; executable: boolean }
export interface Summary {
  days: number; since: string; until: string; campaigns: number; detected: number; partial: number
  miss: number; inconclusive: number; conclusive: number
  has_data: boolean // false => rates are null: show "no data", never 0%
  detection_rate: number | null; partial_rate: number | null
  mttd_p50_seconds: number | null; mttd_p95_seconds: number | null
  campaigns_last_7d: number; open_gaps: Record<GapType, number>
}
export interface Tactic {
  tactic: string; techniques_total: number; techniques_tested: number; techniques_detected: number
  detected: number; partial: number; miss: number; inconclusive: number; detection_rate: number | null
}
export interface TrendPoint { start: string; value: number | null; samples: number }
export interface AuditEntry {
  seq: number; event_id: string; entity_type: string; entity_id: string; action: string
  actor: string; payload: Record<string, unknown>; event_hash: string; created_at: string
}
export interface ChainResult { valid: boolean; broken_at_seq: number | null; entries_checked: number }
export interface Suggestion {
  inject_id: string; technique_id: string; tactic: string; blast_radius: string; source: string
  score: number; reason: string; queue_item_id?: string
}
export interface CoverageGap {
  technique_id: string; technique_name: string; tactic: string; reason: string; last_tested: string | null
}
export interface Scope { canary_hosts: string[]; canary_users: string[] }
export interface Settings {
  scope: { canary_hosts: string[]; canary_users: string[]; max_events_per_campaign: number }
  openaev: { base_url: string; timeout_seconds: number; max_retries: number; api_key_configured: boolean }
  siem: { base_url: string; username: string; timeout_seconds: number; rate_limit_rps: number; password_configured: boolean }
  server: { port: number; session_ttl_hours: number }
  read_only: boolean
}
export type Health = Record<string, { ok: boolean; error?: string }>

export type SSEEvent =
  | { type: 'status'; data: { status: CampaignStatus; verdict?: Verdict; mttd_seconds?: number; t0?: string } }
  | { type: 'gap'; data: { gap_type: GapType; technique_id: string } }
  | { type: 'sigma'; data: { sigma_rule_id: string; title: string; status: SigmaStatus } }
  | { type: 'done'; data: Record<string, never> }

export interface MissionBudget {
  max_steps: number; max_duration_seconds: number; max_planner_calls: number
  max_repeats_per_inject: number; max_consecutive_failures: number; max_blast_radius: 'low' | 'medium'; max_tokens: number
}
export interface Mission {
  id: string; goal: string; target_host: string; mode: 'execute' | 'measure'; dry_run: boolean; planner: string
  status: 'running' | 'completed' | 'exhausted' | 'aborted' | 'error'; stop_reason: string | null
  budget: Partial<MissionBudget>; usage: Record<string, number> & { summary?: string }; initiated_by: string; created_at: string; updated_at: string
}
export interface MissionStep {
  seq: number; action: 'run' | 'stop'; inject_id: string | null; rationale: string
  campaign_id: string | null; outcome: string | null; created_at: string
}

export interface GraphNode { id: string; type: 'mission' | 'step' | 'verdict' | 'gap' | 'sigma'; label: string; status?: string; data?: Record<string, unknown> }
export interface GraphEdge { from: string; to: string; label?: string }
export interface MissionGraph { nodes: GraphNode[]; edges: GraphEdge[] }

// ---- detection-coverage frontier (internal/coverage) ----
export type CellState = 'untested' | 'tested_detected' | 'tested_gap' | 'fixed' | 'stale'
export interface CoverageCell {
  host: string; technique_id: string; technique_name: string; tactic: string; data_source: string
  state: CellState; last_verdict?: string; last_campaign_id?: string
  last_tested?: string; next_due?: string; attempts: number; inject_ids: string[]; open: boolean
}
export interface CoverageSummary {
  total: number; untested: number; detected: number; gap: number; fixed: number; stale: number; open: number; coverage_pct: number
}
export interface HostCoverage { host: string; platform: string; summary: CoverageSummary; cells: CoverageCell[] }
export interface CoverageResponse { hosts: HostCoverage[]; tactics: string[] }

export type RetestStatus = 'pending' | 'running' | 'fixed' | 'still_gap' | 'inconclusive' | 'cancelled' | 'error'
export interface Retest {
  id: string; sigma_rule_id: string; gap_id: string; inject_id: string; technique_id: string; target_host: string
  status: RetestStatus; last_result: string | null; attempts: number; not_before: string
  campaign_id: string | null; baseline_campaign_id: string; note: string; created_at: string; finished_at: string | null
}
export interface RetestMetrics {
  pending: number; running: number; fixed: number; still_gap: number; inconclusive: number
  mean_seconds_to_close: number | null; regressions: number
}
export interface RetestsResponse { items: Retest[]; metrics: RetestMetrics }
