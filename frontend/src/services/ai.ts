import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";

const READ_TIMEOUT_MS = 20_000;

export interface AiOverview {
  patterns_analyzed: number;
  patterns_total: number;
  patterns_new: number;
  recommendations_total: number;
  pending_review: number;
  approved: number;
  rejected: number;
  validation_failed: number;
  installed: number;
  install_failed: number;
  last_discovery_at: string | null;
  potentially_unrecognized: number;
  active_ai_rules: number;
  disabled_rules: number;
  failed_deployments: number;
  rolled_back_rules: number;
  /** Live LLM provider configuration from the backend (additive fields). */
  ai_provider_configured?: boolean;
  ai_provider_label?: string;
  ai_model?: string;
  ai_provider_reachable?: boolean | null;
}

export interface RuleSimulation {
  id: string;
  recommendation_id: string;
  total_tested: number;
  matched_count: number;
  support_count: number;
  benign_tested: number;
  false_positive_candidates: number;
  coverage_pct: number | null;
  processing_ms: number | null;
  sufficient_data: boolean;
  details: Record<string, unknown>;
  created_at: string;
}

export interface RuleVersion {
  id: string;
  detection_rule_id: string | null;
  recommendation_id: string | null;
  engine: string;
  rule_id: string;
  version_number: number;
  name: string;
  category: string;
  severity: string;
  content: string;
  content_hash: string;
  change_description: string;
  created_by_id: string | null;
  previous_version_id: string | null;
  approval_status: string;
  deployment_status: string;
  created_at: string;
}

export interface AttackPattern {
  id: string;
  pattern_key: string;
  name: string;
  category: string;
  detection_source: string;
  risk_level: string;
  status: string;
  event_count: number;
  coverage: string;
  anomaly_score: number | null;
  fingerprint: string;
  first_seen: string | null;
  last_seen: string | null;
  evidence: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface RuleValidation {
  id: string;
  recommendation_id: string;
  validator: string;
  passed: boolean;
  details: string;
  created_at: string;
}

export interface AiRecommendation {
  id: string;
  pattern_id: string;
  proposed_rule_id: string;
  rule_name: string;
  target_engine: string;
  attack_category: string;
  severity: string;
  description: string;
  reason: string;
  expected_behavior: string;
  false_positive_risks: string;
  test_cases: Array<Record<string, unknown>>;
  rule_content: string;
  confidence: number | null;
  ai_model: string;
  ai_provider: string;
  status: string;
  validation_passed: boolean;
  draft_version: number;
  content_hash: string;
  approved_content_hash: string | null;
  coverage: string;
  anomaly_score: number | null;
  fingerprint: string;
  response_action: string;
  decided_by_id: string | null;
  decided_at: string | null;
  rejection_reason: string | null;
  detection_rule_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface RecommendationDetail extends AiRecommendation {
  pattern: AttackPattern;
  validations: RuleValidation[];
}

export interface DetectionRule {
  id: string;
  engine: string;
  rule_id: string;
  name: string;
  category: string;
  severity: string;
  source: string;
  file_path: string;
  content: string;
  previous_content: string | null;
  content_hash: string;
  enabled: boolean;
  version: number;
  pattern_key: string | null;
  trigger_count: number;
  first_triggered_at: string | null;
  last_triggered_at: string | null;
  false_positive_count: number;
  true_positive_count: number;
  installed_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface RuleHistory {
  id: string;
  recommendation_id: string | null;
  detection_rule_id: string | null;
  action: string;
  result: string;
  details: string;
  file_path: string | null;
  backup_path: string | null;
  actor_id: string | null;
  created_at: string;
}

export interface DetectionRuleDetail extends DetectionRule {
  history: RuleHistory[];
}

interface ListResponse<T> {
  items: T[];
  total: number;
  page?: number;
  page_size?: number;
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized ? `?${serialized}` : "";
}

async function read<T>(path: string, timeoutMs = READ_TIMEOUT_MS): Promise<T | null> {
  try {
    return await fetchAsCurrentUser<T>(path, undefined, timeoutMs);
  } catch {
    return null;
  }
}

export async function getAiOverview(): Promise<AiOverview | null> {
  return read<AiOverview>("/api/ai/overview");
}

export async function listPatterns(params: {
  status?: string;
  category?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ListResponse<AttackPattern> | null> {
  return read<ListResponse<AttackPattern>>(`/api/ai/patterns${query(params)}`);
}

export async function listRecommendations(params: {
  status?: string;
  engine?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ListResponse<AiRecommendation> | null> {
  return read<ListResponse<AiRecommendation>>(`/api/ai/recommendations${query(params)}`);
}

export async function getRecommendation(id: string): Promise<RecommendationDetail | null> {
  return read<RecommendationDetail>(`/api/ai/recommendations/${encodeURIComponent(id)}`);
}

export async function listDetectionRules(params: {
  engine?: string;
  source?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ListResponse<DetectionRule> | null> {
  return read<ListResponse<DetectionRule>>(`/api/rules${query(params)}`);
}

export async function getDetectionRule(id: string): Promise<DetectionRuleDetail | null> {
  return read<DetectionRuleDetail>(`/api/rules/${encodeURIComponent(id)}`);
}

export async function getPattern(id: string): Promise<AttackPattern | null> {
  return read<AttackPattern>(`/api/ai/patterns/${encodeURIComponent(id)}`);
}

export async function listRuleVersions(id: string): Promise<ListResponse<RuleVersion> | null> {
  return read<ListResponse<RuleVersion>>(`/api/rules/${encodeURIComponent(id)}/versions`);
}

export async function listSimulations(recId: string): Promise<ListResponse<RuleSimulation> | null> {
  return read<ListResponse<RuleSimulation>>(`/api/ai/recommendations/${encodeURIComponent(recId)}/simulations`);
}

export async function listDeployments(): Promise<ListResponse<RuleHistory> | null> {
  return read<ListResponse<RuleHistory>>(`/api/security-rules/deployments?page=1&page_size=25`);
}
