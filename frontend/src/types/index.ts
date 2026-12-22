export type ComponentStatus = "ok" | "unavailable";

export interface ComponentHealth {
  status: ComponentStatus;
  latency_ms: number | null;
  detail: string | null;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  uptime_seconds: number;
  components: {
    api: ComponentHealth;
    database: ComponentHealth;
    [key: string]: ComponentHealth;
  };
}

export interface NavigationItem {
  label: string;
  href: string;
  description: string;
}

export interface Role {
  id: string;
  name: string;
  description: string | null;
  created_at: string;
}

export interface CurrentUser {
  id: string;
  username: string;
  email: string;
  is_active: boolean;
  roles: Role[];
  permissions: string[];
  last_login_at: string | null;
}

export interface UserRecord {
  id: string;
  username: string;
  email: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
  roles: Role[];
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details: unknown;
    request_id: string;
  };
}

export type WazuhSeverity = "low" | "medium" | "high" | "critical";

export interface WazuhConnectionStatus {
  configured: boolean;
  reachable: boolean;
  latency_ms: number | null;
  version: string | null;
  detail: string | null;
  error_category: string | null;
}

export interface WazuhHealthResponse {
  status: "ok" | "degraded" | "not_configured";
  manager: WazuhConnectionStatus;
  indexer: WazuhConnectionStatus;
  alerts_index: string;
  last_sync_at: string | null;
  last_sync_status: string | null;
  timestamp: string;
}

export interface WazuhManagerInfo {
  connected: boolean;
  version: string | null;
  revision: string | null;
  hostname: string | null;
  type: string | null;
  cluster_enabled: boolean | null;
}

export interface WazuhAgent {
  id: string;
  name: string | null;
  ip: string | null;
  status: string | null;
  version: string | null;
  os_name: string | null;
  os_version: string | null;
  os_platform: string | null;
  last_keep_alive: string | null;
  groups: string[];
  node_name: string | null;
  manager: string | null;
}

export interface WazuhAgentList {
  total: number;
  limit: number;
  offset: number;
  items: WazuhAgent[];
}

export interface WazuhAlertSummary {
  alert_id: string;
  index: string | null;
  timestamp: string;
  rule_id: string;
  rule_level: number;
  rule_description: string;
  severity: WazuhSeverity;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  agent_id: string | null;
  agent_name: string | null;
  manager_name: string | null;
  decoder_name: string | null;
  rule_groups: string[];
}

export interface WazuhAlertDetail extends WazuhAlertSummary {
  raw_alert: Record<string, unknown>;
}

export interface WazuhAlertSearchResponse {
  total: number;
  limit: number;
  offset: number;
  items: WazuhAlertSummary[];
}

export interface WazuhSyncStats {
  status: "completed";
  fetched: number;
  created: number;
  duplicates: number;
  skipped_invalid: number;
  pages: number;
  window_start: string;
  window_end: string;
  duration_ms: number;
  completed_at: string;
}

export interface StoredAlertSummary {
  id: string;
  wazuh_alert_id: string | null;
  rule_id: string;
  rule_level: number;
  severity: WazuhSeverity;
  rule_description: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  agent_name: string | null;
  manager_name: string | null;
  decoder_name: string | null;
  source_type: string | null;
  alert_category: string | null;
  rule_groups: string[];
  http_method: string | null;
  http_status_code: number | null;
  request_path: string | null;
  event_type: string | null;
  status: string;
  alert_timestamp: string;
  created_at: string;
}

export interface StoredAlertDetail extends StoredAlertSummary {
  raw_alert: Record<string, unknown>;
}

export interface AlertListResponse {
  items: StoredAlertSummary[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  severity_counts: Record<string, number>;
}

export interface IngestionResult {
  status: "completed" | "failed";
  trigger: string;
  fetched: number;
  processed: number;
  inserted: number;
  duplicates: number;
  invalid: number;
  failed: number;
  pages: number;
  window_start: string;
  window_end: string;
  duration_ms: number;
  started_at: string;
  completed_at: string | null;
  error_summary: string | null;
}

export interface IngestionStatus {
  running: boolean;
  status: string | null;
  trigger: string | null;
  started_at: string | null;
  completed_at: string | null;
  last_successful_sync_at: string | null;
  fetched: number | null;
  processed: number | null;
  inserted: number | null;
  duplicates: number | null;
  invalid: number | null;
  failed: number | null;
  pages: number | null;
  window_start: string | null;
  window_end: string | null;
  error_summary: string | null;
}

export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type IncidentStatusValue =
  | "new"
  | "open"
  | "investigating"
  | "resolved"
  | "closed";

export interface IncidentAssignee {
  id: string;
  username: string;
  email: string;
  roles: string[];
}

export interface IncidentSummary {
  id: string;
  incident_number: string | null;
  title: string;
  description: string | null;
  severity: string;
  status: string;
  incident_type: string;
  source_ip: string | null;
  destination_ip: string | null;
  protocol: string | null;
  detection_source: string | null;
  assigned_user_id: string | null;
  assigned_user: IncidentAssignee | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  closed_at: string | null;
  resolution_summary: string | null;
  created_by_id: string | null;
  updated_by_id: string | null;
  created_at: string;
  updated_at: string;
  alert_count: number;
  progress_pct: number;
}

export interface IncidentEvidence {
  id: string;
  incident_id: string;
  kind: string;
  reference: string;
  description: string | null;
  created_by_id: string | null;
  created_by_username: string | null;
  created_at: string;
}

export interface IPInvestigation {
  ip: string;
  classification: string;
  is_protected: boolean;
  protection_reason: string | null;
  alert_count: number;
  incident_count: number;
  first_seen: string | null;
  last_seen: string | null;
  categories: Array<{ category: string; count: number }>;
  recent_alerts: StoredAlertSummary[];
  related_incidents: IncidentSummary[];
  response_actions: ResponseActionRecord[];
  firewall_blocked: boolean;
  firewall_block_expires_at: string | null;
  checked_at: string;
}

export interface ThreatIndicator {
  id: string;
  kind: string;
  value: string;
  category: string;
  confidence: string;
  source: string;
  comment: string | null;
  first_seen: string;
  last_seen: string;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ThreatIndicatorListResponse {
  items: ThreatIndicator[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface IncidentNote {
  id: string;
  incident_id: string;
  author_user_id: string | null;
  author_username: string | null;
  kind: string;
  content: string;
  created_at: string;
  updated_at: string;
}

export interface TimelineEvent {
  id: string;
  action: string;
  actor_user_id: string | null;
  actor_username: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface TimelineResponse {
  items: TimelineEvent[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface IncidentDetail extends IncidentSummary {
  alerts: StoredAlertSummary[];
  notes: IncidentNote[];
  evidence: IncidentEvidence[];
  timeline: TimelineEvent[];
  allowed_statuses: string[];
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface IncidentStatistics {
  total: number;
  new: number;
  open: number;
  investigating: number;
  resolved: number;
  closed: number;
  contained: number;
  false_positive: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  unassigned: number;
  created_in_range: number;
  range_start: string | null;
  range_end: string | null;
}

export interface AssignableUser {
  id: string;
  username: string;
  email: string;
  roles: string[];
}

export interface PolicySummary {
  id: string;
  name: string;
  description: string | null;
  severity_threshold: number;
  max_alert_count: number;
  time_window_seconds: number;
  action_type: string;
  is_enabled: boolean;
  requires_approval: boolean;
  priority: number;
  policy_category: string | null;
  conditions: Record<string, unknown> | null;
  excluded_source_ips: string[];
  excluded_destination_ips: string[];
  cooldown_seconds: number | null;
  version: number;
  last_triggered_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface PolicyListResponse {
  items: PolicySummary[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface PolicyDecision {
  decision_id: string;
  matched_policy_id: string | null;
  matched_policy_name: string | null;
  policy_version: number | null;
  alert_id: string | null;
  wazuh_alert_id: string | null;
  incident_id: string | null;
  target_ip: string | null;
  decision_type: string;
  intended_action: string | null;
  reason: string;
  approval_required: boolean;
  execution_status: string;
  execution_mode: string;
  evaluation_timestamp: string;
  executed_at: string | null;
  result: string | null;
  explanation: Record<string, unknown>;
}

export interface EvaluationListResponse {
  items: PolicyDecision[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface FirewallHealth {
  configured: boolean;
  enabled: boolean;
  reachable: boolean;
  dry_run: boolean;
  helper_dry_run: boolean | null;
  ufw_active: boolean | null;
  error_category: string | null;
  detail: string | null;
  checked_at: string;
}

export interface InfrastructureComponent {
  component: string;
  status: string;
  detail: string | null;
  latency_ms: number | null;
  last_checked: string;
  last_success: string | null;
  error: string | null;
  host: string | null;
  hostname: string | null;
  port: number | null;
  installed: boolean | null;
  active: boolean | null;
  firewall_state: string | null;
  default_incoming: string | null;
  default_outgoing: string | null;
  rule_count: number | null;
  subscribers: number | null;
}

export interface InfrastructureHealth {
  generated_at: string;
  cache_seconds: number;
  components: InfrastructureComponent[];
}

export interface UfwRule {
  number: number | null;
  to_text: string;
  action: string;
  from_text: string;
  comment: string | null;
}

export interface FirewallStatus {
  active: boolean;
  rules: UfwRule[];
  total: number;
  helper_dry_run: boolean | null;
  checked_at: string;
}

export interface BlockedIPRecord {
  id: string;
  ip_address: string;
  reason: string;
  source: string;
  status: string;
  incident_id: string | null;
  blocked_at: string;
  expires_at: string | null;
  unblocked_at: string | null;
  created_at: string;
}

export interface BlockedIPListResponse {
  items: BlockedIPRecord[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface FirewallAction {
  id: string;
  incident_id: string | null;
  policy_id: string | null;
  alert_id: string | null;
  action_type: string;
  target_ip: string | null;
  execution_status: string;
  execution_mode: string;
  decision_type: string | null;
  reason: string | null;
  result: string | null;
  error_message: string | null;
  requested_by: string | null;
  executed_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface FirewallActionListResponse {
  items: FirewallAction[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface DashboardTimeBucket {
  bucket: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface DashboardCategoryCount {
  category: string;
  count: number;
}

export interface DashboardResponseBucket {
  bucket: string;
  succeeded: number;
  failed: number;
  simulated: number;
  pending: number;
}

export interface DashboardSourceBucket {
  bucket: string;
  network: number;
  web: number;
  other: number;
}

export interface DashboardTopIp {
  source_ip: string;
  count: number;
}

export interface DashboardOverview {
  range_hours: number;
  generated_at: string;
  alerts_total: number;
  alerts_previous_total: number;
  alerts_trend_pct: number | null;
  severity_counts: Record<string, number>;
  timeseries: DashboardTimeBucket[];
  categories: DashboardCategoryCount[];
  incidents_total: number;
  incidents_active: number;
  incident_status_counts: Record<string, number>;
  blocked_ips_active: number;
  responses_succeeded: number;
  responses_failed: number;
  responses_simulated: number;
  pending_approvals: number;
  response_activity: DashboardResponseBucket[];
  source_timeseries: DashboardSourceBucket[];
  top_source_ips: DashboardTopIp[];
}

export interface AuditLogRecord {
  id: string;
  user_id: string | null;
  username: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogRecord[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface ResponseConfig {
  mode: string;
  auto_block_enabled: boolean;
  dry_run: boolean;
  firewall_enabled: boolean;
  execution_allowed: boolean;
  execution_block_reason: string | null;
  updated_by_id: string | null;
  updated_at: string | null;
}

export interface ResponseStatus extends ResponseConfig {
  pending_approvals: number;
  active_blocks: number;
  expiring_soon: number;
  last_successful_action_at: string | null;
  firewall_reachable: boolean | null;
  ufw_active: boolean | null;
  helper_dry_run: boolean | null;
  checked_at: string;
}

export interface ResponseVirusTotal {
  reputation: string;
  malicious_count: number;
  harmless_count: number;
  suspicious_count: number;
  threshold: number;
  eligible_for_review: boolean;
  manual_review: boolean;
  source: string;
  error_class: string | null;
  checked_at: string | null;
}

export interface ResponseWhitelist {
  matched: boolean;
  value: string | null;
  reason: string | null;
  entry_id: string | null;
}

export interface ResponseActionRecord {
  id: string;
  incident_id: string | null;
  incident_number: string | null;
  policy_id: string | null;
  alert_id: string | null;
  action_type: string;
  target_ip: string | null;
  execution_status: string;
  execution_mode: string;
  decision_type: string | null;
  reason: string | null;
  result: string | null;
  error_message: string | null;
  requested_by: string | null;
  approved_by_id: string | null;
  approved_at: string | null;
  expires_at: string | null;
  executed_at: string | null;
  completed_at: string | null;
  created_at: string;
  detection_source: string | null;
  rule_id: string | null;
  severity: string | null;
  virustotal: ResponseVirusTotal | null;
  whitelist: ResponseWhitelist | null;
  telegram_status: string | null;
}

export interface ResponseActionListResponse {
  items: ResponseActionRecord[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface WhitelistEntry {
  id: string;
  value: string;
  kind: string;
  reason: string;
  is_active: boolean;
  expires_at: string | null;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface WhitelistListResponse {
  items: WhitelistEntry[];
  total: number;
}

export interface FirewallBlockResult {
  action_id: string | null;
  blocked_ip_id: string | null;
  ip: string;
  dry_run: boolean;
  executed: boolean;
  verified: boolean;
  status: string;
  message: string;
}


export interface ReportsOverview {
  generated_at: string;
  period_start: string;
  period_end: string;
  range_hours: number;
  severity_filter: string | null;
  category_filter: string | null;
  alerts_total: number;
  alerts_previous_total: number;
  alerts_trend_pct: number | null;
  severity_counts: Record<string, number>;
  timeseries: DashboardTimeBucket[];
  categories: DashboardCategoryCount[];
  incidents_total: number;
  incidents_active: number;
  incidents_resolved: number;
  incidents_false_positive: number;
  incident_status_counts: Record<string, number>;
  incident_trends: Array<Record<string, number | string>>;
  responses_total: number;
  responses_succeeded: number;
  responses_failed: number;
  responses_simulated: number;
  responses_pending: number;
  pending_approvals: number;
  response_activity: DashboardResponseBucket[];
  firewall_blocks_created: number;
  firewall_unblocks: number;
  firewall_expired: number;
  firewall_failed: number;
  blocked_ips_active: number;
}

export interface ReportHistoryItem {
  id: string;
  report_name: string;
  report_type: string;
  export_format: string;
  generated_by_id: string | null;
  generated_by_username: string | null;
  generated_at: string;
  period_start: string | null;
  period_end: string | null;
  status: string;
}

export interface ReportHistoryListResponse {
  items: ReportHistoryItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface WazuhSyncStatus {
  scheduler_enabled_by_config: boolean;
  scheduler_runtime_enabled: boolean;
  scheduler_running: boolean;
  scheduler_leader: boolean;
  interval_seconds: number;
  lookback_minutes: number;
  max_alerts_per_sync: number;
  retry_base_seconds: number;
  retry_max_seconds: number;
  tunnel: {
    checked_at: string;
    manager_configured: boolean;
    manager_port_open: boolean | null;
    indexer_configured: boolean;
    indexer_port_open: boolean | null;
  };
  last_run_started_at: string | null;
  last_run_finished_at: string | null;
  last_success_at: string | null;
  last_error_category: string | null;
  last_error_at: string | null;
  consecutive_failures: number;
  next_run_at: string | null;
  last_fetched: number | null;
  last_created: number | null;
  last_duplicates: number | null;
  ingestion_running: boolean;
  ingestion_status: string | null;
  ingestion_last_successful_sync_at: string | null;
  ingestion_completed_at: string | null;
  ingestion_error_summary: string | null;
}

export interface NotificationItem {
  id: string;
  recipient_id: string;
  event_type: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  related_entity_type: string | null;
  related_entity_id: string | null;
  read_at: string | null;
  is_read: boolean;
  created_at: string;
}

export interface NotificationListResponse {
  items: NotificationItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  unread_count: number;
}

export interface NotificationPreferences {
  user_id: string;
  alert_critical: boolean;
  alert_high: boolean;
  incident_events: boolean;
  response_approvals: boolean;
  response_executions: boolean;
  system_health: boolean;
}

export interface TelegramStatus {
  enabled: boolean;
  configured: boolean;
  last_status: string | null;
  last_error_class: string | null;
  last_attempted_at: string | null;
}

export interface TelegramTestResult {
  sent: boolean;
  status: string;
}

export interface HostMetrics {
  enabled: boolean;
  configured: boolean;
  available: boolean;
  checked_at: string;
  detail: string | null;
  error_category: string | null;
  hostname: string | null;
  cpu_percent: number | null;
  memory_percent: number | null;
  memory_total_bytes: number | null;
  memory_used_bytes: number | null;
  disk_percent: number | null;
  disk_total_bytes: number | null;
  disk_used_bytes: number | null;
  uptime_seconds: number | null;
  network_interface: string | null;
  network_rx_bytes: number | null;
  network_tx_bytes: number | null;
  network_speed_mbps: number | null;
}

