import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";

export interface LiveInterface {
  name: string | null;
  mac: string | null;
  mtu: number | null;
  operstate: string | null;
  speed_mbps: number | null;
  ipv4: string | null;
  rx_bytes: number | null;
  rx_packets: number | null;
  rx_errors: number | null;
  rx_dropped: number | null;
  tx_bytes: number | null;
  tx_packets: number | null;
  tx_errors: number | null;
  tx_dropped: number | null;
  rx_mbps: number | null;
  tx_mbps: number | null;
  rx_pps: number | null;
  tx_pps: number | null;
  utilization_pct: number | null;
}

export interface LiveConnection {
  protocol: string | null;
  local_ip: string | null;
  local_port: number | null;
  remote_ip: string | null;
  remote_port: number | null;
  state: string | null;
  process: string | null;
}

export interface LiveHost {
  key: string;
  name: string;
  ip: string | null;
  os: string;
  status: string;
  response_ms: number | null;
  detail: string;
}

export interface LivePort {
  name: string;
  port: number;
  protocol: string;
  host: string;
  source: string;
  status: string;
  response_ms: number | null;
  http_status: number | null;
  checked_at: string;
  detail: string;
}

export interface LiveSnapshot {
  sampled_at: string | null;
  stale: boolean;
  age_seconds: number;
  collector: { status: string; error_category: string | null; detail: string };
  interfaces: LiveInterface[];
  connections: LiveConnection[];
  hosts: LiveHost[];
  ports: LivePort[];
  components: Record<string, { status: string; detail: string }>;
  global_status: { key: string; label: string };
  last_events: Record<string, string | null>;
}

export interface Talker {
  source_ip: string;
  destination_ip: string | null;
  events: number;
  protocols: string[];
  max_severity: string;
  last_seen: string | null;
  top_destination_port: number | null;
}

export interface ProtocolBucket {
  label: string;
  events: number;
  packets: number | null;
  bytes: number | null;
  pct: number;
}

export interface NetworkSeriesPoint {
  ts: string;
  tcp: number;
  udp: number;
  other: number;
  total: number;
}

async function read<T>(path: string, timeoutMs = 25_000): Promise<T | null> {
  try {
    return await fetchAsCurrentUser<T>(path, undefined, timeoutMs);
  } catch {
    return null;
  }
}

export async function getLiveSnapshot(): Promise<LiveSnapshot | null> {
  return read<LiveSnapshot>("/api/network/live");
}

export async function getTalkers(hours: number, limit: number): Promise<Talker[] | null> {
  return read<Talker[]>(`/api/network/talkers?hours=${hours}&limit=${limit}`);
}

export async function getProtocols(hours: number): Promise<ProtocolBucket[] | null> {
  return read<ProtocolBucket[]>(`/api/network/protocols?hours=${hours}`);
}

export async function getTimeseries(hours: number): Promise<NetworkSeriesPoint[] | null> {
  return read<NetworkSeriesPoint[]>(`/api/network/timeseries?hours=${hours}`);
}

export interface LatencyPoint {
  measured_at: string;
  response_ms: number | null;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  packet_loss_pct: number | null;
  ttfb_ms: number | null;
  http_status_code: number | null;
  available: boolean;
}

export interface LatencyTarget {
  target_key: string;
  target: string;
  probe_type: string;
  available: boolean;
  response_ms: number | null;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  packet_loss_pct: number | null;
  http_status_code: number | null;
  ttfb_ms: number | null;
  dns_ms: number | null;
  connect_ms: number | null;
  tls_ms: number | null;
  error: string | null;
  measured_at: string | null;
  status: string;
}

export interface LatencySummary {
  target_key: string;
  target: string;
  probe_type: string;
  samples: number;
  availability_pct: number | null;
  avg_response_ms: number | null;
  min_response_ms: number | null;
  max_response_ms: number | null;
  last_success_at: string | null;
  last_failure_at: string | null;
  current_status: string;
}

export interface LatencyOverviewData {
  generated_at: string;
  interval_seconds: number;
  worker_status: string;
  worker_last_run_at: string | null;
  targets: LatencyTarget[];
  summaries: LatencySummary[];
  series: Record<string, LatencyPoint[]>;
  series_meta: {
    slow_threshold_ms: number;
    critical_threshold_ms: number;
    range_hours: number;
  };
}

export async function getLatencyOverview(hours: number): Promise<LatencyOverviewData | null> {
  return read<LatencyOverviewData>(`/api/network/latency?hours=${hours}`);
}
