import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";

const READ_TIMEOUT_MS = 20_000;

export interface ScanJob {
  id: string;
  tool: string;
  status: string;
  target: string;
  profile: string;
  config: Record<string, unknown>;
  analyst_id: string | null;
  summary: string;
  error: string | null;
  duration_seconds: number | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanResult {
  id: string;
  job_id: string;
  tool: string;
  kind: string;
  label: string;
  detail: string;
  severity: string | null;
  data: Record<string, unknown>;
  created_at: string;
}

export interface ScanJobDetail extends ScanJob {
  results: ScanResult[];
}

interface ListResponse<T> {
  items: T[];
  total: number;
  page?: number;
  page_size?: number;
}

export async function listScanJobs(params: {
  tool?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ListResponse<ScanJob> | null> {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, String(value));
  }
  const serialized = search.toString();
  try {
    return await fetchAsCurrentUser<ListResponse<ScanJob>>(
      `/api/security-tools${serialized ? `?${serialized}` : ""}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getScanJob(id: string): Promise<ScanJobDetail | null> {
  try {
    return await fetchAsCurrentUser<ScanJobDetail>(
      `/api/security-tools/${encodeURIComponent(id)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
