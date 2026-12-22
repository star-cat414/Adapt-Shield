import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  AuditLogListResponse,
  DashboardOverview,
  ResponseActionListResponse,
  ResponseActionRecord,
  ResponseConfig,
  ResponseStatus,
  TimelineResponse,
} from "@/types";

const READ_TIMEOUT_MS = 20_000;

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

export async function getDashboardOverview(
  rangeHours = 24,
): Promise<DashboardOverview | null> {
  try {
    return await fetchAsCurrentUser<DashboardOverview>(
      `/api/dashboard/overview?range_hours=${rangeHours}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export interface AuditQuery {
  search?: string;
  action?: string;
  resource_type?: string;
  user_id?: string;
  start_time?: string;
  end_time?: string;
  page?: number;
  page_size?: number;
}

export async function listAuditLogs(
  params: AuditQuery = {},
): Promise<AuditLogListResponse | null> {
  try {
    return await fetchAsCurrentUser<AuditLogListResponse>(
      `/api/audit-logs${query({
        search: params.search,
        action: params.action,
        resource_type: params.resource_type,
        user_id: params.user_id,
        start_time: params.start_time,
        end_time: params.end_time,
        page: params.page,
        page_size: params.page_size,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getResponseStatus(): Promise<ResponseStatus | null> {
  try {
    return await fetchAsCurrentUser<ResponseStatus>(
      "/api/response/status",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getResponseConfig(): Promise<ResponseConfig | null> {
  try {
    return await fetchAsCurrentUser<ResponseConfig>(
      "/api/response/config",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export interface ExpiringBlockItem {
  blocked_ip_id: string;
  ip: string;
  reason: string;
  incident_id: string | null;
  blocked_at: string;
  expires_at: string;
}

export async function listExpiringBlocks(
  withinSeconds = 3600,
): Promise<{ items: ExpiringBlockItem[]; total: number } | null> {
  try {
    return await fetchAsCurrentUser<{ items: ExpiringBlockItem[]; total: number }>(
      `/api/response/expiring-blocks?within_seconds=${withinSeconds}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listResponseActions(params: {
  action_type?: string;
  execution_status?: string;
  incident_id?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<ResponseActionListResponse | null> {
  try {
    return await fetchAsCurrentUser<ResponseActionListResponse>(
      `/api/response/actions${query({
        action_type: params.action_type,
        execution_status: params.execution_status,
        incident_id: params.incident_id,
        page: params.page,
        page_size: params.page_size,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getResponseAction(
  actionId: string,
): Promise<ResponseActionRecord | null> {
  try {
    return await fetchAsCurrentUser<ResponseActionRecord>(
      `/api/response/actions/${encodeURIComponent(actionId)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getResponseActionAudit(
  actionId: string,
): Promise<TimelineResponse | null> {
  try {
    return await fetchAsCurrentUser<TimelineResponse>(
      `/api/response/actions/${encodeURIComponent(actionId)}/audit`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
