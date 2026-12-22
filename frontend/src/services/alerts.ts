import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  AlertListResponse,
  IngestionStatus,
  StoredAlertDetail,
} from "@/types";

const READ_TIMEOUT_MS = 15_000;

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

export interface StoredAlertQuery {
  start_time?: string;
  end_time?: string;
  rule_level_min?: number;
  rule_level_max?: number;
  source_ip?: string;
  destination_ip?: string;
  agent_name?: string;
  rule_id?: string;
  protocol?: string;
  status?: string;
  source_type?: string;
  category?: string;
  search?: string;
  rule_ids?: string;
  page?: number;
  page_size?: number;
  sort_by?: string;
  sort_order?: "asc" | "desc";
}

/**
 * Server-side reads of locally stored alerts. The browser never receives
 * Wazuh URLs or credentials; every request is forwarded to FastAPI with the
 * HttpOnly session token.
 */
export async function listStoredAlerts(
  params: StoredAlertQuery = {},
): Promise<AlertListResponse | null> {
  try {
    return await fetchAsCurrentUser<AlertListResponse>(
      `/api/alerts${query({
        start_time: params.start_time,
        end_time: params.end_time,
        rule_level_min: params.rule_level_min,
        rule_level_max: params.rule_level_max,
        source_ip: params.source_ip,
        destination_ip: params.destination_ip,
        agent_name: params.agent_name,
        rule_id: params.rule_id,
        protocol: params.protocol,
        status: params.status,
        source_type: params.source_type,
        category: params.category,
        search: params.search,
        rule_ids: params.rule_ids,
        page: params.page,
        page_size: params.page_size,
        sort_by: params.sort_by,
        sort_order: params.sort_order,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getStoredAlert(
  alertId: string,
): Promise<StoredAlertDetail | null> {
  try {
    return await fetchAsCurrentUser<StoredAlertDetail>(
      `/api/alerts/${encodeURIComponent(alertId)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getIngestionStatus(): Promise<IngestionStatus | null> {
  try {
    return await fetchAsCurrentUser<IngestionStatus>(
      "/api/alerts/ingestion/status",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
