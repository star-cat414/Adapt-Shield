import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  WazuhAgentList,
  WazuhAlertSearchResponse,
  WazuhHealthResponse,
  WazuhManagerInfo,
  WazuhSyncStatus,
} from "@/types";

const HEALTH_TIMEOUT_MS = 35_000;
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

/**
 * Server-side Wazuh reads. The browser never receives Wazuh URLs or credentials;
 * every request is forwarded to FastAPI with the HttpOnly session token.
 */
export async function getWazuhHealth(): Promise<WazuhHealthResponse | null> {
  try {
    return await fetchAsCurrentUser<WazuhHealthResponse>(
      "/api/integrations/wazuh/health",
      undefined,
      HEALTH_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

/** Phase 15: scheduler + tunnel + persisted ingestion status (no secrets). */
export async function getWazuhSyncStatus(): Promise<WazuhSyncStatus | null> {
  try {
    return await fetchAsCurrentUser<WazuhSyncStatus>(
      "/api/wazuh/sync/status",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getWazuhManager(): Promise<WazuhManagerInfo | null> {
  try {
    return await fetchAsCurrentUser<WazuhManagerInfo>(
      "/api/integrations/wazuh/manager",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listWazuhAgents(
  limit = 100,
): Promise<WazuhAgentList | null> {
  try {
    return await fetchAsCurrentUser<WazuhAgentList>(
      `/api/integrations/wazuh/agents${query({ limit, offset: 0 })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export interface WazuhAlertQuery {
  limit?: number;
  offset?: number;
  since?: string;
  until?: string;
  minLevel?: number;
  maxLevel?: number;
  agentName?: string;
  ruleId?: string;
  sort?: "asc" | "desc";
}

export async function listWazuhAlerts(
  params: WazuhAlertQuery = {},
): Promise<WazuhAlertSearchResponse | null> {
  try {
    return await fetchAsCurrentUser<WazuhAlertSearchResponse>(
      `/api/integrations/wazuh/alerts${query({
        limit: params.limit,
        offset: params.offset,
        since: params.since,
        until: params.until,
        min_level: params.minLevel,
        max_level: params.maxLevel,
        agent_name: params.agentName,
        rule_id: params.ruleId,
        sort: params.sort,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
