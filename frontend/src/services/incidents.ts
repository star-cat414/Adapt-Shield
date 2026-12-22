import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  AssignableUser,
  IncidentDetail,
  IncidentListResponse,
  IncidentStatistics,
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

export interface IncidentQuery {
  search?: string;
  severity?: string;
  status?: string;
  incident_type?: string;
  source_ip?: string;
  destination_ip?: string;
  assigned_user_id?: string;
  start_time?: string;
  end_time?: string;
  page?: number;
  page_size?: number;
  sort_by?: string;
  sort_order?: "asc" | "desc";
}

/**
 * Server-side incident reads. The browser never receives database or Wazuh
 * credentials; every request is forwarded to FastAPI with the HttpOnly
 * session token.
 */
export async function listIncidents(
  params: IncidentQuery = {},
): Promise<IncidentListResponse | null> {
  try {
    return await fetchAsCurrentUser<IncidentListResponse>(
      `/api/incidents${query({
        search: params.search,
        severity: params.severity,
        status: params.status,
        incident_type: params.incident_type,
        source_ip: params.source_ip,
        destination_ip: params.destination_ip,
        assigned_user_id: params.assigned_user_id,
        start_time: params.start_time,
        end_time: params.end_time,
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

export async function getIncident(
  incidentId: string,
): Promise<IncidentDetail | null> {
  try {
    return await fetchAsCurrentUser<IncidentDetail>(
      `/api/incidents/${encodeURIComponent(incidentId)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getIncidentStatistics(
  startTime?: string,
  endTime?: string,
): Promise<IncidentStatistics | null> {
  try {
    return await fetchAsCurrentUser<IncidentStatistics>(
      `/api/incidents/statistics${query({
        start_time: startTime,
        end_time: endTime,
      })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listAssignableUsers(): Promise<AssignableUser[]> {
  try {
    return await fetchAsCurrentUser<AssignableUser[]>(
      "/api/incidents/assignable-users",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return [];
  }
}
