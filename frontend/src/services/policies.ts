import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  EvaluationListResponse,
  PolicyListResponse,
  PolicySummary,
  TimelineResponse,
} from "@/types";

const READ_TIMEOUT_MS = 15_000;

function query(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized ? `?${serialized}` : "";
}

export interface PolicyQuery {
  search?: string;
  is_enabled?: boolean;
  action_type?: string;
  policy_category?: string;
  page?: number;
  page_size?: number;
  sort_by?: string;
  sort_order?: "asc" | "desc";
}

export interface EvaluationQuery {
  alert_id?: string;
  incident_id?: string;
  policy_id?: string;
  decision_type?: string;
  execution_status?: string;
  page?: number;
  page_size?: number;
}

/**
 * Server-side policy reads. Mutations go through the CSRF-protected BFF
 * (`/api/policies...`); the browser never holds infrastructure credentials.
 */
export async function listPolicies(
  params: PolicyQuery = {},
): Promise<PolicyListResponse | null> {
  try {
    return await fetchAsCurrentUser<PolicyListResponse>(
      `/api/policies${query({
        search: params.search,
        is_enabled: params.is_enabled,
        action_type: params.action_type,
        policy_category: params.policy_category,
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

export async function getPolicy(policyId: string): Promise<PolicySummary | null> {
  try {
    return await fetchAsCurrentUser<PolicySummary>(
      `/api/policies/${encodeURIComponent(policyId)}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getPolicyHistory(
  policyId: string,
): Promise<TimelineResponse | null> {
  try {
    return await fetchAsCurrentUser<TimelineResponse>(
      `/api/policies/${encodeURIComponent(policyId)}/history?page=1&page_size=50`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listEvaluations(
  params: EvaluationQuery = {},
): Promise<EvaluationListResponse | null> {
  try {
    return await fetchAsCurrentUser<EvaluationListResponse>(
      `/api/policies/evaluations${query({
        alert_id: params.alert_id,
        incident_id: params.incident_id,
        policy_id: params.policy_id,
        decision_type: params.decision_type,
        execution_status: params.execution_status,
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
