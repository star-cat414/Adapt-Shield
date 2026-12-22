import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type { IPInvestigation, ThreatIndicatorListResponse } from "@/types";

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

export async function getIpInvestigation(
  address: string,
): Promise<IPInvestigation | null> {
  try {
    return await fetchAsCurrentUser<IPInvestigation>(
      `/api/investigation/ip${query({ address })}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export interface ThreatIndicatorQuery {
  kind?: string;
  category?: string;
  confidence?: string;
  search?: string;
  page?: number;
  page_size?: number;
}

export async function listThreatIndicators(
  params: ThreatIndicatorQuery = {},
): Promise<ThreatIndicatorListResponse | null> {
  try {
    return await fetchAsCurrentUser<ThreatIndicatorListResponse>(
      `/api/threat-intel/indicators${query({
        kind: params.kind,
        category: params.category,
        confidence: params.confidence,
        search: params.search,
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
