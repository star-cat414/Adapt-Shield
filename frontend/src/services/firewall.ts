import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type {
  BlockedIPListResponse,
  FirewallActionListResponse,
  FirewallHealth,
  FirewallStatus,
} from "@/types";

const READ_TIMEOUT_MS = 35_000;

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
 * Server-side firewall reads. SSH configuration and credentials never leave
 * the backend; the browser only sees structured health/status/action data.
 */
export async function getFirewallHealth(): Promise<FirewallHealth | null> {
  try {
    return await fetchAsCurrentUser<FirewallHealth>(
      "/api/firewall/health",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function getFirewallStatus(): Promise<FirewallStatus | null> {
  try {
    return await fetchAsCurrentUser<FirewallStatus>(
      "/api/firewall/status",
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}

export async function listBlockedIPs(params: {
  status?: string;
  page?: number;
  page_size?: number;
} = {}): Promise<BlockedIPListResponse | null> {
  try {
    return await fetchAsCurrentUser<BlockedIPListResponse>(
      `/api/firewall/blocked-ips${query({
        status: params.status,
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

export async function listFirewallActions(params: {
  page?: number;
  page_size?: number;
} = {}): Promise<FirewallActionListResponse | null> {
  try {
    return await fetchAsCurrentUser<FirewallActionListResponse>(
      `/api/firewall/actions${query({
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
