import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type { WhitelistListResponse } from "@/types";

const READ_TIMEOUT_MS = 20_000;

/**
 * Server-side whitelist reads. Whitelist entries only suppress response
 * recommendations; they never authorize or trigger a firewall action.
 */
export async function listWhitelist(params: {
  active_only?: boolean;
} = {}): Promise<WhitelistListResponse | null> {
  const search = params.active_only ? "?active_only=true" : "";
  try {
    return await fetchAsCurrentUser<WhitelistListResponse>(
      `/api/whitelist${search}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
