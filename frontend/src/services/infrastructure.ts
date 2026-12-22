import "server-only";

import { fetchAsCurrentUser } from "@/lib/auth";
import type { InfrastructureHealth } from "@/types";

const READ_TIMEOUT_MS = 45_000;

/**
 * Server-side centralized infrastructure health (real SSH/UFW/WebSocket/
 * Wazuh probes from the backend). Returns null on any failure — including
 * 403 for roles without system-health permission — so callers can fall back
 * to the legacy per-service reads instead of fabricating status.
 */
export async function getInfrastructureHealth(
  refresh = false,
): Promise<InfrastructureHealth | null> {
  try {
    return await fetchAsCurrentUser<InfrastructureHealth>(
      `/api/system/infrastructure${refresh ? "?refresh=true" : ""}`,
      undefined,
      READ_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
