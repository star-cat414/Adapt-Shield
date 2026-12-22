import "server-only";

import { fetchFromApi } from "@/lib/api";
import { fetchAsCurrentUser } from "@/lib/auth";
import type { HealthResponse, HostMetrics } from "@/types";

function isHealthResponse(value: unknown): value is HealthResponse {
  if (!value || typeof value !== "object") {
    return false;
  }

  const candidate = value as Partial<HealthResponse>;
  return (
    (candidate.status === "ok" || candidate.status === "degraded") &&
    typeof candidate.service === "string" &&
    typeof candidate.version === "string" &&
    typeof candidate.timestamp === "string" &&
    !!candidate.components &&
    typeof candidate.components === "object"
  );
}

export async function getSystemHealth(): Promise<HealthResponse | null> {
  try {
    const health = await fetchFromApi<unknown>("/api/system/health");
    return isHealthResponse(health) ? health : null;
  } catch {
    return null;
  }
}

export async function getHostMetrics(): Promise<HostMetrics | null> {
  try {
    return await fetchAsCurrentUser<HostMetrics>(
      "/api/system/host-metrics",
      undefined,
      20_000,
    );
  } catch {
    return null;
  }
}
