"use client";

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

import { InfrastructureStatus, buildInfrastructureServices } from "@/components/infrastructure-status";
import { OverviewHeader } from "@/components/overview-header";
import { RecentSecurityEvents } from "@/components/recent-security-events";
import { ResponseTimeSection } from "@/components/response-time-section";
import {
  useRealtimeConnectionStats,
  useRealtimeEvents,
  type RealtimeMessage,
} from "@/lib/realtime-client";
import type { LatencyOverviewData, LiveSnapshot } from "@/services/network";
import type {
  FirewallHealth,
  HealthResponse,
  InfrastructureHealth,
  StoredAlertSummary,
  WazuhHealthResponse,
} from "@/types";

function messageKey(message: RealtimeMessage): string {
  if (message.type === "security_event") {
    return `alert:${String((message as { id?: string }).id ?? "")}`;
  }
  if (message.type === "latency_measurement") {
    return `latency:${String((message as { target_key?: string }).target_key ?? "")}:${String((message as { measured_at?: string }).measured_at ?? "")}`;
  }
  return `${String(message.type)}:${Date.now()}`;
}

const INFRA_POLL_MS = 30_000;

export function OverviewLiveShell({
  lastUpdated,
  ranges,
  rangeHours,
  latency,
  recentAlerts,
  health,
  wazuh,
  firewall,
  infrastructure: initialInfrastructure,
  live,
  stats,
  analytics,
}: {
  lastUpdated: string;
  ranges: readonly { hours: number; label: string }[];
  rangeHours: number;
  latency: LatencyOverviewData | null;
  recentAlerts: StoredAlertSummary[];
  health: HealthResponse | null;
  wazuh: WazuhHealthResponse | null;
  firewall: FirewallHealth | null;
  infrastructure: InfrastructureHealth | null;
  live: LiveSnapshot | null;
  stats: ReactNode;
  analytics: ReactNode;
}) {
  const [liveEvents, setLiveEvents] = useState<RealtimeMessage[]>([]);
  const [infrastructure, setInfrastructure] = useState<InfrastructureHealth | null>(
    initialInfrastructure,
  );
  const [refreshing, setRefreshing] = useState(false);
  const refreshInFlight = useRef(false);

  const refreshInfrastructure = useCallback(async (force = false) => {
    if (refreshInFlight.current) return;
    refreshInFlight.current = true;
    if (force) setRefreshing(true);
    try {
      const response = await fetch(
        `/api/system/infrastructure${force ? "?refresh=true" : ""}`,
        { cache: "no-store" },
      );
      if (response.ok) {
        const payload = (await response.json()) as InfrastructureHealth;
        if (payload && Array.isArray(payload.components)) {
          setInfrastructure(payload);
        }
      }
      // Non-OK (e.g. 403 for roles without system-health permission) keeps
      // the server-rendered fallback data instead of blanking the panel.
    } catch {
      // Keep last known infrastructure state; polling retries next cycle.
    } finally {
      refreshInFlight.current = false;
      if (force) setRefreshing(false);
    }
  }, []);

  const websocketState = useRealtimeEvents((message) => {
    if (message.type === "security_event" || message.type === "latency_measurement") {
      setLiveEvents((prev) => {
        const key = messageKey(message);
        const filtered = prev.filter((item) => messageKey(item) !== key);
        return [message, ...filtered].slice(0, 100);
      });
    }
    if (message.type === "infrastructure_status") {
      // SSH/UFW/WebSocket status changed server-side: refetch real probes.
      void refreshInfrastructure(false);
    }
  });
  const websocketStats = useRealtimeConnectionStats();

  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshInfrastructure(false);
    }, INFRA_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshInfrastructure]);

  const liveLabel =
    websocketState === "live"
      ? "Live"
      : websocketState === "connecting"
        ? "Connecting"
        : websocketState === "reconnecting"
          ? "Reconnecting"
          : websocketState === "error"
            ? "Error"
            : "Offline";

  return (
    <>
      <OverviewHeader
        rangeHours={rangeHours}
        ranges={ranges}
        lastUpdated={lastUpdated}
        liveLabel={liveLabel}
      />
      {stats}
      <ResponseTimeSection overview={latency} liveEvents={liveEvents} />
      {analytics}
      <div className="mt-5">
        <RecentSecurityEvents initial={recentAlerts} liveEvents={liveEvents} />
      </div>
      <div className="mt-5">
        <InfrastructureStatus
          services={buildInfrastructureServices({
            health,
            wazuh,
            firewall,
            live,
            websocketState,
            websocketStats,
            infrastructure,
          })}
          onRefresh={() => void refreshInfrastructure(true)}
          refreshing={refreshing}
        />
      </div>
    </>
  );
}
