import Link from "next/link";
import {
  AppWindow,
  Database,
  Flame,
  KeyRound,
  Radar,
  RefreshCw,
  Server,
  Radio,
} from "lucide-react";

import { formatTimestamp } from "@/lib/format";
import type { RealtimeConnectionStats, RealtimeConnectionState } from "@/lib/realtime-client";
import type { LiveSnapshot } from "@/services/network";
import type {
  FirewallHealth,
  HealthResponse,
  InfrastructureComponent,
  InfrastructureHealth,
  WazuhHealthResponse,
} from "@/types";

export type InfrastructureState = "online" | "warning" | "offline" | "unknown";

export interface InfrastructureService {
  key: string;
  name: string;
  status: string;
  state: InfrastructureState;
  lastSuccess: string | null;
  detail: string;
  href: string;
  icon: typeof Server;
}

const STATE_STYLES: Record<InfrastructureState, string> = {
  online: "border-green-400/30 bg-green-500/10 text-green-600",
  warning: "border-amber-400/30 bg-amber-500/10 text-amber-600",
  offline: "border-red-400/30 bg-red-500/10 text-red-600",
  unknown: "border-slate-400/30 bg-slate-500/10 text-slate-500",
};

const STATE_DOT: Record<InfrastructureState, string> = {
  online: "bg-green-500 status-pulse",
  warning: "bg-amber-500",
  offline: "bg-red-500",
  unknown: "bg-slate-400",
};

function componentFor(
  infrastructure: InfrastructureHealth | null | undefined,
  name: string,
): InfrastructureComponent | null {
  return infrastructure?.components.find((c) => c.component === name) ?? null;
}

function stateForComponentStatus(status: string): InfrastructureState {
  switch (status) {
    case "ONLINE":
      return "online";
    case "CONFIG_ERROR":
    case "UNKNOWN":
    case "NOT_INSTALLED":
      return "unknown";
    default:
      return "offline";
  }
}

function labelForStatus(status: string): string {
  return status
    .toLowerCase()
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function buildInfrastructureServices({
  health,
  wazuh,
  firewall,
  live,
  websocketState,
  websocketStats,
  infrastructure,
}: {
  health: HealthResponse | null;
  wazuh: WazuhHealthResponse | null;
  firewall: FirewallHealth | null;
  live: LiveSnapshot | null;
  websocketState: RealtimeConnectionState;
  websocketStats?: RealtimeConnectionStats | null;
  infrastructure?: InfrastructureHealth | null;
}): InfrastructureService[] {
  const database = health?.components.database;
  const databaseOk = database?.status === "ok";
  const managerOk = wazuh?.manager.reachable === true && wazuh.manager.configured;
  const indexerOk =
    wazuh?.indexer.reachable === true &&
    wazuh.indexer.configured &&
    !wazuh.indexer.error_category;
  const wazuhState: InfrastructureState = !wazuh
    ? "unknown"
    : wazuh.status === "not_configured"
      ? "unknown"
      : managerOk && indexerOk
        ? "online"
        : "offline";
  const suricataLast = live?.last_events?.suricata ?? null;
  const nginxLast = live?.last_events?.nginx ?? null;
  const ufwState: InfrastructureState = !firewall
    ? "unknown"
    : !firewall.enabled
      ? "unknown"
      : !firewall.configured
        ? "unknown"
        : firewall.reachable && firewall.ufw_active
          ? "online"
          : firewall.reachable
            ? "warning"
            : "offline";

  const wazuhComp = componentFor(infrastructure, "wazuh");
  const sshComp = componentFor(infrastructure, "ubuntu_ssh");
  const ufwComp = componentFor(infrastructure, "ufw");
  const suricataComp = componentFor(infrastructure, "suricata");
  const nginxComp = componentFor(infrastructure, "nginx");
  const fastapiComp = componentFor(infrastructure, "fastapi");
  const postgresComp = componentFor(infrastructure, "postgresql");

  const wsStatus =
    websocketState === "live"
      ? "Online"
      : websocketState === "connecting"
        ? "Connecting"
        : websocketState === "reconnecting"
          ? "Reconnecting"
          : websocketState === "error"
            ? "Error"
            : "Offline";
  const wsDetailParts = [
    websocketStats?.lastHeartbeatAt
      ? `heartbeat ${formatTimestamp(websocketStats.lastHeartbeatAt, { second: true })}`
      : null,
    websocketStats && websocketStats.reconnectCount > 0
      ? `${websocketStats.reconnectCount} reconnect${websocketStats.reconnectCount === 1 ? "" : "s"}`
      : null,
    websocketStats?.lastError ?? null,
  ].filter(Boolean);

  return [
    {
      key: "wazuh",
      name: "Wazuh",
      status: wazuhComp
        ? labelForStatus(wazuhComp.status)
        : !wazuh
          ? "Unknown"
          : wazuh.status === "not_configured"
            ? "Not Configured"
            : wazuhState === "online"
              ? "Online"
              : "Offline",
      state: wazuhComp ? stateForComponentStatus(wazuhComp.status) : wazuhState,
      lastSuccess: wazuhComp ? wazuhComp.last_success : (wazuh?.timestamp ?? null),
      detail: wazuhComp
        ? (wazuhComp.detail ?? "Health probe unavailable")
        : wazuh?.manager.version
          ? `Manager v${wazuh.manager.version}`
          : (wazuh?.manager.detail ?? "Health probe unavailable"),
      href: "/wazuh",
      icon: Radar,
    },
    {
      key: "ubuntu_ssh",
      name: "Ubuntu SSH",
      status: sshComp ? labelForStatus(sshComp.status) : "Unknown",
      state: sshComp ? stateForComponentStatus(sshComp.status) : "unknown",
      lastSuccess: sshComp ? sshComp.last_success : null,
      detail: sshComp
        ? [
            sshComp.hostname
              ? `${sshComp.hostname}${sshComp.host ? ` (${sshComp.host}:${sshComp.port ?? 22})` : ""}`
              : sshComp.host
                ? `${sshComp.host}:${sshComp.port ?? 22}`
                : (sshComp.detail ?? "SSH probe unavailable"),
            sshComp.latency_ms != null ? `${sshComp.latency_ms.toFixed(0)} ms` : null,
            sshComp.error && sshComp.status !== "ONLINE" ? sshComp.error : null,
          ]
            .filter(Boolean)
            .join(" · ")
        : "SSH probe requires system-health permission",
      href: "/system-health",
      icon: KeyRound,
    },
    {
      key: "ufw",
      name: "UFW",
      status: ufwComp
        ? ufwComp.status === "ONLINE" && ufwComp.firewall_state === "INACTIVE"
          ? "Inactive"
          : labelForStatus(ufwComp.status)
        : !firewall
          ? "Unknown"
          : !firewall.enabled
            ? "Disabled"
            : !firewall.configured
              ? "Not Configured"
              : firewall.reachable && firewall.ufw_active
                ? "Online"
                : firewall.reachable
                  ? "Warning"
                  : "Offline",
      state: ufwComp
        ? ufwComp.status === "ONLINE" && ufwComp.firewall_state === "INACTIVE"
          ? "warning"
          : stateForComponentStatus(ufwComp.status)
        : ufwState,
      lastSuccess: ufwComp ? ufwComp.last_success : (firewall?.checked_at ?? null),
      detail: ufwComp
        ? [
            ufwComp.default_incoming ? `${ufwComp.default_incoming} in` : null,
            ufwComp.default_outgoing ? `${ufwComp.default_outgoing} out` : null,
            ufwComp.rule_count != null ? `${ufwComp.rule_count} rules` : null,
            ufwComp.error && ufwComp.status !== "ONLINE" ? ufwComp.detail : null,
          ]
            .filter(Boolean)
            .join(" · ") || (ufwComp.detail ?? "Firewall health probe unavailable")
        : (firewall?.detail ?? "Firewall health probe unavailable"),
      href: "/firewall",
      icon: Flame,
    },
    {
      key: "suricata",
      name: "Suricata",
      status: suricataComp ? labelForStatus(suricataComp.status) : suricataLast ? "Online" : "No Data",
      state: suricataComp
        ? stateForComponentStatus(suricataComp.status)
        : suricataLast
          ? "online"
          : "unknown",
      lastSuccess: suricataComp ? suricataComp.last_success : suricataLast,
      detail: suricataComp
        ? (suricataComp.detail ?? "Telemetry probe unavailable")
        : suricataLast
          ? "Latest stored event received"
          : "No stored Suricata event yet",
      href: "/network",
      icon: Radar,
    },
    {
      key: "nginx",
      name: "Nginx",
      status: nginxComp ? labelForStatus(nginxComp.status) : nginxLast ? "Online" : "No Data",
      state: nginxComp
        ? stateForComponentStatus(nginxComp.status)
        : nginxLast
          ? "online"
          : "unknown",
      lastSuccess: nginxComp ? nginxComp.last_success : nginxLast,
      detail: nginxComp
        ? (nginxComp.detail ?? "Telemetry probe unavailable")
        : nginxLast
          ? "Latest stored web event received"
          : "No stored Nginx event yet",
      href: "/web-security",
      icon: AppWindow,
    },
    {
      key: "fastapi",
      name: "FastAPI",
      status: fastapiComp
        ? labelForStatus(fastapiComp.status)
        : health
          ? health.status === "ok"
            ? "Online"
            : "Warning"
          : "Offline",
      state: fastapiComp
        ? stateForComponentStatus(fastapiComp.status)
        : !health
          ? "offline"
          : health.status === "ok"
            ? "online"
            : "warning",
      lastSuccess: fastapiComp ? fastapiComp.last_success : (health?.timestamp ?? null),
      detail: fastapiComp
        ? (fastapiComp.detail ?? "Control-plane API")
        : health
          ? `${health.service} v${health.version}`
          : "Health endpoint unreachable",
      href: "/system-health",
      icon: Server,
    },
    {
      key: "postgresql",
      name: "PostgreSQL",
      status: postgresComp
        ? labelForStatus(postgresComp.status)
        : !health
          ? "Unknown"
          : databaseOk
            ? "Online"
            : "Offline",
      state: postgresComp
        ? stateForComponentStatus(postgresComp.status)
        : !health
          ? "unknown"
          : databaseOk
            ? "online"
            : "offline",
      lastSuccess: postgresComp ? postgresComp.last_success : (health?.timestamp ?? null),
      detail: postgresComp
        ? (postgresComp.detail ??
          (postgresComp.latency_ms != null ? `${postgresComp.latency_ms.toFixed(1)} ms probe` : "Database probe"))
        : databaseOk
          ? `${database?.latency_ms?.toFixed(1) ?? "—"} ms probe`
          : "Database probe unavailable",
      href: "/system-health",
      icon: Database,
    },
    {
      key: "websocket",
      name: "WebSocket",
      status: wsStatus,
      state:
        websocketState === "live"
          ? "online"
          : websocketState === "connecting" || websocketState === "reconnecting"
            ? "warning"
            : "offline",
      lastSuccess:
        websocketStats?.lastConnectedAt ??
        (websocketState === "live" ? new Date().toISOString() : null),
      detail: wsDetailParts.length > 0 ? wsDetailParts.join(" · ") : "Shared realtime security-event stream",
      href: "/system-health",
      icon: Radio,
    },
  ];
}

export function InfrastructureStatus({
  services,
  onRefresh,
  refreshing = false,
}: {
  services: InfrastructureService[];
  onRefresh?: () => void;
  refreshing?: boolean;
}) {
  return (
    <section className="soc-panel overflow-hidden" aria-labelledby="infrastructure-status-title">
      <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
        <Server className="size-4 text-soc-accent" aria-hidden="true" />
        <h3 id="infrastructure-status-title" className="text-sm font-semibold text-soc-text">
          Infrastructure Status
        </h3>
        <span className="ml-auto flex items-center gap-3">
          <span className="hidden font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint sm:inline">
            Actual health checks
          </span>
          {onRefresh ? (
            <button
              type="button"
              onClick={onRefresh}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-full border border-soc-line bg-soc-raised px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-muted transition hover:text-soc-text disabled:opacity-50"
            >
              <RefreshCw className={`size-3 ${refreshing ? "animate-spin" : ""}`} aria-hidden="true" />
              {refreshing ? "Refreshing" : "Refresh Status"}
            </button>
          ) : null}
        </span>
      </div>
      <ul className="grid divide-y divide-soc-line/70 sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4">
        {services.map((service) => {
          const Icon = service.icon;
          return (
            <li key={service.key}>
              <Link
                href={service.href}
                className="flex items-start gap-3 px-4 py-3 transition hover:bg-soc-raised/60"
                title={`${service.name}: ${service.detail}`}
              >
                <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-soc-line bg-soc-raised text-soc-muted">
                  <Icon className="size-4" aria-hidden="true" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2">
                    <span className="truncate text-xs font-semibold text-soc-text">{service.name}</span>
                    <span className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 font-mono text-[8px] uppercase tracking-[0.08em] ${STATE_STYLES[service.state]}`}>
                      <span className={`size-1.5 rounded-full ${STATE_DOT[service.state]}`} aria-hidden="true" />
                      {service.status}
                    </span>
                  </span>
                  <span className="mt-1 block truncate text-[11px] text-soc-faint" title={service.detail}>
                    {service.detail}
                  </span>
                  <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                    {service.lastSuccess ? `Last success ${formatTimestamp(service.lastSuccess)}` : "No successful check recorded"}
                  </span>
                </span>
              </Link>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
