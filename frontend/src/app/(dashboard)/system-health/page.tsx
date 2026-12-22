import { formatTimestamp } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import {
  Activity,
  Cable,
  Database,
  KeyRound,
  Network,
  Server,
  ShieldCheck,
} from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { getApiBaseUrl } from "@/lib/api";
import { requirePermission } from "@/lib/auth";
import { listStoredAlerts } from "@/services/alerts";
import { getFirewallHealth } from "@/services/firewall";
import { getInfrastructureHealth } from "@/services/infrastructure";
import { getHostMetrics, getSystemHealth } from "@/services/system";
import { getWazuhHealth } from "@/services/wazuh";

export const metadata: Metadata = {
  title: "System Health",
};

type ServiceState = "online" | "offline" | "warning" | "unknown";

const STATE_STYLES: Record<ServiceState, string> = {
  online: "border-emerald-400/30 bg-emerald-500/10 text-emerald-600",
  offline: "border-red-400/30 bg-red-500/10 text-red-600",
  warning: "border-amber-400/30 bg-amber-400/10 text-amber-600",
  unknown: "border-slate-400/30 bg-slate-400/10 text-slate-600",
};

function StatePill({ state }: { state: ServiceState }) {
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${STATE_STYLES[state]}`}>
      <span className={`size-1.5 rounded-full ${state === "online" ? "status-pulse bg-emerald-400" : state === "offline" ? "bg-red-400" : state === "warning" ? "bg-amber-400" : "bg-slate-400"}`} />
      {state}
    </span>
  );
}


function formatUptime(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m ${seconds % 60}s`;
}

function formatBytes(value: number | null | undefined): string {
  if (value == null) return "—";
  if (value >= 1_073_741_824) return `${(value / 1_073_741_824).toFixed(1)} GB`;
  if (value >= 1_048_576) return `${(value / 1_048_576).toFixed(1)} MB`;
  return `${value} B`;
}

function formatPercent(value: number | null | undefined): string {
  return value == null ? "—" : `${value}%`;
}

interface ServiceRow {
  name: string;
  detail: string;
  state: ServiceState;
  checkedAt?: string | null;
  icon: typeof Server;
}

async function SystemHealthDashboard() {
  const [system, wazuh, infrastructure, suricataLatest, nginxLatest, hostMetrics] = await Promise.all([
    getSystemHealth(),
    getWazuhHealth(),
    getInfrastructureHealth(),
    listStoredAlerts({
      source_type: "suricata",
      page: 1,
      page_size: 1,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
    listStoredAlerts({
      source_type: "nginx",
      page: 1,
      page_size: 1,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
    getHostMetrics(),
  ]);
  // Legacy firewall-health fallback only when the centralized probe is
  // unavailable — avoids concurrent SSH sessions to the lab VM per load.
  const firewall = infrastructure ? null : await getFirewallHealth();

  const databaseComponent = system?.components.database;
  const apiState: ServiceState = system ? (system.status === "ok" ? "online" : "warning") : "offline";
  const databaseState: ServiceState = !databaseComponent
    ? "unknown"
    : databaseComponent.status === "ok"
      ? "online"
      : "offline";

  const managerState: ServiceState = !wazuh
    ? "unknown"
    : wazuh.manager.reachable
      ? "online"
      : wazuh.manager.configured
        ? "offline"
        : "unknown";
  const indexerState: ServiceState = !wazuh
    ? "unknown"
    : wazuh.indexer.reachable && !wazuh.indexer.error_category
      ? "online"
      : wazuh.indexer.configured
        ? "warning"
        : "unknown";
  // Dedicated centralized probes (real SSH handshake/auth and real UFW
  // helper status). The legacy firewall-health derivation remains only as a
  // fallback when the infrastructure endpoint is unavailable (e.g. roles
  // without system-health permission).
  const sshComp = infrastructure?.components.find((c) => c.component === "ubuntu_ssh") ?? null;
  const ufwComp = infrastructure?.components.find((c) => c.component === "ufw") ?? null;
  const sshState: ServiceState = sshComp
    ? sshComp.status === "ONLINE"
      ? "online"
      : sshComp.status === "CONFIG_ERROR" || sshComp.status === "UNKNOWN"
        ? "unknown"
        : "offline"
    : !firewall
      ? "unknown"
      : firewall.reachable
        ? "online"
        : firewall.enabled
          ? "offline"
          : "unknown";
  const ufwState: ServiceState = ufwComp
    ? ufwComp.status === "ONLINE"
      ? ufwComp.firewall_state === "INACTIVE"
        ? "warning"
        : "online"
      : ufwComp.status === "NOT_INSTALLED" || ufwComp.status === "CONFIG_ERROR" || ufwComp.status === "UNKNOWN"
        ? "unknown"
        : "offline"
    : firewall?.ufw_active === true
      ? "online"
      : firewall?.ufw_active === false
        ? "warning"
        : "unknown";

  const services: ServiceRow[] = [
    {
      name: "FastAPI control plane",
      detail: system ? `${system.service} v${system.version} · uptime ${formatUptime(system.uptime_seconds)}` : "API unreachable",
      state: apiState,
      checkedAt: system?.timestamp,
      icon: Activity,
    },
    {
      name: "PostgreSQL database",
      detail: !databaseComponent
        ? "Database probe unavailable"
        : (databaseComponent.detail ??
          (databaseComponent.status === "ok"
            ? `Connected · probe ${databaseComponent.latency_ms?.toFixed(1) ?? "—"} ms`
            : "Database probe failed")),
      state: databaseState,
      checkedAt: system?.timestamp,
      icon: Database,
    },
    {
      name: "Wazuh Manager (55000)",
      detail: wazuh?.manager.version
        ? `Version ${wazuh.manager.version}${wazuh.manager.latency_ms != null ? ` · ${wazuh.manager.latency_ms} ms` : ""}`
        : (wazuh?.manager.detail ?? "Not probed"),
      state: managerState,
      checkedAt: wazuh?.timestamp,
      icon: Server,
    },
    {
      name: "Wazuh Indexer (9200)",
      detail: wazuh?.indexer.version
        ? `Version ${wazuh.indexer.version} · alerts index ${wazuh.alerts_index}`
        : (wazuh?.indexer.detail ?? "Not probed"),
      state: indexerState,
      checkedAt: wazuh?.timestamp,
      icon: Server,
    },
    {
      name: "Suricata IDS",
      detail: suricataLatest?.items[0]
        ? `Telemetry via Wazuh Indexer · last event ${formatTimestamp(suricataLatest.items[0].alert_timestamp, { second: true })} UTC (no direct probe endpoint)`
        : "No stored Suricata telemetry yet — Not Connected (no direct probe endpoint)",
      state: suricataLatest?.items[0] ? "online" : "unknown",
      checkedAt: suricataLatest?.items[0]?.alert_timestamp,
      icon: ShieldCheck,
    },
    {
      name: "Nginx",
      detail: nginxLatest?.items[0]
        ? `Telemetry via Wazuh Indexer · last event ${formatTimestamp(nginxLatest.items[0].alert_timestamp, { second: true })} UTC (no direct probe endpoint)`
        : "No stored Nginx telemetry yet — Not Connected (no direct probe endpoint)",
      state: nginxLatest?.items[0] ? "online" : "unknown",
      checkedAt: nginxLatest?.items[0]?.alert_timestamp,
      icon: Network,
    },
    {
      name: "Ubuntu SSH",
      detail: sshComp
        ? [
            sshComp.hostname
              ? `${sshComp.hostname}${sshComp.host ? ` (${sshComp.host}:${sshComp.port ?? 22})` : ""}`
              : sshComp.host
                ? `${sshComp.host}:${sshComp.port ?? 22}`
                : "SSH probe unavailable",
            sshComp.status === "ONLINE"
              ? `handshake + host key + auth verified${sshComp.latency_ms != null ? ` · ${sshComp.latency_ms.toFixed(0)} ms` : ""}`
              : (sshComp.detail ?? sshComp.error ?? "Unreachable"),
            sshComp.last_success
              ? `last success ${formatTimestamp(sshComp.last_success, { second: true })}`
              : null,
          ]
            .filter(Boolean)
            .join(" · ")
        : firewall
          ? firewall.reachable
            ? "Key-verified SSH reachable (legacy firewall probe)"
            : (firewall.detail ?? firewall.error_category ?? "Unreachable")
          : "Firewall health unavailable",
      state: sshState,
      checkedAt: sshComp?.last_checked ?? firewall?.checked_at,
      icon: KeyRound,
    },
    {
      name: "UFW firewall",
      detail: ufwComp
        ? [
            ufwComp.firewall_state
              ? `state ${ufwComp.firewall_state.toLowerCase()} via restricted helper`
              : "via restricted helper",
            ufwComp.default_incoming ? `default ${ufwComp.default_incoming} in` : null,
            ufwComp.default_outgoing ? `${ufwComp.default_outgoing} out` : null,
            ufwComp.rule_count != null ? `${ufwComp.rule_count} rules` : null,
            ufwComp.status !== "ONLINE" ? (ufwComp.detail ?? ufwComp.error ?? "") : null,
          ]
            .filter(Boolean)
            .join(" · ")
        : firewall
          ? firewall.ufw_active === null
            ? "Status unknown"
            : firewall.ufw_active
              ? "UFW active via restricted helper"
              : "UFW reported inactive"
          : "Firewall health unavailable",
      state: ufwState,
      checkedAt: ufwComp?.last_checked ?? firewall?.checked_at,
      icon: ShieldCheck,
    },
  ];

  const hostMetricsAvailable = hostMetrics?.available === true;
  const ubuntuMetrics: Array<[string, string]> = hostMetricsAvailable
    ? [
        ["CPU usage", formatPercent(hostMetrics.cpu_percent)],
        [
          "Memory usage",
          `${formatPercent(hostMetrics.memory_percent)} · ${formatBytes(hostMetrics.memory_used_bytes)} / ${formatBytes(hostMetrics.memory_total_bytes)}`,
        ],
        [
          "Disk usage",
          `${formatPercent(hostMetrics.disk_percent)} · ${formatBytes(hostMetrics.disk_used_bytes)} / ${formatBytes(hostMetrics.disk_total_bytes)}`,
        ],
        [
          "Uptime",
          hostMetrics.uptime_seconds != null
            ? formatUptime(hostMetrics.uptime_seconds)
            : "—",
        ],
        [
          "Network status",
          `${hostMetrics.network_interface ?? "—"}${hostMetrics.network_speed_mbps != null ? ` · ${hostMetrics.network_speed_mbps} Mbps` : ""} · ↓ ${formatBytes(hostMetrics.network_rx_bytes)} ↑ ${formatBytes(hostMetrics.network_tx_bytes)}`,
        ],
        ["Last checked", formatTimestamp(hostMetrics.checked_at, { second: true })],
      ]
    : [
        ["CPU usage", "Unknown — metrics helper unavailable"],
        ["Memory usage", "Unknown — metrics helper unavailable"],
        ["Disk usage", "Unknown — metrics helper unavailable"],
        ["Uptime", "Unknown — metrics helper unavailable"],
        ["Network status", sshComp?.status === "ONLINE" || firewall?.reachable ? "SSH reachable" : "Unknown / unreachable"],
        [
          "Last checked",
          formatTimestamp(hostMetrics?.checked_at ?? firewall?.checked_at, { second: true }),
        ],
      ];

  const hostBars = hostMetricsAvailable
    ? [
        { label: "CPU", percent: hostMetrics.cpu_percent },
        { label: "Memory", percent: hostMetrics.memory_percent },
        { label: "Disk", percent: hostMetrics.disk_percent },
      ].filter((bar) => bar.percent != null)
    : [];

  return (
    <>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,0.65fr)]">
        <section className="soc-panel p-5 sm:p-6" aria-labelledby="services-title">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="soc-kicker">Live probes</p>
              <h3 id="services-title" className="mt-1.5 text-base font-semibold text-soc-text">
                Security services
              </h3>
            </div>
            <span className="rounded-full border border-soc-accent/20 bg-soc-accent/[0.06] px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] text-soc-accent">
              Backend-probed
            </span>
          </div>
          <ul className="mt-4 space-y-2.5">
            {services.map((service) => {
              const Icon = service.icon;
              return (
                <li
                  key={service.name}
                  className="flex items-center gap-3 rounded-xl border border-soc-line/80 bg-soc-raised p-3.5"
                >
                  <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-line bg-soc-panel text-soc-faint">
                    <Icon className="size-4" strokeWidth={1.8} aria-hidden="true" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium text-soc-text">{service.name}</p>
                    <p className="mt-0.5 truncate text-[10px] text-soc-faint">{service.detail}</p>
                  </div>
                  <span className="hidden font-mono text-[9px] text-soc-faint sm:block">
                    {service.checkedAt ? formatTimestamp(service.checkedAt, { second: true }) : "—"}
                  </span>
                  <StatePill state={service.state} />
                </li>
              );
            })}
          </ul>
        </section>

        <div className="space-y-5">
          <section className="soc-panel p-5" aria-labelledby="ubuntu-host-title">
            <p className="soc-kicker">Ubuntu host</p>
            <h3 id="ubuntu-host-title" className="mt-1.5 text-base font-semibold text-soc-text">
              Host metrics
            </h3>
            <dl className="mt-4 space-y-2.5">
              {ubuntuMetrics.map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-3 rounded-lg border border-soc-line/80 bg-soc-raised px-3 py-2.5">
                  <dt className="text-xs text-soc-muted">{label}</dt>
                  <dd className="text-right font-mono text-[10px] text-soc-text">{value}</dd>
                </div>
              ))}
            </dl>
            {hostBars.length > 0 ? (
              <div className="mt-4 space-y-2.5" aria-label="Host utilization">
                {hostBars.map((bar) => (
                  <div key={bar.label}>
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="font-medium text-soc-muted">{bar.label}</span>
                      <span className="font-mono text-soc-text">{bar.percent}%</span>
                    </div>
                    <div
                      className="mt-1 h-1.5 overflow-hidden rounded-full bg-soc-raised"
                      role="progressbar"
                      aria-valuenow={bar.percent ?? 0}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-label={`${bar.label} usage`}
                    >
                      <div
                        className={`h-full rounded-full transition-[width] duration-500 ${
                          (bar.percent ?? 0) >= 90
                            ? "bg-soc-red"
                            : (bar.percent ?? 0) >= 70
                              ? "bg-soc-amber"
                              : "bg-soc-green"
                        }`}
                        style={{ width: `${Math.min(100, Math.max(0, bar.percent ?? 0))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : null}
            <p className="mt-3 text-[11px] leading-5 text-soc-faint">
              {hostMetricsAvailable
                ? "Read live via the restricted ir-host-metrics helper (forced command, key-only SSH) through FastAPI — no shell access is involved."
                : "Host metrics are collected by a separate restricted read-only helper through FastAPI. When it is unavailable this panel shows Unknown instead of fabricated values."}
            </p>
          </section>

          <section className="soc-panel p-5" aria-labelledby="api-surface-title">
            <p className="soc-kicker">API surface</p>
            <h3 id="api-surface-title" className="mt-1.5 text-base font-semibold text-soc-text">
              Control-plane endpoints
            </h3>
            <dl className="mt-4 space-y-3">
              <div className="rounded-lg border border-soc-line/80 bg-soc-raised p-3">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Health</dt>
                <dd className="mt-1.5 flex items-center gap-2 font-mono text-[11px] text-soc-text">
                  <span className="rounded border border-soc-green/20 bg-soc-green/10 px-1.5 py-0.5 text-[9px] text-soc-green">GET</span>
                  /api/system/health
                </dd>
              </div>
              <div className="rounded-lg border border-soc-line/80 bg-soc-raised p-3">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Swagger UI</dt>
                <dd className="mt-1.5 flex items-center justify-between gap-3">
                  <span className="font-mono text-[11px] text-soc-text">/docs</span>
                  <a href={`${getApiBaseUrl()}/docs`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[10px] text-soc-accent">
                    Open
                  </a>
                </dd>
              </div>
              <div className="rounded-lg border border-soc-line/80 bg-soc-raised p-3">
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">API base</dt>
                <dd className="mt-1.5 truncate font-mono text-[11px] text-soc-muted">{getApiBaseUrl()}/api</dd>
              </div>
            </dl>
            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-soc-accent/15 bg-soc-accent/[0.04] p-3">
              <Cable className="mt-0.5 size-3.5 shrink-0 text-soc-accent" aria-hidden="true" />
              <p className="text-[10px] leading-5 text-soc-muted">
                The Next.js server reads health endpoints. Wazuh, SSH and database credentials
                stay in FastAPI environment variables.
              </p>
            </div>
          </section>
        </div>
      </div>
    </>
  );
}

export default async function SystemHealthPage() {
  await requirePermission("system:health");
  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="System health"
        description="Is every security tool working? Live status of all components."
        badge="Live health probe"
      />
      <Suspense
        fallback={
          <div className="animate-pulse space-y-5" aria-hidden="true">
            <div className="h-96 rounded-xl border border-soc-line bg-soc-panel/60" />
          </div>
        }
      >
        <SystemHealthDashboard />
      </Suspense>
    </>
  );
}
