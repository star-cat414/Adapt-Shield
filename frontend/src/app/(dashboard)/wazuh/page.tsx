import { formatTimestampLong } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import {
  BellRing,
  CircleDashed,
  Database,
  Radar,
  Server,
  ShieldAlert,
  UsersRound,
} from "lucide-react";

import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { WazuhSyncButton } from "@/components/wazuh-sync-button";
import { WazuhSyncPanel } from "@/components/wazuh-sync-panel";
import { requirePermission } from "@/lib/auth";
import {
  getWazuhHealth,
  getWazuhManager,
  getWazuhSyncStatus,
  listWazuhAgents,
  listWazuhAlerts,
} from "@/services/wazuh";
import type {
  WazuhAgent,
  WazuhAlertSummary,
  WazuhHealthResponse,
  WazuhSeverity,
} from "@/types";

export const metadata: Metadata = {
  title: "Wazuh",
};

const severityStyles: Record<WazuhSeverity, string> = {
  critical: "border-soc-red/30 bg-soc-red/10 text-soc-red",
  high: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  medium: "border-soc-accent/30 bg-soc-accent/10 text-soc-accent",
  low: "border-soc-line-strong bg-soc-raised text-soc-muted",
};

const agentStatusStyles: Record<string, string> = {
  active: "border-soc-green/25 bg-soc-green/10 text-soc-green",
  disconnected: "border-soc-red/25 bg-soc-red/10 text-soc-red",
  pending: "border-soc-amber/25 bg-soc-amber/10 text-soc-amber",
  never_connected: "border-soc-line-strong bg-soc-raised text-soc-faint",
};


function severityCounts(alerts: WazuhAlertSummary[]): Record<WazuhSeverity, number> {
  const counts: Record<WazuhSeverity, number> = {
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  for (const alert of alerts) {
    counts[alert.severity] += 1;
  }
  return counts;
}

function StatusBanner({ health }: { health: WazuhHealthResponse }) {
  const connected = health.status === "ok";
  return (
    <div
      className={`mb-5 flex flex-col gap-2 rounded-xl border px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between ${
        connected
          ? "border-soc-green/20 bg-soc-green/[0.06]"
          : "border-soc-amber/20 bg-soc-amber/[0.06]"
      }`}
    >
      <div className="flex items-start gap-3">
        <span
          className={`mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg border ${
            connected
              ? "border-soc-green/25 bg-soc-green/10 text-soc-green"
              : "border-soc-amber/25 bg-soc-amber/10 text-soc-amber"
          }`}
        >
          {connected ? (
            <Radar className="size-3.5" aria-hidden="true" />
          ) : (
            <ShieldAlert className="size-3.5" aria-hidden="true" />
          )}
        </span>
        <div>
          <p className="text-xs font-medium text-soc-text">
            {connected
              ? "Wazuh Manager and Indexer are reachable from FastAPI"
              : "Wazuh integration is degraded"}
          </p>
          <p className="mt-0.5 text-[11px] leading-5 text-soc-muted">
            {connected
              ? `Alert index pattern ${health.alerts_index} is available. Monitoring reads are backend-mediated.`
              : "Inspect the component details below. Credentials and upstream responses are never sent to the browser."}
          </p>
        </div>
      </div>
      <span
        className={`shrink-0 self-start rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] sm:self-center ${
          connected
            ? "border-soc-green/25 bg-soc-green/10 text-soc-green"
            : "border-soc-amber/25 bg-soc-amber/10 text-soc-amber"
        }`}
      >
        {connected ? "Live probes" : "Degraded"}
      </span>
    </div>
  );
}

function ComponentCard({
  name,
  component,
  icon: Icon,
}: {
  name: string;
  component: WazuhHealthResponse["manager"];
  icon: typeof Server;
}) {
  return (
    <div className="rounded-xl border border-soc-line/80 bg-soc-raised p-3.5">
      <div className="flex items-start gap-3">
        <span
          className={`flex size-9 shrink-0 items-center justify-center rounded-lg border ${
            component.reachable
              ? "border-soc-green/20 bg-soc-green/10 text-soc-green"
              : "border-soc-red/20 bg-soc-red/10 text-soc-red"
          }`}
        >
          <Icon className="size-4" strokeWidth={1.8} aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium text-soc-text">{name}</p>
          <p className="mt-0.5 text-[10px] text-soc-faint">
            {component.reachable
              ? `Reachable · ${component.latency_ms ?? "—"} ms · ${
                  component.version ?? "version unknown"
                }`
              : component.detail ?? "Not reachable"}
          </p>
          {component.error_category ? (
            <p className="mt-1 font-mono text-[9px] uppercase tracking-[0.1em] text-soc-amber">
              {component.error_category}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function RecentAlerts({
  alerts,
  total,
  error,
}: {
  alerts: WazuhAlertSummary[];
  total: number;
  error: boolean;
}) {
  return (
    <section className="soc-panel overflow-hidden" aria-labelledby="wazuh-alerts-title">
      <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
        <BellRing className="size-4 text-soc-accent" aria-hidden="true" />
        <h3 id="wazuh-alerts-title" className="text-sm font-semibold text-soc-text">
          Recent Wazuh alerts
        </h3>
        <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
          {error ? "Unavailable" : `${total} in window`}
        </span>
      </div>

      {error ? (
        <p className="px-4 py-10 text-center text-sm text-soc-muted">
          The Wazuh Indexer alert search failed. Check connectivity, credentials and
          the configured alert index pattern.
        </p>
      ) : alerts.length === 0 ? (
        <p className="px-4 py-10 text-center text-sm text-soc-muted">
          No alerts were returned for the last 60 minutes.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              <tr>
                <th scope="col" className="px-4 py-3 font-medium">Time (UTC)</th>
                <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                <th scope="col" className="px-4 py-3 font-medium">Source</th>
                <th scope="col" className="px-4 py-3 font-medium">Agent</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-line/70">
              {alerts.map((alert) => (
                <tr key={alert.alert_id} className="align-top">
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                    {formatTimestampLong(alert.timestamp)}
                  </td>
                  <td className="px-4 py-3">
                    <p className="max-w-md text-xs font-medium text-soc-text">
                      {alert.rule_description}
                    </p>
                    <p className="mt-0.5 font-mono text-[9px] text-soc-faint">
                      rule {alert.rule_id} · level {alert.rule_level}
                    </p>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${severityStyles[alert.severity]}`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                    {alert.source_ip ?? "—"}
                    {alert.destination_port ? `:${alert.destination_port}` : ""}
                  </td>
                  <td className="px-4 py-3 text-xs text-soc-muted">
                    {alert.agent_name ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AgentTable({ agents }: { agents: WazuhAgent[] }) {
  if (agents.length === 0) {
    return (
      <p className="px-4 py-10 text-center text-sm text-soc-muted">
        No Wazuh agents were returned.
      </p>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] text-left text-sm">
        <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
          <tr>
            <th scope="col" className="px-4 py-3 font-medium">Agent</th>
            <th scope="col" className="px-4 py-3 font-medium">Status</th>
            <th scope="col" className="px-4 py-3 font-medium">Address</th>
            <th scope="col" className="px-4 py-3 font-medium">OS</th>
            <th scope="col" className="px-4 py-3 font-medium">Last keep alive</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-soc-line/70">
          {agents.map((agent) => (
            <tr key={agent.id} className="align-middle">
              <td className="px-4 py-3">
                <p className="font-medium text-soc-text">{agent.name ?? "Unnamed"}</p>
                <p className="font-mono text-[9px] text-soc-faint">
                  ID {agent.id}
                  {agent.version ? ` · ${agent.version}` : ""}
                </p>
              </td>
              <td className="px-4 py-3">
                <span
                  className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${
                    agentStatusStyles[agent.status ?? ""] ??
                    "border-soc-line-strong bg-soc-raised text-soc-faint"
                  }`}
                >
                  {agent.status ?? "unknown"}
                </span>
              </td>
              <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                {agent.ip ?? "—"}
              </td>
              <td className="px-4 py-3 text-xs text-soc-muted">
                {[agent.os_name, agent.os_version].filter(Boolean).join(" ") || "—"}
              </td>
              <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                {formatTimestampLong(agent.last_keep_alive)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

async function WazuhDashboard({ canSync }: { canSync: boolean }) {
  const [health, syncStatus] = await Promise.all([
    getWazuhHealth(),
    getWazuhSyncStatus(),
  ]);

  if (!health) {
    return (
      <section className="soc-panel p-6">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-amber/20 bg-soc-amber/10 text-soc-amber">
            <CircleDashed className="size-4" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-soc-text">
              Wazuh status is unavailable
            </h3>
            <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
              The control-plane API could not be reached, or the request timed out.
              FastAPI remains the only component allowed to contact Wazuh.
            </p>
          </div>
        </div>
      </section>
    );
  }

  if (health.status === "not_configured") {
    return (
      <section className="soc-panel p-6">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-line bg-soc-raised text-soc-muted">
            <CircleDashed className="size-4" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-soc-text">
              Wazuh integration is not configured
            </h3>
            <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
              Set <code>WAZUH_MANAGER_URL</code>, <code>WAZUH_INDEXER_URL</code> and
              their backend-only credentials in <code>backend/.env</code>, then restart
              the API. Certificates are verified by default; use{" "}
              <code>WAZUH_CA_BUNDLE</code> for a private CA.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const [manager, agents, alerts] = await Promise.all([
    health.manager.reachable ? getWazuhManager() : Promise.resolve(null),
    health.manager.reachable ? listWazuhAgents(100) : Promise.resolve(null),
    health.indexer.reachable ? listWazuhAlerts({ limit: 8 }) : Promise.resolve(null),
  ]);

  const visibleAlerts = alerts?.items ?? [];
  const counts = severityCounts(visibleAlerts);
  const activeAgents =
    agents?.items.filter((agent) => agent.status === "active").length ?? 0;

  return (
    <>
      <StatusBanner health={health} />
      <WazuhSyncPanel status={syncStatus} canSync={canSync} />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Manager API"
          value={health.manager.reachable ? "Online" : "Offline"}
          note={
            health.manager.reachable
              ? `${manager?.version ?? health.manager.version ?? "version unknown"} · ${
                  health.manager.latency_ms ?? "—"
                } ms`
              : health.manager.detail ?? "Not reachable"
          }
          icon={Server}
          tone={health.manager.reachable ? "green" : "red"}
        />
        <MetricCard
          label="Indexer API"
          value={health.indexer.reachable ? "Online" : "Offline"}
          note={
            health.indexer.reachable
              ? `${health.indexer.version ?? "version unknown"} · ${
                  health.indexer.latency_ms ?? "—"
                } ms`
              : health.indexer.detail ?? "Not reachable"
          }
          icon={Database}
          tone={health.indexer.reachable ? "green" : "red"}
        />
        <MetricCard
          label="Wazuh agents"
          value={agents ? String(agents.total) : "—"}
          note={
            agents
              ? `${activeAgents} active in the first ${agents.items.length}`
              : "Manager unreachable"
          }
          icon={UsersRound}
          tone={agents ? "cyan" : "amber"}
        />
        <MetricCard
          label="Recent alerts"
          value={alerts ? String(alerts.total) : "—"}
          note={alerts ? "Last 60 minutes" : "Indexer search unavailable"}
          icon={BellRing}
          tone={alerts ? "cyan" : "amber"}
        />
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,0.85fr)]">
        <RecentAlerts
          alerts={visibleAlerts}
          total={alerts?.total ?? 0}
          error={health.indexer.reachable && alerts === null}
        />

        <div className="space-y-5">
          <section className="soc-panel p-5" aria-labelledby="severity-title">
            <p className="soc-kicker">Sampled severity mix</p>
            <h3 id="severity-title" className="mt-1.5 text-sm font-semibold text-soc-text">
              Latest alert levels
            </h3>
            <div className="mt-4 grid grid-cols-2 gap-2.5">
              {(Object.keys(counts) as WazuhSeverity[]).map((severity) => (
                <div
                  key={severity}
                  className="rounded-lg border border-soc-line/80 bg-soc-raised p-3"
                >
                  <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                    {severity}
                  </p>
                  <p className={`mt-1.5 text-xl font-semibold ${severityStyles[severity].split(" ").at(-1)}`}>
                    {counts[severity]}
                  </p>
                </div>
              ))}
            </div>
            <p className="mt-3 border-t border-soc-line/70 pt-3 text-[10px] leading-5 text-soc-faint">
              Counts are for the most recent {visibleAlerts.length} sampled alert
              {visibleAlerts.length === 1 ? "" : "s"}, not the full retention window.
            </p>
          </section>

          <section className="soc-panel p-5" aria-labelledby="connection-title">
            <p className="soc-kicker">Connection detail</p>
            <h3 id="connection-title" className="mt-1.5 text-sm font-semibold text-soc-text">
              Backend probes
            </h3>
            <div className="mt-4 space-y-2.5">
              <ComponentCard
                name="Wazuh Manager API · 55000"
                component={health.manager}
                icon={Server}
              />
              <ComponentCard
                name="Wazuh Indexer API · 9200"
                component={health.indexer}
                icon={Database}
              />
            </div>
            <dl className="mt-4 space-y-2 border-t border-soc-line/70 pt-3 text-[11px]">
              <div className="flex items-center justify-between gap-3">
                <dt className="text-soc-faint">Alert index</dt>
                <dd className="truncate font-mono text-soc-muted">{health.alerts_index}</dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-soc-faint">Last sync</dt>
                <dd className="font-mono text-soc-muted">
                  {formatTimestampLong(health.last_sync_at)}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-soc-faint">Sync status</dt>
                <dd className="font-mono uppercase tracking-[0.08em] text-soc-muted">
                  {health.last_sync_status ?? "not run"}
                </dd>
              </div>
            </dl>
          </section>
        </div>
      </div>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="agents-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <UsersRound className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="agents-title" className="text-sm font-semibold text-soc-text">
            Wazuh agents
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {agents ? `${agents.total} registered` : "Manager unavailable"}
          </span>
        </div>
        {agents ? (
          <AgentTable agents={agents.items.slice(0, 8)} />
        ) : (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            Agent inventory is unavailable because the Manager API is not reachable.
          </p>
        )}
      </section>
    </>
  );
}

function WazuhSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="h-16 rounded-xl border border-soc-line bg-soc-panel/60" />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div
            key={index}
            className="h-28 rounded-xl border border-soc-line bg-soc-panel/60"
          />
        ))}
      </div>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,0.85fr)]">
        <div className="h-80 rounded-xl border border-soc-line bg-soc-panel/60" />
        <div className="h-80 rounded-xl border border-soc-line bg-soc-panel/60" />
      </div>
    </div>
  );
}

export default async function WazuhPage() {
  const user = await requirePermission("wazuh:read");
  const canSync = user.permissions.includes("wazuh:sync");

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Wazuh monitoring"
        description="Wazuh manager, agents, and recent alerts."
        badge="Read-only"
        action={<WazuhSyncButton canSync={canSync} />}
      />

      <Suspense fallback={<WazuhSkeleton />}>
        <WazuhDashboard canSync={canSync} />
      </Suspense>

      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        Triggered synchronization inserts new normalized alerts into PostgreSQL. Existing
        alerts and analyst triage state are never overwritten. Background sync is opt-in
        (WAZUH_SYNC_ENABLED at boot or Start above) and single-instance via a database
        advisory lock; tunnel outages retry with bounded backoff.
      </p>
    </>
  );
}
