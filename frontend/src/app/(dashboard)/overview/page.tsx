import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Activity, FileCode2, ShieldAlert, ShieldX } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import { AttackActivityChart } from "@/components/charts";
import { OverviewRefresher } from "@/components/overview-refresher";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { classifyAlert } from "@/lib/attack-taxonomy";
import { formatTimestamp } from "@/lib/format";
import { requirePermission } from "@/lib/auth";
import { isoHoursAgo } from "@/lib/time-range";
import { getAiOverview } from "@/services/ai";
import { listStoredAlerts } from "@/services/alerts";
import { getDashboardOverview } from "@/services/dashboard";
import type { LucideIcon } from "lucide-react";

export const metadata: Metadata = {
  title: "Overview",
};

type SearchParams = Record<string, string | string[] | undefined>;

function KpiCard({
  label,
  value,
  note,
  icon: Icon,
  href,
  accentClass,
}: {
  label: string;
  value: string;
  note: string;
  icon: LucideIcon;
  href?: string;
  accentClass: string;
}) {
  const body = (
    <>
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium text-soc-muted">{label}</p>
        <span className={`flex size-8 items-center justify-center rounded-lg border ${accentClass}`}>
          <Icon className="size-3.5" aria-hidden="true" />
        </span>
      </div>
      <p className="mt-3 font-mono text-2xl font-semibold text-soc-text">{value}</p>
      <p className="mt-1 text-[11px] text-soc-faint">{note}</p>
    </>
  );
  const className = "soc-panel block p-4";
  return href ? (
    <Link href={href} className={`${className} soc-card-hover`} aria-label={`${label}: ${value}. ${note}`}>
      {body}
    </Link>
  ) : (
    <div className={className}>{body}</div>
  );
}

const RANGE_LABELS: Record<number, string> = {
  1: "last 1 hour",
  24: "last 24 hours",
  168: "last 7 days",
  8760: "all stored events",
};

/** Display-safe attacker IP: unattributed host/agent events show N/A + agent. */
function attackerIpLabel(alert: { source_ip: string | null; agent_name: string | null }): string {
  const ip = alert.source_ip?.trim();
  if (ip && ip !== "-" && ip !== "0.0.0.0") return ip;
  return alert.agent_name ? `N/A (agent ${alert.agent_name})` : "N/A";
}

async function OverviewDashboard({ rangeHours }: { rangeHours: number }) {
  const oneMinuteAgo = isoHoursAgo(1 / 60);
  const [overview, aiOverview, recentCritical, lastMinute] = await Promise.all([
    getDashboardOverview(rangeHours),
    getAiOverview(),
    // Same window as the KPI so the list never shows older alerts than the count.
    listStoredAlerts({
      ...(rangeHours === 8760 ? {} : { start_time: isoHoursAgo(rangeHours) }),
      rule_level_min: 8,
      page: 1,
      page_size: 8,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
    listStoredAlerts({
      start_time: oneMinuteAgo,
      page: 1,
      page_size: 1,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
  ]);

  if (!overview) {
    return (
      <ErrorState
        title="Dashboard data is unavailable"
        message="The control-plane API could not be reached, or the overview aggregation failed. All statistics on this page come from PostgreSQL through FastAPI — nothing is fabricated."
      />
    );
  }

  const activeThreats =
    (overview.severity_counts.critical ?? 0) + (overview.severity_counts.high ?? 0);
  const rangeLabel = RANGE_LABELS[rangeHours] ?? "last 24 hours";

  return (
    <>
      <OverviewRefresher />

      <section aria-labelledby="kpi-title" className="mt-1">
        <h2 id="kpi-title" className="sr-only">Key indicators</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <KpiCard
            label="Active Threats"
            value={String(activeThreats)}
            note={`Critical + high severity · ${rangeLabel}`}
            icon={ShieldAlert}
            href="/alerts?severity=critical"
            accentClass="border-red-500/20 bg-red-500/10 text-red-500"
          />
          <KpiCard
            label="Pending AI Rules"
            value={aiOverview ? String(aiOverview.pending_review) : "—"}
            note={aiOverview ? "Awaiting administrator approval" : "AI overview unavailable"}
            icon={FileCode2}
            href="/rule-approvals?tab=pending"
            accentClass="border-violet-500/20 bg-violet-500/10 text-violet-500"
          />
          <KpiCard
            label="Mitigated IPs"
            value={String(overview.blocked_ips_active)}
            note="Currently blocked at the firewall"
            icon={ShieldX}
            href="/entities"
            accentClass="border-emerald-500/20 bg-emerald-500/10 text-emerald-500"
          />
          <KpiCard
            label="Events / Min"
            value={lastMinute ? String(lastMinute.total) : "—"}
            note="Stored events in the last 60 seconds"
            icon={Activity}
            accentClass="border-soc-accent/20 bg-soc-accent/10 text-soc-accent"
          />
        </div>
      </section>

      <section className="soc-panel mt-4 p-4" aria-labelledby="activity-title">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-0">
            <h2 id="activity-title" className="text-sm font-semibold text-soc-text">
              Attack activity
            </h2>
            <p className="mt-0.5 font-mono text-[10px] text-soc-faint">
              Updated {formatTimestamp(overview.generated_at)}
            </p>
          </div>
          <div className="ml-auto flex gap-1" role="group" aria-label="Time range">
            {([
              { hours: 1, label: "Last 1 hour" },
              { hours: 24, label: "Last 24 hours" },
              { hours: 168, label: "Last 7 days" },
              { hours: 8760, label: "All" },
            ] as const).map((option) => (
              <Link
                key={option.hours}
                href={`/overview?range=${option.hours}`}
                aria-current={rangeHours === option.hours ? "true" : undefined}
                className={`rounded-md border px-3 py-1.5 text-xs font-medium transition ${
                  rangeHours === option.hours
                    ? "border-soc-accent/40 bg-soc-accent/10 text-soc-text"
                    : "border-soc-line text-soc-muted hover:text-soc-text"
                }`}
              >
                {option.label}
              </Link>
            ))}
          </div>
        </div>
        <div className="mt-3">
          <AttackActivityChart data={overview.timeseries} />
        </div>
      </section>

      <section className="soc-panel mt-4 overflow-hidden" aria-labelledby="recent-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ShieldAlert className="size-4 text-soc-red" aria-hidden="true" />
          <h2 id="recent-title" className="text-sm font-semibold text-soc-text">
            Recent critical alerts
          </h2>
          <Link
            href="/alerts?severity=critical"
            className="ml-auto text-xs font-medium text-soc-accent hover:text-soc-text"
          >
            View all alerts →
          </Link>
        </div>
        {!recentCritical || recentCritical.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            {recentCritical
              ? "No critical or high severity alerts found."
              : "Recent alerts are unavailable — the alerts API could not be reached."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Source</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Attacker IP</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Attack type</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {recentCritical.items.map((alert) => (
                  <tr key={alert.id} className="transition-colors hover:bg-soc-raised/40">
                    <td className="px-4 py-3 text-xs capitalize text-soc-muted">
                      {alert.source_type ?? alert.agent_name ?? "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-soc-text">
                      <Link href={`/alerts?alert=${alert.id}`} className="hover:text-soc-accent">
                        {attackerIpLabel(alert)}
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        href={`/alerts?alert=${alert.id}`}
                        className="text-xs font-medium text-soc-text hover:text-soc-accent"
                      >
                        {classifyAlert(alert).label}
                      </Link>
                      <p className="mt-0.5 max-w-sm truncate text-[11px] text-soc-faint">
                        {alert.rule_description}
                      </p>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {formatTimestamp(alert.alert_timestamp, { second: true })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export default async function OverviewPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("alerts:read");
  const params = await searchParams;
  const rawRange = typeof params.range === "string" ? Number.parseFloat(params.range) : 24;
  const rangeHours = [1, 24, 168, 8760].includes(rawRange) ? rawRange : 24;

  return (
    <Suspense fallback={<TableSkeleton rows={6} />}>
      <OverviewDashboard rangeHours={rangeHours} />
    </Suspense>
  );
}
