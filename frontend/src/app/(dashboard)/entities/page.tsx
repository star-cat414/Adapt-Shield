import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Search, X } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import { EntityActions } from "@/components/entity-actions";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { classifyAlert } from "@/lib/attack-taxonomy";
import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import { requirePermission } from "@/lib/auth";
import { getDashboardOverview, getResponseConfig } from "@/services/dashboard";
import { listBlockedIPs } from "@/services/firewall";
import { getIpInvestigation } from "@/services/investigation";
import type { IPInvestigation } from "@/types";

export const metadata: Metadata = {
  title: "Entities",
};

type SearchParams = Record<string, string | string[] | undefined>;

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

function maxSeverity(investigation: IPInvestigation | null): string | null {
  if (!investigation || investigation.recent_alerts.length === 0) return null;
  return investigation.recent_alerts.reduce(
    (best, alert) =>
      (SEVERITY_ORDER[alert.severity] ?? 0) > (SEVERITY_ORDER[best] ?? -1)
        ? alert.severity
        : best,
    investigation.recent_alerts[0].severity,
  );
}

type Stage = "Blocked" | "Protected" | "Detected";

function stageBadge(stage: Stage) {
  const classes: Record<Stage, string> = {
    Blocked: "border-red-400/30 bg-red-500/10 text-red-500",
    Protected: "border-emerald-400/30 bg-emerald-500/10 text-emerald-500",
    Detected: "border-soc-line-strong bg-soc-raised text-soc-muted",
  };
  const labels: Record<Stage, string> = {
    Blocked: "Blocked",
    // Protected = allowlisted / protected by backend config. It is NOT an
    // active firewall block (see the "Currently blocked" list below).
    Protected: "Allowlist / protected",
    Detected: "Detected",
  };
  return (
    <span
      className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-wide ${classes[stage]}`}
      title={
        stage === "Protected"
          ? "Allowlisted or protected by configuration — blocks are refused for this address. This is not an active firewall block."
          : stage === "Blocked"
            ? "Active firewall block (see Currently blocked)"
            : undefined
      }
    >
      {labels[stage]}
    </span>
  );
}

/** Tracked IPs must be real addresses; 0.0.0.0/empty/"-" are unattributed. */
function isValidTrackedIp(ip: string | null | undefined): boolean {
  if (!ip) return false;
  const value = ip.trim();
  if (!value || value === "-" || value === "0.0.0.0" || value === "N/A") return false;
  return /^[0-9a-fA-F:.]+$/.test(value) && (value.includes(".") || value.includes(":"));
}

interface EntityRow {
  ip: string;
  alertCount: number;
  rangeCount: number;
  maxSeverity: string | null;
  lastSeen: string | null;
  stage: Stage;
}

async function EntityDrawer({ ip, dryRun }: { ip: string; dryRun: boolean }) {
  const investigation = await getIpInvestigation(ip).catch(() => null);
  const closeHref = "/entities";

  if (!investigation) {
    return (
      <section className="soc-panel mb-4 border-soc-amber/30 p-4" role="alert">
        <p className="text-xs text-soc-amber">
          Investigation for {ip} could not be loaded. The address may be invalid, or the API
          could not be reached.
        </p>
      </section>
    );
  }

  const stage: Stage = investigation.firewall_blocked
    ? "Blocked"
    : investigation.is_protected
      ? "Protected"
      : "Detected";
  const timeline = [...investigation.recent_alerts].reverse();
  const stats: Array<[string, string]> = [
    ["Classification", investigation.classification],
    ["Total alerts", investigation.alert_count.toLocaleString()],
    ["Related incidents", String(investigation.incident_count)],
    ["First seen", formatTimestamp(investigation.first_seen)],
    ["Last seen", formatTimestamp(investigation.last_seen)],
    [
      "Firewall",
      investigation.firewall_blocked
        ? `Blocked${investigation.firewall_block_expires_at ? ` · expires ${formatTimestamp(investigation.firewall_block_expires_at)}` : ""}`
        : "Not blocked",
    ],
  ];

  return (
    <>
      <Link href={closeHref} aria-label="Close entity detail" className="fixed inset-0 z-40 bg-black/60" />
      <aside
        className="fixed inset-y-0 right-0 z-50 flex w-full max-w-xl flex-col overflow-y-auto border-l border-soc-line bg-soc-panel shadow-2xl"
        aria-labelledby="entity-detail-title"
      >
        <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel px-4 py-3">
          <h3 id="entity-detail-title" className="font-mono text-sm font-semibold text-soc-text">
            {investigation.ip}
          </h3>
          {stageBadge(stage)}
          <Link
            href={closeHref}
            aria-label="Close entity detail"
            className="ml-auto rounded-md border border-soc-line p-1.5 text-soc-muted transition hover:text-soc-text"
          >
            <X className="size-4" aria-hidden="true" />
          </Link>
        </div>
        <div className="space-y-5 px-4 py-4">
          <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
            {stats.map(([label, value]) => (
              <div key={label}>
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
                <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>
          {investigation.is_protected && investigation.protection_reason ? (
            <p className="text-[11px] leading-5 text-soc-faint">
              Protected: {investigation.protection_reason}
            </p>
          ) : null}

          <EntityActions ip={investigation.ip} blocked={investigation.firewall_blocked} dryRun={dryRun} />

          {investigation.categories.length > 0 ? (
            <div>
              <p className="text-xs font-semibold text-soc-text">Attack categories</p>
              <ul className="mt-2 space-y-1.5">
                {investigation.categories.map((entry) => (
                  <li key={entry.category} className="flex items-center justify-between text-xs">
                    <span className="text-soc-muted">{entry.category}</span>
                    <span className="font-mono text-soc-faint">{entry.count.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div>
            <p className="text-xs font-semibold text-soc-text">Attack timeline</p>
            {timeline.length === 0 ? (
              <p className="mt-2 text-xs text-soc-faint">No stored alerts from this address.</p>
            ) : (
              <ol className="mt-3 space-y-0 border-l border-soc-line pl-4">
                {timeline.map((alert) => (
                  <li key={alert.id} className="relative pb-3 last:pb-0">
                    <span
                      className="absolute -left-[21px] top-1 size-2 rounded-full border border-soc-panel bg-soc-accent"
                      aria-hidden="true"
                    />
                    <Link
                      href={`/alerts?alert=${alert.id}`}
                      className="text-xs font-medium text-soc-text hover:text-soc-accent"
                    >
                      {classifyAlert(alert).label}
                    </Link>
                    <p className="font-mono text-[10px] text-soc-faint">
                      {formatTimestamp(alert.alert_timestamp, { second: true })} · {alert.severity} ·{" "}
                      {alert.rule_description}
                    </p>
                  </li>
                ))}
              </ol>
            )}
          </div>

          {investigation.response_actions.length > 0 ? (
            <div>
              <p className="text-xs font-semibold text-soc-text">Response actions</p>
              <ul className="mt-2 space-y-1.5">
                {investigation.response_actions.map((action) => (
                  <li key={action.id} className="font-mono text-[11px] text-soc-muted">
                    {action.action_type} · {action.execution_status} ·{" "}
                    {formatTimestamp(action.executed_at)}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      </aside>
    </>
  );
}

async function EntitiesDashboard({ ipParam }: { ipParam?: string }) {
  const [overview, blockedList, responseConfig] = await Promise.all([
    getDashboardOverview(168),
    listBlockedIPs({ status: "active", page: 1, page_size: 100 }),
    getResponseConfig(),
  ]);

  if (!overview) {
    return (
      <ErrorState
        title="Entities are unavailable"
        message="The dashboard aggregation API could not be reached, so tracked IPs cannot be listed. Nothing is fabricated in place of real data."
      />
    );
  }

  const blockedSet = new Set((blockedList?.items ?? []).map((entry) => entry.ip_address));
  const dryRun = responseConfig?.dry_run ?? true;

  const allTopIps = overview.top_source_ips ?? [];
  const topIps = allTopIps.filter((entry) => isValidTrackedIp(entry.source_ip));
  const unattributedCount = allTopIps
    .filter((entry) => !isValidTrackedIp(entry.source_ip))
    .reduce((sum, entry) => sum + entry.count, 0);
  const investigations = await Promise.allSettled(
    topIps.slice(0, 15).map((entry) => getIpInvestigation(entry.source_ip)),
  );

  const rows: EntityRow[] = topIps.slice(0, 15).map((entry, index): EntityRow => {
    const result = investigations[index];
    const investigation = result.status === "fulfilled" ? result.value : null;
    const stage: Stage = blockedSet.has(entry.source_ip)
      ? "Blocked"
      : investigation?.is_protected
        ? "Protected"
        : "Detected";
    return {
      ip: entry.source_ip,
      alertCount: investigation?.alert_count ?? entry.count,
      rangeCount: entry.count,
      maxSeverity: maxSeverity(investigation),
      lastSeen: investigation?.last_seen ?? null,
      stage,
    };
  }).sort((a, b) => b.alertCount - a.alertCount);

  return (
    <>
      {ipParam ? <EntityDrawer ip={ipParam} dryRun={dryRun} /> : null}

      <section className="soc-panel overflow-hidden" aria-label="Tracked IPs">
        <div className="flex flex-wrap items-center gap-2 border-b border-soc-line px-4 py-3">
          <h2 className="text-sm font-semibold text-soc-text">Tracked IPs</h2>
          <span className="font-mono text-[10px] text-soc-faint">
            top sources · last 7 days
          </span>
          <span className="ml-auto font-mono text-[10px] text-soc-faint">
            {rows.length} tracked
          </span>
        </div>
        {rows.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No source IPs observed in the last 7 days.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">IP address</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Alerts</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Max severity</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Defense stage</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {rows.map((row) => (
                  <tr key={row.ip} className="transition-colors hover:bg-soc-raised/40">
                    <td className="px-4 py-3 font-mono text-xs text-soc-text">
                      <Link href={`/entities?ip=${encodeURIComponent(row.ip)}`} className="hover:text-soc-accent">
                        {row.ip}
                      </Link>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-soc-muted">
                      {row.alertCount.toLocaleString()}
                      {row.alertCount !== row.rangeCount ? (
                        <span className="text-soc-faint"> ({row.rangeCount.toLocaleString()} / 7d)</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-3">
                      {row.maxSeverity ? <SeverityBadge severity={row.maxSeverity} /> : "—"}
                    </td>
                    <td className="px-4 py-3">{stageBadge(row.stage)}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {formatTimestamp(row.lastSeen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="border-t border-soc-line px-4 py-2.5 text-[11px] leading-5 text-soc-faint">
          The backend exposes no 0–100 risk-score, watchlist, or rate-limiting endpoint, so
          those are not shown as invented values. Stages reflect real firewall state:
          Blocked (active UFW block below), Allowlist / protected (backend config protection —
          blocks are refused; these do <strong>not</strong> appear under Currently blocked),
          otherwise Detected.
        </p>
      </section>

      {unattributedCount > 0 ? (
        <section className="soc-panel mt-4 px-4 py-3" aria-label="Unattributed events">
          <h2 className="text-sm font-semibold text-soc-text">Unattributed / host events</h2>
          <p className="mt-1 text-xs leading-5 text-soc-muted">
            {unattributedCount.toLocaleString()} events in the last 7 days had no valid source IP
            (empty, “-”, or 0.0.0.0) and are excluded from Tracked IPs above. They remain visible
            in <Link href="/alerts" className="text-soc-accent hover:text-soc-text">Alerts</Link>.
          </p>
        </section>
      ) : null}

      <section className="soc-panel mt-4 overflow-hidden" aria-label="Currently blocked IPs">
        <div className="border-b border-soc-line px-4 py-3">
          <h2 className="text-sm font-semibold text-soc-text">Currently blocked</h2>
        </div>
        {!blockedList || blockedList.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">
            {blockedList
              ? "No IPs are currently blocked at the firewall. (Allowlist / protected IPs above are protected by configuration — they are not blocks and never appear in this list.)"
              : "Blocked IPs are unavailable."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">IP address</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Reason</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Blocked at</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Expires</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {blockedList.items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="px-4 py-3 font-mono text-xs text-soc-text">
                      <Link href={`/entities?ip=${encodeURIComponent(entry.ip_address)}`} className="hover:text-soc-accent">
                        {entry.ip_address}
                      </Link>
                    </td>
                    <td className="max-w-sm px-4 py-3 text-xs text-soc-muted">{entry.reason}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {formatTimestamp(entry.blocked_at)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {entry.expires_at ? formatTimestamp(entry.expires_at) : "—"}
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

export default async function EntitiesPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("incidents:read");
  const params = await searchParams;
  const ip = singleSearchParam(params, "ip");

  return (
    <>
      <form method="get" action="/entities" className="soc-panel mb-4 flex flex-wrap items-end gap-3 p-4" aria-label="Look up an IP">
        <div className="min-w-56 flex-1">
          <label htmlFor="ip" className="mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            IPv4 or IPv6 address
          </label>
          <input
            id="ip"
            name="ip"
            type="text"
            required
            placeholder="203.0.113.66"
            defaultValue={ip ?? ""}
            className="w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 font-mono text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none"
          />
        </div>
        <button type="submit" className="btn btn-primary">
          <Search className="size-3.5" aria-hidden="true" />
          Investigate
        </button>
      </form>
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <EntitiesDashboard ipParam={ip} />
      </Suspense>
    </>
  );
}
