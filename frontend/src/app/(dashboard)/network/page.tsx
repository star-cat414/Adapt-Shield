import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Activity, Network, ShieldAlert, Users } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import { CategoryBarChart, SeverityDonut } from "@/components/charts";
import { ChartCard } from "@/components/chart-card";
import {
  LiveNetworkCenter,
  NetworkCsvExportButton,
  NetworkTimeseriesChart,
} from "@/components/live-network-center";
import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { classifyAlert, ATTACK_CATEGORY_STYLES } from "@/lib/attack-taxonomy";
import { formatTimestamp } from "@/lib/format";
import { requirePermission } from "@/lib/auth";
import { isoHoursAgo } from "@/lib/time-range";
import { RANGE_OPTIONS, singleSearchParam, topCounts } from "@/lib/alert-page";
import { listStoredAlerts } from "@/services/alerts";
import {
  getLiveSnapshot,
  getProtocols,
  getTalkers,
  getTimeseries,
  type Talker,
} from "@/services/network";
import type { StoredAlertSummary } from "@/types";

export const metadata: Metadata = {
  title: "Network Monitoring",
};

type SearchParams = Record<string, string | string[] | undefined>;

const inputClass =
  "rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass = "btn btn-primary";

const QUERY_KEYS = [
  "range",
  "level",
  "source_ip",
  "protocol",
  "size",
  "page",
  "talkers",
] as const;

function hrefWith(params: SearchParams, overrides: Record<string, string | undefined>): string {
  const search = new URLSearchParams();
  for (const key of QUERY_KEYS) {
    const value = singleSearchParam(params, key);
    if (value) search.set(key, value);
  }
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) search.delete(key);
    else search.set(key, value);
  }
  const serialized = search.toString();
  return serialized ? `/network?${serialized}` : "/network";
}

function parsePageSize(value: string | undefined): number {
  if (value === "all") return 1000;
  const parsed = Number.parseInt(value ?? "25", 10);
  return parsed === 50 || parsed === 100 ? parsed : 25;
}

function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

const SEVERITY_RANK: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 };

interface AttackGroup {
  key: string;
  label: string;
  category: string;
  sourceIp: string;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  maxSeverity: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
  sample: string;
}

function groupAttacks(items: StoredAlertSummary[]): AttackGroup[] {
  const groups = new Map<string, AttackGroup & { destCounts: Map<string, number> }>();
  for (const item of items) {
    const classification = classifyAlert(item);
    const sourceIp = item.source_ip ?? "unknown";
    const key = `${classification.key}|${sourceIp}`;
    const existing = groups.get(key);
    const destKey = `${item.destination_ip ?? "—"}:${item.destination_port ?? "—"}`;
    if (!existing) {
      groups.set(key, {
        key,
        label: classification.label,
        category: classification.category,
        sourceIp,
        destinationIp: item.destination_ip,
        destinationPort: item.destination_port,
        protocol: item.protocol,
        maxSeverity: item.severity,
        count: 1,
        firstSeen: item.alert_timestamp,
        lastSeen: item.alert_timestamp,
        sample: item.request_path ?? item.rule_description,
        destCounts: new Map([[destKey, 1]]),
      });
      continue;
    }
    existing.count += 1;
    existing.destCounts.set(destKey, (existing.destCounts.get(destKey) ?? 0) + 1);
    if ((SEVERITY_RANK[item.severity] ?? 0) > (SEVERITY_RANK[existing.maxSeverity] ?? 0)) {
      existing.maxSeverity = item.severity;
    }
    if (item.alert_timestamp < existing.firstSeen) existing.firstSeen = item.alert_timestamp;
    if (item.alert_timestamp > existing.lastSeen) existing.lastSeen = item.alert_timestamp;
  }
  return [...groups.values()]
    .map((group) => {
      const topDest = [...group.destCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "—";
      const [destIp, destPort] = topDest.split(":");
      return {
        ...group,
        destinationIp: destIp === "—" ? null : destIp,
        destinationPort: destPort && destPort !== "—" ? Number(destPort) : group.destinationPort,
      };
    })
    .sort((a, b) => b.count - a.count)
    .slice(0, 15);
}

async function NetworkDashboard({ params }: { params: SearchParams }) {
  const rangeKey = singleSearchParam(params, "range") ?? "7d";
  const range = RANGE_OPTIONS.find((option) => option.value === rangeKey) ??
    RANGE_OPTIONS.find((option) => option.value === "7d")!;
  const sourceIp = singleSearchParam(params, "source_ip");
  const protocol = singleSearchParam(params, "protocol")?.toUpperCase();
  const levelRaw = singleSearchParam(params, "level");
  const ruleLevelMin = levelRaw && ["12", "8", "4"].includes(levelRaw)
    ? Number.parseInt(levelRaw, 10)
    : undefined;
  const page = parsePage(singleSearchParam(params, "page"));
  const pageSize = parsePageSize(singleSearchParam(params, "size"));
  const sizeValue = pageSize >= 1000 ? "all" : String(pageSize);
  const talkersRaw = singleSearchParam(params, "talkers") ?? "10";
  const talkersLimit = talkersRaw === "all" ? 100 : [5, 10, 20].includes(Number(talkersRaw)) ? Number(talkersRaw) : 10;
  const startTime = isoHoursAgo(range.hours);

  const [data, wazuhData, liveSnapshot, talkers, protocols, timeseries] = await Promise.all([
    listStoredAlerts({
      source_type: "suricata",
      start_time: startTime,
      source_ip: sourceIp,
      protocol,
      rule_level_min: ruleLevelMin,
      page,
      page_size: pageSize,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
    listStoredAlerts({
      source_type: "wazuh",
      start_time: startTime,
      page: 1,
      page_size: 10,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
    getLiveSnapshot(),
    getTalkers(range.hours, talkersLimit),
    getProtocols(range.hours),
    getTimeseries(range.hours),
  ]);

  if (!data) {
    return (
      <ErrorState
        title="Network events are unavailable"
        message="Stored Suricata-sourced alerts could not be loaded from the control plane. Suricata itself runs on the Ubuntu lab host and forwards to Wazuh."
      />
    );
  }

  const severityCounts = {
    critical: data.severity_counts.critical ?? 0,
    high: data.severity_counts.high ?? 0,
    medium: data.severity_counts.medium ?? 0,
    low: data.severity_counts.low ?? 0,
  };
  const uniqueIps = new Set(
    data.items.map((item) => item.source_ip).filter(Boolean),
  ).size;
  const protocolData = topCounts(data.items, (item) =>
    item.protocol ? item.protocol.toUpperCase() : null,
  );
  const attackGroups = groupAttacks(data.items);
  const talkerLinks = [
    { value: "5", label: "Top 5" },
    { value: "10", label: "Top 10" },
    { value: "20", label: "Top 20" },
    { value: "all", label: "All (≤100)" },
  ];

  return (
    <>
      <LiveNetworkCenter initial={liveSnapshot} />

      <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Network events (Suricata)"
          value={String(data.total)}
          note={`${range.label} · matching filters`}
          icon={Network}
          tone="cyan"
        />
        <MetricCard
          label="Critical + high"
          value={String(severityCounts.critical + severityCounts.high)}
          note={`${severityCounts.critical} critical · ${severityCounts.high} high`}
          icon={ShieldAlert}
          tone="red"
        />
        <MetricCard
          label="Unique source IPs"
          value={String(uniqueIps)}
          note="In the latest page of matching events"
          icon={Users}
          tone="amber"
        />
        <MetricCard
          label="Telemetry status"
          value={data.total > 0 ? "Receiving" : "Not Connected"}
          note="Suricata → Wazuh Agent/Manager/Indexer → PostgreSQL"
          icon={Activity}
          tone={data.total > 0 ? "green" : "amber"}
        />
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="network-filters-title">
        <h3 id="network-filters-title" className="text-sm font-semibold text-soc-text">
          Filters
        </h3>
        <form method="get" action="/network" className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
          <div>
            <label htmlFor="net-range" className={labelClass}>Time range</label>
            <select id="net-range" name="range" className={inputClass} defaultValue={range.value}>
              {RANGE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="net-level" className={labelClass}>Minimum severity</label>
            <select id="net-level" name="level" className={inputClass} defaultValue={levelRaw ?? ""}>
              <option value="">All severities</option>
              <option value="12">Critical</option>
              <option value="8">High and above</option>
              <option value="4">Medium and above</option>
            </select>
          </div>
          <div>
            <label htmlFor="net-protocol" className={labelClass}>Protocol</label>
            <select id="net-protocol" name="protocol" className={inputClass} defaultValue={protocol ?? ""}>
              <option value="">All protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
              <option value="HTTP">HTTP</option>
            </select>
          </div>
          <div>
            <label htmlFor="net-source-ip" className={labelClass}>Attacker IP</label>
            <input id="net-source-ip" name="source_ip" className={inputClass} placeholder="192.168.137.191" defaultValue={sourceIp ?? ""} />
          </div>
          <div>
            <label htmlFor="net-size" className={labelClass}>Records per page</label>
            <select id="net-size" name="size" className={inputClass} defaultValue={sizeValue}>
              <option value="25">25 records</option>
              <option value="50">50 records</option>
              <option value="100">100 records</option>
              <option value="all">All records (up to 1,000)</option>
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className={submitClass}>Apply filters</button>
            <Link href="/network" className="btn btn-danger">Clear</Link>
          </div>
        </form>
      </section>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <ChartCard title="Suricata events over time" subtitle={`${range.label} · grouped by protocol`}>
          <NetworkTimeseriesChart data={timeseries ?? []} />
        </ChartCard>
        <ChartCard title="Protocol distribution" subtitle="Suricata events by protocol / service port">
          <CategoryBarChart
            data={(protocols ?? []).map((entry) => ({
              category: `${entry.label} (${entry.pct}%)`,
              count: entry.events,
            }))}
          />
        </ChartCard>
        <ChartCard title="Events by severity" subtitle="Selected range · severity buckets">
          <SeverityDonut counts={severityCounts} />
        </ChartCard>
        <ChartCard title="Protocols in latest page" subtitle="Latest page of matching events">
          <CategoryBarChart data={protocolData} />
        </ChartCard>
      </div>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="talkers-title">
        <div className="flex flex-wrap items-center gap-2 border-b border-soc-line px-4 py-3">
          <h3 id="talkers-title" className="text-sm font-semibold text-soc-text">Top network talkers</h3>
          <span className="text-[11px] text-soc-faint">By observed security events (no per-IP byte accounting in this telemetry)</span>
          <div className="ml-auto flex gap-1.5">
            {talkerLinks.map((link) => (
              <Link
                key={link.value}
                href={hrefWith(params, { talkers: link.value, page: "1" })}
                aria-current={talkersRaw === link.value ? "true" : undefined}
                className={`rounded-full border px-3 py-1 text-[11px] font-medium transition ${
                  talkersRaw === link.value
                    ? "border-soc-accent/40 bg-soc-accent/10 text-soc-text"
                    : "border-soc-line bg-soc-panel text-soc-muted hover:text-soc-text"
                }`}
              >
                {link.label}
              </Link>
            ))}
          </div>
        </div>
        {!talkers || talkers.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">No talkers in this window yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Attacker IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Top destination</th>
                  <th scope="col" className="px-4 py-3 font-medium">Top dest. port</th>
                  <th scope="col" className="px-4 py-3 font-medium">Events</th>
                  <th scope="col" className="px-4 py-3 font-medium">Protocols</th>
                  <th scope="col" className="px-4 py-3 font-medium">Max severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Last observed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {talkers.map((talker: Talker) => (
                  <tr key={talker.source_ip}>
                    <td className="px-4 py-3 font-mono text-[11px] font-medium text-soc-text">{talker.source_ip}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{talker.destination_ip ?? "—"}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{talker.top_destination_port ?? "—"}</td>
                    <td className="px-4 py-3 text-xs font-medium text-soc-text">{talker.events.toLocaleString()}</td>
                    <td className="px-4 py-3 text-xs uppercase text-soc-muted">{talker.protocols.join(", ") || "—"}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={talker.max_severity as never} /></td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{talker.last_seen ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="attack-groups-title">
        <div className="border-b border-soc-line px-4 py-3">
          <h3 id="attack-groups-title" className="text-sm font-semibold text-soc-text">Detected network attacks</h3>
          <p className="mt-0.5 text-[11px] text-soc-faint">Grouped from the latest matching events. “Detected attack” = strong rule evidence; “suspicious” = single indicators to review.</p>
        </div>
        {attackGroups.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">No network attacks in this window yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Attack name</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Attacker IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Destination</th>
                  <th scope="col" className="px-4 py-3 font-medium">Port</th>
                  <th scope="col" className="px-4 py-3 font-medium">Protocol</th>
                  <th scope="col" className="px-4 py-3 font-medium">Engine</th>
                  <th scope="col" className="px-4 py-3 font-medium">Events</th>
                  <th scope="col" className="px-4 py-3 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {attackGroups.map((group) => {
                  const style = ATTACK_CATEGORY_STYLES[group.category as keyof typeof ATTACK_CATEGORY_STYLES];
                  return (
                    <tr key={group.key} className="align-top">
                      <td className="px-4 py-3">
                        <p className="text-xs font-medium text-soc-text">{group.label}</p>
                        {style ? (
                          <span className={`mt-1 inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${style.className}`}>
                            {style.label}
                          </span>
                        ) : null}
                      </td>
                      <td className="px-4 py-3"><SeverityBadge severity={group.maxSeverity as never} /></td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-text">{group.sourceIp}</td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-muted">{group.destinationIp ?? "—"}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{group.destinationPort ?? "—"}</td>
                      <td className="px-4 py-3 text-xs uppercase text-soc-muted">{group.protocol ?? "—"}</td>
                      <td className="px-4 py-3 text-xs text-soc-muted">Suricata</td>
                      <td className="px-4 py-3 text-xs font-medium text-soc-text">{group.count}</td>
                      <td className="max-w-xs px-4 py-3">
                        <span className="block truncate text-[11px] text-soc-muted" title={group.sample}>{group.sample}</span>
                        <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                          {group.firstSeen} → {group.lastSeen}
                        </span>
                        <Link href={`/alerts?source_ip=${encodeURIComponent(group.sourceIp)}`} className="mt-1 inline-block text-[11px] font-medium text-soc-accent hover:text-soc-text">
                          Related alerts →
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="network-events-title">
        <div className="flex flex-wrap items-center gap-3 border-b border-soc-line px-4 py-3">
          <div>
            <h3 id="network-events-title" className="text-sm font-semibold text-soc-text">
              Suricata events
            </h3>
            <p className="mt-0.5 text-[11px] text-soc-faint">
              {data.total === 0
                ? "No matching stored events"
                : `Showing ${(data.page - 1) * pageSize + 1}–${(data.page - 1) * pageSize + data.items.length} of ${data.total} matching records`}
            </p>
          </div>
          <span className="ml-auto">
            <NetworkCsvExportButton hours={range.hours} />
          </span>
        </div>
        {data.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No Suricata events match the current filters. Widen the time range or generate authorized lab traffic, then ingest.
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] text-left text-sm">
                <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <tr>
                    <th scope="col" className="px-4 py-3 font-medium">Timestamp (UTC)</th>
                    <th scope="col" className="px-4 py-3 font-medium">Attacker IP</th>
                    <th scope="col" className="px-4 py-3 font-medium">Destination IP</th>
                    <th scope="col" className="px-4 py-3 font-medium">Protocol</th>
                    <th scope="col" className="px-4 py-3 font-medium">Port</th>
                    <th scope="col" className="px-4 py-3 font-medium">Event type</th>
                    <th scope="col" className="px-4 py-3 font-medium">Attack type</th>
                    <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                    <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-line/70">
                  {data.items.map((item) => {
                    const classification = classifyAlert(item);
                    return (
                      <tr key={item.id} className="align-top transition hover:bg-soc-raised/60">
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                          {formatTimestamp(item.alert_timestamp)}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-text">
                          {item.source_ip ?? "—"}
                          {item.source_port != null ? (
                            <span className="text-soc-faint">:{item.source_port}</span>
                          ) : null}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                          {item.destination_ip ?? "—"}
                          {item.destination_port != null ? (
                            <span className="text-soc-faint">:{item.destination_port}</span>
                          ) : null}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">
                          {item.protocol ?? "—"}
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{item.destination_port ?? "—"}</td>
                        <td className="px-4 py-3 text-xs capitalize text-soc-muted">{item.event_type?.replaceAll("_", " ") ?? "—"}</td>
                        <td className="max-w-xs px-4 py-3">
                          <Link href={`/alerts?alert=${item.id}`} className="text-xs font-medium text-soc-text hover:text-soc-accent">
                            {classification.label}
                          </Link>
                          <p className="mt-0.5 truncate text-[11px] text-soc-muted" title={item.rule_description}>
                            {item.rule_description}
                          </p>
                          <p className="mt-0.5 font-mono text-[9px] text-soc-faint">
                            rule {item.rule_id} · {item.agent_name ?? "unknown agent"}
                          </p>
                        </td>
                        <td className="px-4 py-3">
                          <SeverityBadge severity={item.severity} />
                        </td>
                        <td className="px-4 py-3">
                          <Link
                            href={`/alerts?alert=${item.id}`}
                            className="text-[11px] font-medium text-soc-accent hover:text-soc-text"
                          >
                            Inspect →
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-soc-line px-4 py-3 text-xs text-soc-muted">
              <span>
                Page {data.page} of {Math.max(data.pages, 1)}
              </span>
              <div className="flex gap-2">
                {data.page > 1 ? (
                  <Link href={hrefWith(params, { page: String(data.page - 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">
                    Previous
                  </Link>
                ) : (
                  <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
                )}
                {data.page < data.pages ? (
                  <Link href={hrefWith(params, { page: String(data.page + 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">
                    Next
                  </Link>
                ) : (
                  <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
                )}
              </div>
            </div>
            {pageSize >= 1000 && data.total > 1000 ? (
              <p className="border-t border-soc-line px-4 py-2.5 text-[11px] leading-5 text-soc-faint">
                Showing the first 1,000 of {data.total} matching records. Narrow filters or export CSV for the full set.
              </p>
            ) : null}
          </>
        )}
      </section>

      {wazuhData && wazuhData.items.length > 0 ? (
        <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="wazuh-network-title">
          <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
            <h3 id="wazuh-network-title" className="text-sm font-semibold text-soc-text">Wazuh network events</h3>
            <span className="rounded-full border border-blue-400/30 bg-blue-500/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-blue-600">Wazuh</span>
            <Link href="/alerts?source_type=wazuh" className="ml-auto text-[11px] font-medium text-soc-accent hover:text-soc-text">
              Open in Alerts →
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-3 font-medium">Agent</th>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Attacker IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {wazuhData.items.map((item) => (
                  <tr key={item.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(item.alert_timestamp)}</td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{item.agent_name ?? "—"}</td>
                    <td className="max-w-xs px-4 py-3">
                      <span className="block truncate text-xs text-soc-muted" title={item.rule_description}>{item.rule_description}</span>
                      <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">rule {item.rule_id} · level {item.rule_level}</span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{item.source_ip ?? "—"}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={item.severity} /></td>
                    <td className="px-4 py-3">
                      <Link href={`/alerts?alert=${item.id}`} className="text-[11px] font-medium text-soc-accent hover:text-soc-text">
                        Inspect →
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </>
  );
}

export default async function NetworkPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("alerts:read");
  const params = await searchParams;

  return (
    <>
      <PageHeader
        eyebrow="Network security"
        title="Network Monitoring"
        description="Live traffic, connections and Suricata detections from the Ubuntu sensor."
        badge="Suricata → Wazuh → SOC"
      />
      <Suspense fallback={<TableSkeleton rows={8} />}>
        <NetworkDashboard params={params} />
      </Suspense>
    </>
  );
}
