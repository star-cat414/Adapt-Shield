import { formatTimestamp } from "@/lib/format";
import { RANGE_OPTIONS, singleSearchParam, topCounts } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Activity, AppWindow, FileWarning, Users } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import { CategoryBarChart } from "@/components/charts";
import { ChartCard } from "@/components/chart-card";
import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { isoHoursAgo } from "@/lib/time-range";
import { listStoredAlerts } from "@/services/alerts";

export const metadata: Metadata = {
  title: "Web Security",
};

type SearchParams = Record<string, string | string[] | undefined>;


const inputClass =
  "rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass = "btn btn-primary";




function statusClass(code: number | null): string {
  if (code == null) return "—";
  if (code >= 500) return "5xx";
  if (code >= 400) return "4xx";
  if (code >= 300) return "3xx";
  if (code >= 200) return "2xx";
  return "1xx";
}

async function WebSecurityDashboard({ params }: { params: SearchParams }) {
  const rangeKey = singleSearchParam(params, "range") ?? "7d";
  const range =
    RANGE_OPTIONS.find((option) => option.value === rangeKey) ?? RANGE_OPTIONS[2];
  const sourceIp = singleSearchParam(params, "source_ip");
  const levelRaw = singleSearchParam(params, "level");
  const ruleLevelMin =
    levelRaw && ["12", "8", "4"].includes(levelRaw)
      ? Number.parseInt(levelRaw, 10)
      : undefined;
  const startTime = isoHoursAgo(range.hours);

  const data = await listStoredAlerts({
    source_type: "nginx",
    start_time: startTime,
    source_ip: sourceIp,
    rule_level_min: ruleLevelMin,
    page: 1,
    page_size: 100,
    sort_by: "alert_timestamp",
    sort_order: "desc",
  });

  if (!data) {
    return (
      <ErrorState
        title="Web security events are unavailable"
        message="Stored Nginx-sourced alerts could not be loaded from the control plane. Nginx runs on the Ubuntu lab host; its access and error logs are collected by the Wazuh agent."
      />
    );
  }

  const uniqueIps = new Set(data.items.map((item) => item.source_ip).filter(Boolean)).size;
  const count4xx = data.items.filter(
    (item) => item.http_status_code != null && item.http_status_code >= 400 && item.http_status_code < 500,
  ).length;
  const count5xx = data.items.filter(
    (item) => item.http_status_code != null && item.http_status_code >= 500,
  ).length;
  const methodData = topCounts(data.items, (item) =>
    item.http_method ? item.http_method.toUpperCase() : null,
  );
  const statusClassData = topCounts(data.items, (item) => statusClass(item.http_status_code));
  const topUrls = topCounts(data.items, (item) => item.request_path, 6);
  const topIps = topCounts(data.items, (item) => item.source_ip, 6);

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Web attack events (Nginx)"
          value={String(data.total)}
          note={`${range.label} · matching filters`}
          icon={AppWindow}
          tone="cyan"
        />
        <MetricCard
          label="Unique attacker IPs"
          value={String(uniqueIps)}
          note="In the latest 100 matching events"
          icon={Users}
          tone="amber"
        />
        <MetricCard
          label="4xx / 5xx responses"
          value={`${count4xx} / ${count5xx}`}
          note="In the latest 100 matching events"
          icon={FileWarning}
          tone="red"
        />
        <MetricCard
          label="Telemetry status"
          value={data.total > 0 ? "Receiving" : "Not Connected"}
          note="Nginx logs → Wazuh Agent → Manager/Indexer → PostgreSQL"
          icon={Activity}
          tone={data.total > 0 ? "green" : "amber"}
        />
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="web-filters-title">
        <h3 id="web-filters-title" className="text-sm font-semibold text-soc-text">
          Filters
        </h3>
        <form method="get" action="/web-security" className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="web-range" className={labelClass}>Time range</label>
            <select id="web-range" name="range" className={inputClass} defaultValue={range.value}>
              {RANGE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="web-level" className={labelClass}>Minimum severity</label>
            <select id="web-level" name="level" className={inputClass} defaultValue={levelRaw ?? ""}>
              <option value="">All severities</option>
              <option value="12">Critical</option>
              <option value="8">High and above</option>
              <option value="4">Medium and above</option>
            </select>
          </div>
          <div>
            <label htmlFor="web-source-ip" className={labelClass}>Attacker IP</label>
            <input id="web-source-ip" name="source_ip" className={inputClass} placeholder="192.168.1.22" defaultValue={sourceIp ?? ""} />
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className={submitClass}>Apply filters</button>
            <Link href="/web-security" className="btn btn-danger">Clear</Link>
          </div>
        </form>
      </section>

      {data.total === 0 ? (
        <section className="soc-panel mt-5 p-6 text-center" role="status">
          <AppWindow className="mx-auto size-8 text-soc-faint" aria-hidden="true" />
          <h3 className="mt-3 text-sm font-semibold text-soc-text">No Nginx telemetry in this window</h3>
          <p className="mx-auto mt-1 max-w-xl text-xs leading-5 text-soc-muted">
            No alerts classified with source <span className="font-mono text-soc-text">nginx</span> are stored for
            the selected filters, so this page shows <span className="font-medium text-soc-text">Not Connected</span> instead of fabricated
            web statistics. Confirm the Wazuh agent is collecting Nginx access/error logs on Ubuntu, generate authorized
            lab HTTP traffic, then ingest alerts.
          </p>
        </section>
      ) : (
        <>
          <div className="mt-5 grid gap-5 xl:grid-cols-2">
            <ChartCard title="HTTP methods" subtitle="Latest 100 matching events (GET / POST / PUT / DELETE …)">
              <CategoryBarChart data={methodData} />
            </ChartCard>
            <ChartCard title="HTTP status classes" subtitle="2xx / 3xx / 4xx / 5xx in latest 100 matching events">
              <CategoryBarChart data={statusClassData} />
            </ChartCard>
          </div>

          <div className="mt-5 grid gap-5 xl:grid-cols-2">
            <section className="soc-panel p-4" aria-labelledby="web-top-urls-title">
              <h3 id="web-top-urls-title" className="text-sm font-semibold text-soc-text">Top targeted URLs</h3>
              <ul className="mt-3 space-y-2">
                {topUrls.map((entry) => (
                  <li key={entry.category} className="flex items-center gap-3 text-xs">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-soc-text" title={entry.category}>
                      {entry.category}
                    </span>
                    <span className="font-mono text-soc-muted">{entry.count}</span>
                  </li>
                ))}
                {topUrls.length === 0 ? <li className="text-xs text-soc-faint">No request paths were parsed.</li> : null}
              </ul>
            </section>
            <section className="soc-panel p-4" aria-labelledby="web-top-ips-title">
              <h3 id="web-top-ips-title" className="text-sm font-semibold text-soc-text">Top attacker IPs</h3>
              <ul className="mt-3 space-y-2">
                {topIps.map((entry) => (
                  <li key={entry.category} className="flex items-center gap-3 text-xs">
                    <Link
                      href={`/ip-investigation?ip=${encodeURIComponent(entry.category)}`}
                      className="min-w-0 flex-1 truncate font-mono text-[11px] text-soc-accent hover:text-soc-text"
                    >
                      {entry.category}
                    </Link>
                    <span className="font-mono text-soc-muted">{entry.count}</span>
                  </li>
                ))}
                {topIps.length === 0 ? <li className="text-xs text-soc-faint">No source IPs were parsed.</li> : null}
              </ul>
            </section>
          </div>

          <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="web-events-title">
            <div className="border-b border-soc-line px-4 py-3">
              <h3 id="web-events-title" className="text-sm font-semibold text-soc-text">
                Suspicious request history
              </h3>
              <p className="mt-0.5 text-[11px] text-soc-faint">
                Newest first · {data.total} matching stored events
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[940px] text-left text-sm">
                <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <tr>
                    <th scope="col" className="px-4 py-3 font-medium">Timestamp (UTC)</th>
                    <th scope="col" className="px-4 py-3 font-medium">Attacker IP</th>
                    <th scope="col" className="px-4 py-3 font-medium">Method</th>
                    <th scope="col" className="px-4 py-3 font-medium">Requested URL</th>
                    <th scope="col" className="px-4 py-3 font-medium">Attack type</th>
                    <th scope="col" className="px-4 py-3 font-medium">Status</th>
                    <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-line/70">
                  {data.items.map((item) => (
                    <tr key={item.id} className="align-top transition hover:bg-soc-raised/60">
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                        {formatTimestamp(item.alert_timestamp)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-text">
                        {item.source_ip ?? "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">
                        {item.http_method ?? "—"}
                      </td>
                      <td className="max-w-sm px-4 py-3">
                        <Link
                          href={`/alerts?alert=${item.id}`}
                          className="block truncate font-mono text-[11px] text-soc-accent hover:text-soc-text"
                          title={item.request_path ?? item.rule_description}
                        >
                          {item.request_path ?? "—"}
                        </Link>
                      </td>
                      <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">
                        <span className="block truncate" title={item.rule_description}>
                          {item.alert_category ?? item.rule_description}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                        {item.http_status_code ?? "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <SeverityBadge severity={item.severity} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </>
  );
}

export default async function WebSecurityPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("alerts:read");
  const params = await searchParams;

  return (
    <>
      <PageHeader
        eyebrow="Web security"
        title="Web Security"
        description="Web attacks — SQL injection, XSS, brute force, and more."
        badge="Nginx → Wazuh → SOC"
      />
      <Suspense fallback={<TableSkeleton rows={8} />}>
        <WebSecurityDashboard params={params} />
      </Suspense>
    </>
  );
}
