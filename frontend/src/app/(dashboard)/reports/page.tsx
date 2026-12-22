import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import {
  BellRing,
  CircleDashed,
  FileBarChart2,
  Flame,
  ShieldAlert,
  Zap,
} from "lucide-react";

import { SeverityBadge, StatusBadge } from "@/components/badges";
import {
  AlertsTrendChart,
  CategoryBarChart,
  IncidentTrendChart,
  ResponseActivityChart,
  SeverityDonut,
} from "@/components/charts";
import { ChartCard } from "@/components/chart-card";
import { PageHeader } from "@/components/page-header";
import { ReportGeneratePanel, type ReportExportBase } from "@/components/report-export";
import { StatCard } from "@/components/stat-card";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { listStoredAlerts } from "@/services/alerts";
import { getReportsOverview, listReportHistory } from "@/services/reports";

export const metadata: Metadata = {
  title: "Reports",
};

type SearchParams = Record<string, string | string[] | undefined>;

const RANGES = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 168, label: "Last 7 days" },
  { hours: 720, label: "Last 30 days" },
  { hours: 2160, label: "Last 90 days" },
{ hours: 8760, label: "All time" },
] as const;

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";



function toIsoParam(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function severityLevelRange(severity: string | undefined): [number, number] | null {
  switch (severity) {
    case "critical":
      return [12, 15];
    case "high":
      return [8, 11];
    case "medium":
      return [4, 7];
    case "low":
      return [1, 3];
    case "informational":
      return [0, 0];
    default:
      return null;
  }
}

async function ReportsDashboard({
  exportBase,
}: {
  exportBase: ReportExportBase & { startIso?: string; endIso?: string };
}) {
  const { startIso, endIso, severity, category } = exportBase;
  const range = severityLevelRange(severity);
  const [overview, history, recentAlerts] = await Promise.all([
    getReportsOverview({
      range_hours: exportBase.range_hours,
      start_time: startIso,
      end_time: endIso,
      severity,
      category,
    }),
    listReportHistory({ page: 1, page_size: 10 }),
    listStoredAlerts({
      start_time: startIso,
      end_time: endIso,
      rule_level_min: range ? range[0] : undefined,
      rule_level_max: range ? range[1] : undefined,
      category,
      page: 1,
      page_size: 8,
      sort_by: "alert_timestamp",
      sort_order: "desc",
    }),
  ]);

  if (!overview) {
    return (
      <ErrorState
        title="Report data is unavailable"
        message="The control-plane API could not be reached, or the selected period/filter combination is invalid (supported periods run from 24 hours to all time). Reports are generated only from real PostgreSQL data via FastAPI."
      />
    );
  }

  const denominator = overview.responses_succeeded + overview.responses_failed;
  const successRate =
    denominator > 0 ? `${Math.round((overview.responses_succeeded / denominator) * 100)}%` : "—";
  const severityCounts = {
    critical: overview.severity_counts.critical ?? 0,
    high: overview.severity_counts.high ?? 0,
    medium: overview.severity_counts.medium ?? 0,
    low: overview.severity_counts.low ?? 0,
    informational: overview.severity_counts.informational ?? 0,
  };

  return (
    <>
      <p className="mb-5 font-mono text-[10px] uppercase tracking-[0.12em] text-soc-faint">
        Reporting period: {formatTimestamp(overview.period_start)} → {formatTimestamp(overview.period_end)} UTC
        {overview.severity_filter ? ` · severity ${overview.severity_filter}` : ""}
        {overview.category_filter ? ` · category ${overview.category_filter}` : ""}
      </p>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Total security alerts" value={String(overview.alerts_total)} note={`Previous period: ${overview.alerts_previous_total}`} icon={BellRing} gradient="from-blue-500 to-violet-500"
          trend={overview.alerts_trend_pct === null ? null : {
            value: `${Math.abs(overview.alerts_trend_pct)}%`,
            direction: overview.alerts_trend_pct > 0 ? "up" : overview.alerts_trend_pct < 0 ? "down" : "flat",
            label: "vs previous period",
          }} />
        <StatCard label="Critical alerts" value={String(severityCounts.critical)} note={`High ${severityCounts.high}`} icon={ShieldAlert} gradient="from-red-500 to-orange-400" />
        <StatCard label="High severity alerts" value={String(severityCounts.high)} note={`Medium ${severityCounts.medium} · Low ${severityCounts.low} · Informational ${severityCounts.informational}`} icon={ShieldAlert} gradient="from-orange-500 to-amber-400" />
        <StatCard label="Total incidents" value={String(overview.incidents_total)} note="Created in selected period" icon={ShieldAlert} gradient="from-cyan-500 to-blue-500" />
        <StatCard label="Active incidents" value={String(overview.incidents_active)} note="New, open, investigating or contained" icon={ShieldAlert} gradient="from-violet-500 to-fuchsia-400" />
        <StatCard label="Resolved incidents" value={String(overview.incidents_resolved)} note={`False positive: ${overview.incidents_false_positive}`} icon={ShieldAlert} gradient="from-emerald-500 to-teal-300" />
        <StatCard label="False positive incidents" value={String(overview.incidents_false_positive)} note="Closed as not a real incident" icon={CircleDashed} gradient="from-slate-500 to-slate-400" />
        <StatCard label="Automated response actions" value={String(overview.responses_total)} note="Block/unblock executions in period" icon={Zap} gradient="from-blue-500 to-cyan-400" />
        <StatCard label="Successful response actions" value={String(overview.responses_succeeded)} note={`Success rate of executed: ${successRate}`} icon={Zap} gradient="from-emerald-500 to-teal-300" />
        <StatCard label="Failed response actions" value={String(overview.responses_failed)} note={`Simulated: ${overview.responses_simulated} · Pending: ${overview.responses_pending}`} icon={CircleDashed} gradient="from-red-500 to-rose-400" />
        <StatCard label="Project-managed firewall blocks" value={String(overview.blocked_ips_active)} note={`Created in period: ${overview.firewall_blocks_created} · Expired: ${overview.firewall_expired}`} icon={Flame} gradient="from-orange-500 to-amber-400" />
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="report-generate-title">
        <h3 id="report-generate-title" className="text-sm font-semibold text-soc-text">Generate report</h3>
        <p className="mt-1 text-[11px] leading-5 text-soc-faint">
          Backend-generated from the same filters above. CSV is capped at 1,000 rows (narrow the
          period for complete data); PDFs include KPI tables, findings and limitations. Every
          generation is audit-logged.
        </p>
        <div className="mt-3">
          <ReportGeneratePanel
            base={{
              range_hours: exportBase.range_hours,
              start_time: startIso,
              end_time: endIso,
              severity,
              category,
            }}
          />
        </div>
      </section>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,0.9fr)]">
        <ChartCard title="Alerts over time" subtitle={`${overview.range_hours <= 48 ? "Hourly" : "Daily"} buckets · severity-stacked`}>
          <AlertsTrendChart data={overview.timeseries} />
        </ChartCard>
        <ChartCard title="Severity distribution" subtitle="Category filter applied">
          <SeverityDonut counts={severityCounts} />
        </ChartCard>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <ChartCard title="Incident trends" subtitle="Incidents created per bucket by status">
          <IncidentTrendChart data={overview.incident_trends} />
        </ChartCard>
        <ChartCard title="Attack categories" subtitle="Classified from stored alert fields">
          <CategoryBarChart data={overview.categories} />
        </ChartCard>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <ChartCard title="Automated response activity" subtitle="Executed vs simulated vs pending vs failed">
          <ResponseActivityChart data={overview.response_activity} />
        </ChartCard>
        <section className="soc-panel p-4" aria-labelledby="firewall-activity-title">
          <h3 id="firewall-activity-title" className="text-sm font-semibold text-soc-text">Firewall activity</h3>
          <dl className="mt-4 space-y-2.5">
            {[
              ["Active project-managed blocks", overview.blocked_ips_active],
              ["Blocks created in period", overview.firewall_blocks_created],
              ["Unblocks in period", overview.firewall_unblocks],
              ["Expired blocks in period", overview.firewall_expired],
              ["Failed firewall operations", overview.firewall_failed],
            ].map(([label, value]) => (
              <div key={label} className="flex items-center justify-between rounded-lg border border-soc-line/80 bg-soc-raised px-3 py-2.5">
                <dt className="text-xs text-soc-muted">{label}</dt>
                <dd className="font-mono text-sm font-semibold text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-[11px] leading-5 text-soc-faint">
            Only project-managed rules (helper comment marker) are counted — pre-existing UFW
            allow rules are excluded.
          </p>
        </section>
      </div>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="report-history-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <FileBarChart2 className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="report-history-title" className="text-sm font-semibold text-soc-text">Report history</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            From audit log · on-demand generation
          </span>
        </div>
        {!history || history.items.length === 0 ? (
          <EmptyState
            title="No reports generated yet"
            message="Exports you generate above will be recorded here with their period and format."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Report</th>
                  <th scope="col" className="px-4 py-3 font-medium">Format</th>
                  <th scope="col" className="px-4 py-3 font-medium">Generated by</th>
                  <th scope="col" className="px-4 py-3 font-medium">Period</th>
                  <th scope="col" className="px-4 py-3 font-medium">Generated</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {history.items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="px-4 py-3 text-xs font-medium text-soc-text">{entry.report_name}</td>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{entry.export_format}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-soc-muted">{entry.generated_by_username ?? "System"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                      {formatTimestamp(entry.period_start)} → {formatTimestamp(entry.period_end)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(entry.generated_at)}</td>
                    <td className="px-4 py-3"><StatusBadge status="resolved" label="generated" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="report-alerts-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <BellRing className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="report-alerts-title" className="text-sm font-semibold text-soc-text">Alert detail preview</h3>
          <Link href="/alerts" className="ml-auto text-[11px] text-soc-accent hover:text-soc-text">Open alerts →</Link>
        </div>
        {!recentAlerts || recentAlerts.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">No alerts match the selected filters.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Description</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Agent</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {recentAlerts.items.map((alert) => (
                  <tr key={alert.id}>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(alert.alert_timestamp)}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={alert.severity} /></td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{alert.rule_id}</td>
                    <td className="px-4 py-3">
                      <Link href={`/alerts?alert=${alert.id}`} className="text-xs font-medium text-soc-text hover:text-soc-accent">
                        {alert.rule_description}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{alert.source_ip ?? "—"}</td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{alert.agent_name ?? "—"}</td>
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

export default async function ReportsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("reports:read");
  const params = await searchParams;
  const rawRange = typeof params.range === "string" ? Number.parseInt(params.range, 10) : 168;
  const rangeHours = [24, 168, 720, 2160, 8760].includes(rawRange) ? rawRange : 168;
  const customStart = toIsoParam(singleSearchParam(params, "start_time"));
  const customEnd = toIsoParam(singleSearchParam(params, "end_time"));
  const isCustom = Boolean(customStart && customEnd);
  const severity = singleSearchParam(params, "severity");
  const category = singleSearchParam(params, "category");

  const exportBase: ReportExportBase & { startIso?: string; endIso?: string } = isCustom
    ? { start_time: customStart, end_time: customEnd, startIso: customStart, endIso: customEnd, severity, category }
    : { range_hours: rangeHours, startIso: customStart, endIso: customEnd, severity, category };

  return (
    <>
      <PageHeader
        eyebrow="Governance"
        title="SOC Reports & Security Analytics"
        description="Reports and exports built from real security data."
        badge="Analytics"
        action={
          <div className="flex flex-wrap gap-2" aria-label="Time range">
            {RANGES.map((range) => (
              <Link
                key={range.hours}
                href={`/reports?range=${range.hours}${severity ? `&severity=${severity}` : ""}${category ? `&category=${encodeURIComponent(category)}` : ""}`}
                aria-current={!isCustom && range.hours === rangeHours ? "true" : undefined}
                className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition ${
                  !isCustom && range.hours === rangeHours
                    ? "border-soc-accent/40 bg-gradient-to-r from-blue-500/20 to-violet-500/20 text-soc-text"
                    : "border-soc-line bg-soc-panel text-soc-muted hover:border-soc-line-strong hover:text-soc-text"
                }`}
              >
                {range.label}
              </Link>
            ))}
          </div>
        }
      />

      <section className="soc-panel mb-5 p-4" aria-labelledby="report-filters-title">
        <h3 id="report-filters-title" className="text-sm font-semibold text-soc-text">Filters</h3>
        <form method="get" action="/reports" className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="severity" className={labelClass}>Severity</label>
            <select id="severity" name="severity" defaultValue={severity ?? ""} className={inputClass}>
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>
          <div>
            <label htmlFor="category" className={labelClass}>Attack category</label>
            <select id="category" name="category" defaultValue={category ?? ""} className={inputClass}>
              <option value="">All categories</option>
              <option value="suricata">Suricata</option>
              <option value="nginx">Nginx / Web</option>
              <option value="authentication">Authentication</option>
              <option value="brute">Brute force</option>
              <option value="scan">Port scanning</option>
              <option value="malware">Malware</option>
            </select>
          </div>
          <div>
            <label htmlFor="start_time" className={labelClass}>Custom from (UTC)</label>
            <input id="start_time" name="start_time" type="datetime-local" defaultValue={singleSearchParam(params, "start_time") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="end_time" className={labelClass}>Custom to (UTC)</label>
            <input id="end_time" name="end_time" type="datetime-local" defaultValue={singleSearchParam(params, "end_time") ?? ""} className={inputClass} />
          </div>
          <p className="text-[11px] leading-5 text-soc-faint sm:col-span-2 xl:col-span-4">
            Set both custom dates to override the preset range (max 90 days). Preset pills above
            clear the custom range.
          </p>
          <div className="flex items-end gap-2">
            <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/15">
              Apply filters
            </button>
          </div>
        </form>
      </section>

      <Suspense fallback={<TableSkeleton rows={8} />}>
        <ReportsDashboard exportBase={exportBase} />
      </Suspense>
    </>
  );
}
