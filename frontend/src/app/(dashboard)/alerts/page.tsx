import { formatTimestamp, formatTimestampLong } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Radar, X } from "lucide-react";

import { AlertDetailActions } from "@/components/alert-detail-actions";
import { AlertIngestButton } from "@/components/alert-ingest-button";
import { AlertSearchInput } from "@/components/alert-search-input";
import { SeverityBadge } from "@/components/badges";
import { GenerateRuleButton } from "@/components/generate-rule-button";
import { requirePermission } from "@/lib/auth";
import {
  getStoredAlert,
  listStoredAlerts,
  type StoredAlertQuery,
} from "@/services/alerts";
import { getIpInvestigation } from "@/services/investigation";
import {
  ATTACK_TYPE_OPTIONS,
  classifyAlert,
  ruleIdsForAttackType,
} from "@/lib/attack-taxonomy";
import type { StoredAlertDetail, StoredAlertSummary, WazuhSeverity } from "@/types";

export const metadata: Metadata = {
  title: "Alerts",
};

type SearchParams = Record<string, string | string[] | undefined>;

function parsePageSize(value: string | undefined): number {
  if (value === "all") return 1000;
  const parsed = Number.parseInt(value ?? "25", 10);
  return parsed === 50 || parsed === 100 ? parsed : 25;
}

function toIsoParam(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function severityRange(severity: string | undefined): [number, number] | null {
  switch (severity) {
    case "critical":
      return [12, 15];
    case "high":
      return [8, 11];
    case "medium":
      return [4, 7];
    case "low":
      return [0, 3];
    default:
      return null;
  }
}

function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

const QUERY_KEYS = [
  "severity",
  "start_time",
  "end_time",
  "from_utc",
  "to_utc",
  "source_ip",
  "destination_ip",
  "agent_name",
  "protocol",
  "status",
  "source_type",
  "category",
  "q",
  "attack_type",
  "size",
  "sort_by",
  "sort_order",
  "alert",
  "page",
] as const;

function hrefWith(
  params: SearchParams,
  overrides: Record<string, string | undefined>,
): string {
  const search = new URLSearchParams();
  for (const key of QUERY_KEYS) {
    const value = singleSearchParam(params, key);
    if (value) search.set(key, value);
  }
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) search.delete(key);
    else search.set(key, value);
  }
  search.delete("page");
  if (overrides.page) search.set("page", overrides.page);
  const serialized = search.toString();
  return serialized ? `/alerts?${serialized}` : "/alerts";
}

/** Normalize placeholder IPs ("-", "", 0.0.0.0) to N/A in source/target cells. */
function endpoint(value: string | null, port: number | null): string {
  const ip = value?.trim();
  if (!ip || ip === "-" || ip === "0.0.0.0") return "N/A";
  return port ? `${ip}:${port}` : ip;
}

function sourceLabel(alert: StoredAlertSummary): string {
  switch ((alert.source_type ?? "").toLowerCase()) {
    case "suricata":
      return "Network · Suricata";
    case "nginx":
      return "Web · Nginx";
    case "wazuh":
      return "Host · Wazuh";
    default:
      return alert.source_type ?? alert.decoder_name ?? alert.agent_name ?? "—";
  }
}

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

const SOURCE_CHIPS = [
  { value: "", label: "All" },
  { value: "suricata", label: "Network (Suricata)" },
  { value: "nginx", label: "Web (Nginx)" },
  { value: "wazuh", label: "Host (Wazuh)" },
] as const;

async function AlertDrawer({
  detail,
  closeHref,
}: {
  detail: StoredAlertDetail;
  closeHref: string;
}) {
  const classification = classifyAlert(detail);
  const investigation = detail.source_ip
    ? await getIpInvestigation(detail.source_ip).catch(() => null)
    : null;
  const mitigation = !detail.source_ip
    ? "No source IP on this alert"
    : investigation?.firewall_blocked
      ? "Blocked at the firewall"
      : investigation?.is_protected
        ? "Protected address — blocks are refused"
        : "Detected — not currently blocked";
  const timeline = investigation ? [...investigation.recent_alerts].reverse() : [];
  const fields: Array<[string, string]> = [
    ["Timestamp (UTC)", formatTimestampLong(detail.alert_timestamp)],
    ["Severity", `${detail.severity} · level ${detail.rule_level}`],
    ["Rule ID", detail.rule_id],
    ["Status", detail.status],
    ["Source", sourceLabel(detail)],
    ["Decoder", detail.decoder_name ?? "—"],
    ["Manager", detail.manager_name ?? "—"],
    ["Agent", detail.agent_name ?? "—"],
    ["Source", endpoint(detail.source_ip, detail.source_port)],
    ["Destination", endpoint(detail.destination_ip, detail.destination_port)],
    ["Protocol", detail.protocol ?? "—"],
    ["Rule groups", detail.rule_groups.join(", ") || "—"],
    ["Wazuh alert ID", detail.wazuh_alert_id ?? "—"],
    ["Mitigation status", mitigation],
  ];
  if (detail.http_method || detail.http_status_code || detail.request_path) {
    fields.push(
      ["HTTP method", detail.http_method ?? "—"],
      ["HTTP status", detail.http_status_code ? String(detail.http_status_code) : "—"],
      ["Request path", detail.request_path ?? "—"],
    );
  }

  return (
    <>
      <Link
        href={closeHref}
        aria-label="Close alert detail"
        className="fixed inset-0 z-40 bg-black/60"
      />
      <aside
        className="fixed inset-y-0 right-0 z-50 flex w-full max-w-xl flex-col overflow-y-auto border-l border-soc-line bg-soc-panel shadow-2xl"
        aria-labelledby="alert-detail-title"
      >
        <div className="sticky top-0 flex items-center gap-2 border-b border-soc-line bg-soc-panel px-4 py-3">
          <Radar className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="alert-detail-title" className="text-sm font-semibold text-soc-text">
            Alert detail
          </h3>
          <Link
            href={closeHref}
            aria-label="Close alert detail"
            className="ml-auto rounded-md border border-soc-line p-1.5 text-soc-muted transition hover:text-soc-text"
          >
            <X className="size-4" aria-hidden="true" />
          </Link>
        </div>
        <div className="px-4 py-4">
          <p className="text-sm font-medium text-soc-text">{detail.rule_description}</p>
          <div className="mt-3 rounded-lg border border-soc-line bg-soc-raised/60 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-xs font-semibold text-soc-text">{classification.label}</p>
              <SeverityBadge severity={detail.severity} />
            </div>
            <p className="mt-1.5 text-xs leading-5 text-soc-muted">{classification.explanation}</p>
          </div>

          <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  {label}
                </dt>
                <dd className="mt-1 break-words font-mono text-xs text-soc-text">{value}</dd>
              </div>
            ))}
          </dl>

          <AlertDetailActions
            alertId={detail.id}
            sourceIp={detail.source_ip}
            status={detail.status}
            ruleId={detail.rule_id}
          />

          <div className="mt-6 border-t border-soc-line pt-4">
            <p className="text-xs font-semibold text-soc-text">AI detection rule</p>
            <p className="mb-3 mt-1 text-[11px] leading-5 text-soc-muted">
              Runs pattern discovery over stored alerts. Any generated rule lands in
              Rule Approvals &gt; Pending — it is never deployed without your approval.
            </p>
            <GenerateRuleButton />
          </div>

          {investigation ? (
            <div className="mt-6 border-t border-soc-line pt-4">
              <p className="text-xs font-semibold text-soc-text">
                Related activity — {detail.source_ip}
              </p>
              <p className="mt-1 font-mono text-[10px] text-soc-faint">
                {investigation.alert_count.toLocaleString()} alerts · first seen{" "}
                {formatTimestamp(investigation.first_seen)} · last seen{" "}
                {formatTimestamp(investigation.last_seen)}
              </p>
              {timeline.length === 0 ? (
                <p className="mt-3 text-xs text-soc-faint">No related stored alerts.</p>
              ) : (
                <ol className="mt-3 space-y-0 border-l border-soc-line pl-4">
                  {timeline.map((entry) => (
                    <li key={entry.id} className="relative pb-3 last:pb-0">
                      <span
                        className="absolute -left-[21px] top-1 size-2 rounded-full border border-soc-panel bg-soc-accent"
                        aria-hidden="true"
                      />
                      <p className="text-xs font-medium text-soc-text">
                        {classifyAlert(entry).label}
                      </p>
                      <p className="font-mono text-[10px] text-soc-faint">
                        {formatTimestamp(entry.alert_timestamp, { second: true })} ·{" "}
                        {entry.severity} · {entry.rule_description}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
              <Link
                href={`/entities?ip=${encodeURIComponent(detail.source_ip ?? "")}`}
                className="mt-2 inline-block text-[11px] font-medium text-soc-accent hover:text-soc-text"
              >
                Open in Entities →
              </Link>
            </div>
          ) : null}

          <p className="mt-6 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            Raw JSON event
          </p>
          <pre className="soc-code mt-2 max-h-96 overflow-auto rounded-lg p-3 font-mono text-[10px] leading-5">
            {JSON.stringify(detail.raw_alert, null, 2)}
          </pre>
        </div>
      </aside>
    </>
  );
}

async function AlertsDashboard({ params }: { params: SearchParams }) {
  const severity = singleSearchParam(params, "severity");
  const range = severityRange(severity);
  const page = parsePage(singleSearchParam(params, "page"));
  const detailId = singleSearchParam(params, "alert");
  const searchText = singleSearchParam(params, "q");
  const attackType = singleSearchParam(params, "attack_type");
  const sourceType = singleSearchParam(params, "source_type") ?? "";
  const pageSize = parsePageSize(singleSearchParam(params, "size"));
  const sortByRaw = singleSearchParam(params, "sort_by");
  const sortBy = sortByRaw === "rule_level" ? "rule_level" : "alert_timestamp";
  const sortOrder = singleSearchParam(params, "sort_order") === "asc" ? "asc" : "desc";
  const sizeValue = pageSize >= 1000 ? "all" : String(pageSize);

  // No implicit FROM window: an unfiltered view means all stored alerts.
  // Accept both start_time/end_time and the from_utc/to_utc aliases.
  const startRaw =
    singleSearchParam(params, "start_time") ?? singleSearchParam(params, "from_utc");
  const endRaw =
    singleSearchParam(params, "end_time") ?? singleSearchParam(params, "to_utc");
  const query: StoredAlertQuery = {
    start_time: toIsoParam(startRaw),
    end_time: toIsoParam(endRaw),
    rule_level_min: range ? range[0] : undefined,
    rule_level_max: range ? range[1] : undefined,
    source_ip: singleSearchParam(params, "source_ip"),
    destination_ip: singleSearchParam(params, "destination_ip"),
    agent_name: singleSearchParam(params, "agent_name"),
    protocol: singleSearchParam(params, "protocol"),
    status: singleSearchParam(params, "status"),
    source_type: sourceType || undefined,
    category: singleSearchParam(params, "category"),
    search: searchText,
    rule_ids: ruleIdsForAttackType(attackType),
    page,
    page_size: pageSize,
    sort_by: sortBy,
    sort_order: sortOrder,
  };

  const [alerts, detail] = await Promise.all([
    listStoredAlerts(query),
    detailId ? getStoredAlert(detailId) : Promise.resolve(null),
  ]);

  if (!alerts) {
    return (
      <section className="soc-panel p-6" role="alert">
        <h2 className="text-sm font-semibold text-soc-text">Stored alerts are unavailable</h2>
        <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
          The control-plane API could not be reached, or the stored-alert query failed.
        </p>
      </section>
    );
  }

  const hasActiveFilters = QUERY_KEYS.some(
    (key) => key !== "page" && key !== "alert" && singleSearchParam(params, key),
  );

  return (
    <>
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by source">
          {SOURCE_CHIPS.map((chip) => {
            const active = sourceType === chip.value;
            return (
              <Link
                key={chip.label}
                href={hrefWith(params, {
                  source_type: chip.value || undefined,
                  page: undefined,
                })}
                aria-current={active ? "true" : undefined}
                className={`rounded-md border px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "border-soc-accent/40 bg-soc-accent/10 text-soc-text"
                    : "border-soc-line bg-soc-panel text-soc-muted hover:text-soc-text"
                }`}
              >
                {chip.label}
              </Link>
            );
          })}
        </div>
        <div className="w-full lg:ml-auto lg:max-w-sm">
          <AlertSearchInput initialValue={searchText ?? ""} />
        </div>
      </div>

      <form
        method="get"
        action="/alerts"
        className="soc-panel mt-3 grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-4"
        aria-label="Alert filters"
      >
        <input type="hidden" name="q" value={searchText ?? ""} />
        {sourceType ? <input type="hidden" name="source_type" value={sourceType} /> : null}
        <div>
          <label htmlFor="severity" className={labelClass}>Severity</label>
          <select id="severity" name="severity" defaultValue={severity ?? ""} className={inputClass}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <div>
          <label htmlFor="attack_type" className={labelClass}>Attack type</label>
          <select id="attack_type" name="attack_type" defaultValue={attackType ?? ""} className={inputClass}>
            <option value="">All attack types</option>
            {ATTACK_TYPE_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="status" className={labelClass}>Status</label>
          <select id="status" name="status" defaultValue={singleSearchParam(params, "status") ?? ""} className={inputClass}>
            <option value="">All statuses</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="triaged">Triaged</option>
            <option value="closed">Closed</option>
            <option value="false_positive">False positive</option>
          </select>
        </div>
        <div>
          <label htmlFor="sort_by" className={labelClass}>Sort by</label>
          <select id="sort_by" name="sort_by" defaultValue={sortBy} className={inputClass}>
            <option value="alert_timestamp">Timestamp</option>
            <option value="rule_level">Severity (rule level)</option>
          </select>
        </div>
        <div>
          <label htmlFor="source_ip" className={labelClass}>Source IP</label>
          <input id="source_ip" name="source_ip" type="text" placeholder="203.0.113.50" defaultValue={singleSearchParam(params, "source_ip") ?? ""} className={inputClass} />
        </div>
        <div>
          <label htmlFor="start_time" className={labelClass}>From (UTC)</label>
          <input id="start_time" name="start_time" type="datetime-local" defaultValue={startRaw?.slice(0, 16) ?? ""} className={inputClass} />
        </div>
        <div>
          <label htmlFor="end_time" className={labelClass}>To (UTC)</label>
          <input id="end_time" name="end_time" type="datetime-local" defaultValue={endRaw?.slice(0, 16) ?? ""} className={inputClass} />
        </div>
        <div>
          <label htmlFor="size" className={labelClass}>Records per page</label>
          <select id="size" name="size" defaultValue={sizeValue} className={inputClass}>
            <option value="25">25 records</option>
            <option value="50">50 records</option>
            <option value="100">100 records</option>
            <option value="all">All records (up to 1,000)</option>
          </select>
        </div>
        <input type="hidden" name="sort_order" value={sortOrder} />
        <div className="flex items-end gap-2">
          <button type="submit" className="btn btn-primary">Apply filters</button>
          <Link href="/alerts" className="btn btn-secondary">Reset</Link>
        </div>
      </form>

      {detailId && !detail ? (
        <section className="soc-panel mt-4 border-soc-amber/30 p-4" role="alert">
          <p className="text-xs text-soc-amber">
            The requested alert could not be loaded. It may not exist in the stored alert set.
          </p>
        </section>
      ) : null}
      {detail ? (
        <AlertDrawer detail={detail} closeHref={hrefWith(params, { alert: undefined })} />
      ) : null}

      <section className="soc-panel mt-4 overflow-hidden" aria-labelledby="alerts-table-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <h2 id="alerts-table-title" className="text-sm font-semibold text-soc-text">
            Alerts
          </h2>
          <span className="ml-auto font-mono text-[10px] text-soc-faint">
            {alerts.total.toLocaleString()} total · page {alerts.page} of {Math.max(alerts.pages, 1)}
          </span>
        </div>

        {alerts.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            {hasActiveFilters
              ? "No alerts match the current filters."
              : "No alerts have been ingested yet."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[940px] text-left text-sm">
              <thead className="bg-soc-raised/60 font-mono text-[10px] uppercase tracking-wide text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Source</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Source IP</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Target / endpoint</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Attack signature</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {alerts.items.map((alert) => (
                  <tr key={alert.id} className="align-top transition-colors hover:bg-soc-raised/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-faint">
                      {formatTimestamp(alert.alert_timestamp, { second: true })}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-soc-muted">
                      {sourceLabel(alert)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-soc-text">
                      <Link href={hrefWith(params, { alert: alert.id })} className="hover:text-soc-accent">
                        {endpoint(alert.source_ip, alert.source_port)}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-soc-muted">
                      {endpoint(alert.destination_ip, alert.destination_port)}
                      {alert.request_path ? (
                        <span className="block max-w-56 truncate text-[10px] text-soc-faint">{alert.request_path}</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        href={hrefWith(params, { alert: alert.id })}
                        className="text-xs font-medium text-soc-text hover:text-soc-accent"
                      >
                        {classifyAlert(alert).label}
                      </Link>
                      <p className="mt-0.5 max-w-md text-[11px] leading-4 text-soc-muted">
                        {alert.rule_description}
                      </p>
                      <p className="mt-0.5 font-mono text-[9px] uppercase tracking-wide text-soc-faint">
                        rule {alert.rule_id}
                      </p>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity as WazuhSeverity} />
                    </td>
                    <td className="px-4 py-3">
                      <span className="inline-flex rounded-full border border-soc-line-strong bg-soc-raised px-2 py-0.5 font-mono text-[9px] uppercase tracking-wide text-soc-muted">
                        {alert.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-soc-line px-4 py-3 text-xs text-soc-muted">
          <span>
            {alerts.total === 0
              ? "No records match"
              : `Showing ${(alerts.page - 1) * pageSize + 1}–${(alerts.page - 1) * pageSize + alerts.items.length} of ${alerts.total.toLocaleString()} records`}
          </span>
          <div className="flex gap-2">
            {alerts.page > 1 ? (
              <Link href={hrefWith(params, { page: String(alerts.page - 1) })} className="rounded-md border border-soc-line px-3 py-1.5 hover:text-soc-text">
                Previous
              </Link>
            ) : (
              <span className="rounded-md border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
            )}
            {alerts.page < alerts.pages ? (
              <Link href={hrefWith(params, { page: String(alerts.page + 1) })} className="rounded-md border border-soc-line px-3 py-1.5 hover:text-soc-text">
                Next
              </Link>
            ) : (
              <span className="rounded-md border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
            )}
          </div>
        </div>
      </section>
    </>
  );
}

function AlertsSkeleton() {
  return (
    <div className="animate-pulse space-y-4" aria-hidden="true">
      <div className="h-10 rounded-lg border border-soc-line bg-soc-panel/60" />
      <div className="h-32 rounded-lg border border-soc-line bg-soc-panel/60" />
      <div className="h-80 rounded-lg border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function AlertsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const user = await requirePermission("alerts:read");
  const canIngest = user.permissions.includes("wazuh:sync");
  const params = await searchParams;

  return (
    <>
      <div className="mb-4 flex justify-end">
        <AlertIngestButton canIngest={canIngest} />
      </div>
      <Suspense fallback={<AlertsSkeleton />}>
        <AlertsDashboard params={params} />
      </Suspense>
    </>
  );
}
