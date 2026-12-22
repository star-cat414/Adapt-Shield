import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { ScrollText } from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { listAuditLogs, type AuditQuery } from "@/services/dashboard";

export const metadata: Metadata = {
  title: "Audit Logs",
};

type SearchParams = Record<string, string | string[] | undefined>;

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";



function toIsoParam(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

const QUERY_KEYS = ["search", "action", "resource_type", "user_id", "start_time", "end_time", "page"] as const;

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
  return serialized ? `/audit-logs?${serialized}` : "/audit-logs";
}

function detailsSummary(details: Record<string, unknown> | null): string {
  if (!details) return "—";
  const parts = Object.entries(details)
    .filter(([, value]) => value !== null && value !== undefined)
    .map(([key, value]) => {
      const rendered = Array.isArray(value) ? value.join(", ") : String(value);
      return `${key}: ${rendered.length > 80 ? `${rendered.slice(0, 80)}…` : rendered}`;
    });
  return parts.length ? parts.join(" · ") : "—";
}

async function AuditDashboard({ params }: { params: SearchParams }) {
  const query: AuditQuery = {
    search: singleSearchParam(params, "search"),
    action: singleSearchParam(params, "action"),
    resource_type: singleSearchParam(params, "resource_type"),
    user_id: singleSearchParam(params, "user_id"),
    start_time: toIsoParam(singleSearchParam(params, "start_time")),
    end_time: toIsoParam(singleSearchParam(params, "end_time")),
    page: parsePage(singleSearchParam(params, "page")),
    page_size: 20,
  };
  const result = await listAuditLogs(query);

  if (!result) {
    return (
      <ErrorState
        title="Audit logs are unavailable"
        message="The control-plane API could not be reached, or your role cannot read audit logs. Audit history is stored server-side and cannot be edited from the browser."
      />
    );
  }

  const hasActiveFilters = QUERY_KEYS.some((key) => key !== "page" && singleSearchParam(params, key));

  return (
    <>
      <section className="soc-panel p-4" aria-labelledby="audit-filters-title">
        <h3 id="audit-filters-title" className="text-sm font-semibold text-soc-text">Filter audit history</h3>
        <form method="get" action="/audit-logs" className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="search" className={labelClass}>Search action / resource</label>
            <input id="search" name="search" type="text" placeholder="policy.approved" defaultValue={singleSearchParam(params, "search") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="action" className={labelClass}>Action (exact)</label>
            <input id="action" name="action" type="text" placeholder="incident.status_changed" defaultValue={singleSearchParam(params, "action") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="resource_type" className={labelClass}>Resource type</label>
            <select id="resource_type" name="resource_type" defaultValue={singleSearchParam(params, "resource_type") ?? ""} className={inputClass}>
              <option value="">All resources</option>
              <option value="incident">Incident</option>
              <option value="policy">Policy</option>
              <option value="policy_evaluation">Policy evaluation</option>
              <option value="firewall">Firewall</option>
              <option value="response_action">Response action</option>
              <option value="response_config">Response config</option>
              <option value="user">User</option>
              <option value="wazuh_alerts">Wazuh alerts</option>
              <option value="alerts">Alerts</option>
            </select>
          </div>
          <div>
            <label htmlFor="user_id" className={labelClass}>User UUID</label>
            <input id="user_id" name="user_id" type="text" placeholder="Optional actor filter" defaultValue={singleSearchParam(params, "user_id") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="start_time" className={labelClass}>From (UTC)</label>
            <input id="start_time" name="start_time" type="datetime-local" defaultValue={singleSearchParam(params, "start_time") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="end_time" className={labelClass}>To (UTC)</label>
            <input id="end_time" name="end_time" type="datetime-local" defaultValue={singleSearchParam(params, "end_time") ?? ""} className={inputClass} />
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10">
              Apply filters
            </button>
            {hasActiveFilters ? (
              <Link href="/audit-logs" className="rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text">
                Clear
              </Link>
            ) : null}
          </div>
        </form>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="audit-table-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ScrollText className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="audit-table-title" className="text-sm font-semibold text-soc-text">Audit events</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {result.total} total · page {result.page} of {Math.max(result.pages, 1)} · read-only
          </span>
        </div>
        {result.items.length === 0 ? (
          <EmptyState
            title="No audit events match"
            message={hasActiveFilters ? "Try widening the filters." : "Security-relevant actions will be recorded here."}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-3 font-medium">User</th>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">Resource</th>
                  <th scope="col" className="px-4 py-3 font-medium">IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {result.items.map((entry) => (
                  <tr key={entry.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(entry.created_at)}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-soc-text">
                      {entry.username ?? (entry.user_id ? `${entry.user_id.slice(0, 8)}…` : "System")}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-accent">{entry.action}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                      {entry.resource_type}
                      {entry.resource_id ? <span className="block text-soc-faint">{entry.resource_id.slice(0, 24)}…</span> : null}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{entry.ip_address ?? "—"}</td>
                    <td className="max-w-sm px-4 py-3 font-mono text-[10px] leading-4 text-soc-muted">{detailsSummary(entry.details)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-soc-line px-4 py-3 text-xs text-soc-muted">
          <span>Showing {result.items.length} of {result.total}</span>
          <div className="flex gap-2">
            {result.page > 1 ? (
              <Link href={hrefWith(params, { page: String(result.page - 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Previous</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
            )}
            {result.page < result.pages ? (
              <Link href={hrefWith(params, { page: String(result.page + 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Next</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
            )}
          </div>
        </div>
      </section>
    </>
  );
}

export default async function AuditLogsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("audit:read");
  const params = await searchParams;
  return (
    <>
      <PageHeader
        eyebrow="Governance"
        title="Audit logs"
        description="Permanent record of every important action in the system."
        badge="Read-only"
      />
      <Suspense fallback={<TableSkeleton rows={8} />}>
        <AuditDashboard params={params} />
      </Suspense>
    </>
  );
}
