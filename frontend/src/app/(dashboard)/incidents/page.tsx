import { formatTimestampLong } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import {
  Activity,
  BellRing,
  CircleDashed,
  Database,
  Radar,
  ShieldAlert,
  UsersRound,
} from "lucide-react";

import { IncidentCreateForm } from "@/components/incident-panels";
import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { requirePermission } from "@/lib/auth";
import {
  getIncidentStatistics,
  listAssignableUsers,
  listIncidents,
  type IncidentQuery,
} from "@/services/incidents";
import type { AssignableUser } from "@/types";

export const metadata: Metadata = {
  title: "Incidents",
};

type SearchParams = Record<string, string | string[] | undefined>;

const PAGE_SIZE = 20;

const severityStyles: Record<string, string> = {
  critical: "border-soc-red/30 bg-soc-red/10 text-soc-red",
  high: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  medium: "border-soc-accent/30 bg-soc-accent/10 text-soc-accent",
  low: "border-soc-line-strong bg-soc-raised text-soc-muted",
};

const statusStyles: Record<string, string> = {
  new: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  open: "border-soc-accent/30 bg-soc-accent/10 text-soc-accent",
  investigating: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  resolved: "border-soc-green/30 bg-soc-green/10 text-soc-green",
  closed: "border-soc-line-strong bg-soc-raised text-soc-muted",
};

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";



function toIsoParam(value: string | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

const QUERY_KEYS = [
  "search",
  "severity",
  "status",
  "incident_type",
  "source_ip",
  "destination_ip",
  "assigned_user_id",
  "start_time",
  "end_time",
  "page",
] as const;

function hrefWith(
  params: SearchParams,
  overrides: Record<string, string | undefined>,
): string {
  const search = new URLSearchParams();
  for (const key of QUERY_KEYS) {
    const value = singleSearchParam(params, key);
    if (value) {
      search.set(key, value);
    }
  }
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) {
      search.delete(key);
    } else {
      search.set(key, value);
    }
  }
  const serialized = search.toString();
  return serialized ? `/incidents?${serialized}` : "/incidents";
}

async function IncidentsDashboard({
  params,
  canCreate,
  canAssign,
}: {
  params: SearchParams;
  canCreate: boolean;
  canAssign: boolean;
}) {
  const startIso = toIsoParam(singleSearchParam(params, "start_time"));
  const endIso = toIsoParam(singleSearchParam(params, "end_time"));
  const query: IncidentQuery = {
    search: singleSearchParam(params, "search"),
    severity: singleSearchParam(params, "severity"),
    status: singleSearchParam(params, "status"),
    incident_type: singleSearchParam(params, "incident_type"),
    source_ip: singleSearchParam(params, "source_ip"),
    destination_ip: singleSearchParam(params, "destination_ip"),
    assigned_user_id: singleSearchParam(params, "assigned_user_id"),
    start_time: startIso,
    end_time: endIso,
    page: parsePage(singleSearchParam(params, "page")),
    page_size: PAGE_SIZE,
    sort_by: "created_at",
    sort_order: "desc",
  };

  const [incidents, statistics, assignableUsers] = await Promise.all([
    listIncidents(query),
    getIncidentStatistics(startIso, endIso),
    canAssign ? listAssignableUsers() : Promise.resolve([] as AssignableUser[]),
  ]);

  if (!incidents) {
    return (
      <section className="soc-panel p-6">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-amber/20 bg-soc-amber/10 text-soc-amber">
            <CircleDashed className="size-4" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-soc-text">Incidents are unavailable</h3>
            <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
              The control-plane API could not be reached, or the incident query failed.
              Incidents are read from PostgreSQL through FastAPI only.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const hasActiveFilters = QUERY_KEYS.some(
    (key) => key !== "page" && singleSearchParam(params, key),
  );

  return (
    <>
      {statistics ? (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard label="Total incidents" value={String(statistics.total)} note="All incidents in PostgreSQL" icon={ShieldAlert} tone="cyan" />
          <MetricCard label="New" value={String(statistics.new)} note="Awaiting triage" icon={BellRing} tone="amber" />
          <MetricCard label="Open" value={String(statistics.open)} note="Acknowledged, not yet investigating" icon={Radar} tone="cyan" />
          <MetricCard label="Investigating" value={String(statistics.investigating)} note="Under active investigation" icon={Activity} tone="amber" />
          <MetricCard label="Resolved" value={String(statistics.resolved)} note="Resolution recorded" icon={Database} tone="green" />
          <MetricCard label="Closed" value={String(statistics.closed)} note="Closed after resolution" icon={CircleDashed} tone="cyan" />
          <MetricCard label="Critical severity" value={String(statistics.critical)} note={`High ${statistics.high} · Medium ${statistics.medium} · Low ${statistics.low}`} icon={ShieldAlert} tone="red" />
          <MetricCard label="Unassigned" value={String(statistics.unassigned)} note={`${statistics.created_in_range} created in selected range`} icon={UsersRound} tone="amber" />
        </div>
      ) : null}

      {canCreate ? (
        <section className="soc-panel mt-5 p-4" aria-labelledby="create-incident-title">
          <h3 id="create-incident-title" className="text-sm font-semibold text-soc-text">
            Create incident
          </h3>
          <p className="mt-1 text-[11px] leading-5 text-soc-faint">
            New incidents start as <span className="text-soc-muted">new</span>. If no severity is
            selected it is suggested from associated alert rule levels (12–15 critical, 10–11
            high, 7–9 medium, 0–6 low).
          </p>
          <div className="mt-4">
            <IncidentCreateForm assignableUsers={assignableUsers} canAssign={canAssign} />
          </div>
        </section>
      ) : null}

      <section className="soc-panel mt-5 p-4" aria-labelledby="incident-filters-title">
        <h3 id="incident-filters-title" className="text-sm font-semibold text-soc-text">
          Filter incidents
        </h3>
        <form method="get" action="/incidents" className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="search" className={labelClass}>Search title / description</label>
            <input id="search" name="search" type="text" placeholder="brute force" defaultValue={singleSearchParam(params, "search") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="severity" className={labelClass}>Severity</label>
            <select id="severity" name="severity" defaultValue={singleSearchParam(params, "severity") ?? ""} className={inputClass}>
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>
          <div>
            <label htmlFor="status" className={labelClass}>Status</label>
            <select id="status" name="status" defaultValue={singleSearchParam(params, "status") ?? ""} className={inputClass}>
              <option value="">All statuses</option>
              <option value="new">New</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="closed">Closed</option>
              <option value="false_positive">False positive</option>
            </select>
          </div>
          <div>
            <label htmlFor="incident_type" className={labelClass}>Type</label>
            <input id="incident_type" name="incident_type" type="text" placeholder="brute-force" defaultValue={singleSearchParam(params, "incident_type") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="source_ip" className={labelClass}>Source IP</label>
            <input id="source_ip" name="source_ip" type="text" placeholder="203.0.113.50" defaultValue={singleSearchParam(params, "source_ip") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="destination_ip" className={labelClass}>Destination IP</label>
            <input id="destination_ip" name="destination_ip" type="text" placeholder="192.0.2.10" defaultValue={singleSearchParam(params, "destination_ip") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="assigned_user_id" className={labelClass}>Assigned user</label>
            {canAssign && assignableUsers.length > 0 ? (
              <select id="assigned_user_id" name="assigned_user_id" defaultValue={singleSearchParam(params, "assigned_user_id") ?? ""} className={inputClass}>
                <option value="">Anyone</option>
                {assignableUsers.map((user) => (
                  <option key={user.id} value={user.id}>{user.username}</option>
                ))}
              </select>
            ) : (
              <input id="assigned_user_id" name="assigned_user_id" type="text" placeholder="User UUID" defaultValue={singleSearchParam(params, "assigned_user_id") ?? ""} className={inputClass} />
            )}
          </div>
          <div>
            <label htmlFor="start_time" className={labelClass}>Created from (UTC)</label>
            <input id="start_time" name="start_time" type="datetime-local" defaultValue={singleSearchParam(params, "start_time") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="end_time" className={labelClass}>Created to (UTC)</label>
            <input id="end_time" name="end_time" type="datetime-local" defaultValue={singleSearchParam(params, "end_time") ?? ""} className={inputClass} />
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10">
              Apply filters
            </button>
            {hasActiveFilters ? (
              <Link href="/incidents" className="rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text">
                Clear
              </Link>
            ) : null}
          </div>
        </form>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="incidents-table-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ShieldAlert className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="incidents-table-title" className="text-sm font-semibold text-soc-text">
            Incidents
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {incidents.total} total · page {incidents.page} of {Math.max(incidents.pages, 1)}
          </span>
        </div>

        {incidents.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            {hasActiveFilters
              ? "No incidents match the current filters."
              : "No incidents have been created yet."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Number</th>
                  <th scope="col" className="px-4 py-3 font-medium">Title</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Type</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Destination IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Progress</th>
                  <th scope="col" className="px-4 py-3 font-medium">Assigned</th>
                  <th scope="col" className="px-4 py-3 font-medium">First seen</th>
                  <th scope="col" className="px-4 py-3 font-medium">Last seen</th>
                  <th scope="col" className="px-4 py-3 font-medium">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {incidents.items.map((incident) => (
                  <tr key={incident.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-accent">
                      <Link href={`/incidents/${incident.id}`}>{incident.incident_number ?? "—"}</Link>
                    </td>
                    <td className="px-4 py-3">
                      <Link href={`/incidents/${incident.id}`} className="max-w-md text-xs font-medium text-soc-text hover:text-soc-accent">
                        {incident.title}
                      </Link>
                      <p className="mt-0.5 font-mono text-[9px] text-soc-faint">
                        {incident.alert_count} alert{incident.alert_count === 1 ? "" : "s"}
                      </p>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${severityStyles[incident.severity] ?? severityStyles.low}`}>
                        {incident.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${statusStyles[incident.status] ?? statusStyles.open}`}>
                        {incident.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{incident.incident_type}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{incident.source_ip ?? "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{incident.destination_ip ?? "-"} </td>
                    <td className="px-4 py-3">
                      <span className="block h-1.5 w-16 overflow-hidden rounded-full bg-soc-line">
                        <span className="block h-full bg-gradient-to-r from-blue-500 to-violet-500" style={{ width: `${incident.progress_pct}%` }} />
                      </span>
                      <span className="mt-1 block font-mono text-[9px] text-soc-faint">{incident.progress_pct}%</span>
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{incident.assigned_user?.username ?? "Unassigned"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(incident.first_seen)}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(incident.last_seen)}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(incident.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-soc-line px-4 py-3 text-xs text-soc-muted">
          <span>Showing {incidents.items.length} of {incidents.total}</span>
          <div className="flex gap-2">
            {incidents.page > 1 ? (
              <Link href={hrefWith(params, { page: String(incidents.page - 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Previous</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
            )}
            {incidents.page < incidents.pages ? (
              <Link href={hrefWith(params, { page: String(incidents.page + 1) })} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Next</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
            )}
          </div>
        </div>
      </section>
    </>
  );
}

function IncidentsSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-28 rounded-xl border border-soc-line bg-soc-panel/60" />
        ))}
      </div>
      <div className="h-72 rounded-xl border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function IncidentsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const user = await requirePermission("incidents:read");
  const canCreate = user.permissions.includes("incidents:create");
  const canAssign = user.permissions.includes("incidents:assign");
  const params = await searchParams;

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Incident management"
        description="Investigate and resolve security incidents."
        badge="Lifecycle"
      />
      <Suspense fallback={<IncidentsSkeleton />}>
        <IncidentsDashboard params={params} canCreate={canCreate} canAssign={canAssign} />
      </Suspense>
      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        No automated response is executed from this page. Firewall blocking and policy
        automation run through the Response Center under backend safety gates.
      </p>
    </>
  );
}
