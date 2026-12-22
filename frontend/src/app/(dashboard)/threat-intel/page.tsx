import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Globe, ShieldAlert } from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { StatCard } from "@/components/stat-card";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import {
  ThreatCreateForm,
  ThreatRowActions,
  ThreatSyncButton,
} from "@/components/threat-panels";
import { requirePermission } from "@/lib/auth";
import { listThreatIndicators } from "@/services/investigation";
import type { CurrentUser } from "@/types";

export const metadata: Metadata = {
  title: "Threat Intelligence",
};

type SearchParams = Record<string, string | string[] | undefined>;

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

const CONFIDENCE_STYLES: Record<string, string> = {
  high: "border-red-400/30 bg-red-500/10 text-red-600",
  medium: "border-amber-400/30 bg-amber-400/10 text-amber-600",
  low: "border-blue-400/30 bg-blue-500/10 text-blue-600",
};



function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

async function ThreatDashboard({
  params,
  user,
}: {
  params: SearchParams;
  user: CurrentUser;
}) {
  const canUpdate = user.permissions.includes("incidents:update");
  const page = parsePage(singleSearchParam(params, "page"));
  const [result, totalCount, highCount, ipCount] = await Promise.all([
    listThreatIndicators({
      kind: singleSearchParam(params, "kind"),
      confidence: singleSearchParam(params, "confidence"),
      search: singleSearchParam(params, "search"),
      page,
      page_size: 20,
    }),
    listThreatIndicators({ page: 1, page_size: 1 }),
    listThreatIndicators({ confidence: "high", page: 1, page_size: 1 }),
    listThreatIndicators({ kind: "ip", page: 1, page_size: 1 }),
  ]);

  if (!result) {
    return (
      <ErrorState
        title="Threat intelligence is unavailable"
        message="The control-plane API could not be reached. Indicators are stored in PostgreSQL and managed through FastAPI only."
      />
    );
  }

  const hasActiveFilters = Boolean(singleSearchParam(params, "kind") || singleSearchParam(params, "confidence") || singleSearchParam(params, "search"));

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard label="Total indicators" value={String(totalCount?.total ?? 0)} note="Local + manual records" icon={Globe} gradient="from-blue-500 to-violet-500" />
        <StatCard label="High confidence" value={String(highCount?.total ?? 0)} note="Analyst-assessed confidence" icon={ShieldAlert} gradient="from-red-500 to-orange-400" />
        <StatCard label="IP indicators" value={String(ipCount?.total ?? 0)} note="Includes telemetry-derived IPs" icon={Globe} gradient="from-cyan-500 to-blue-500" />
      </div>

      {canUpdate ? (
        <section className="soc-panel mt-5 p-4" aria-labelledby="create-indicator-title">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 id="create-indicator-title" className="text-sm font-semibold text-soc-text">Add indicator</h3>
              <p className="mt-1 text-[11px] leading-5 text-soc-faint">
                Manual/local intelligence only. No external provider is contacted and no lab data leaves this system.
              </p>
            </div>
            <ThreatSyncButton />
          </div>
          <div className="mt-4">
            <ThreatCreateForm />
          </div>
        </section>
      ) : null}

      <section className="soc-panel mt-5 p-4" aria-labelledby="ti-filters-title">
        <h3 id="ti-filters-title" className="text-sm font-semibold text-soc-text">Filter indicators</h3>
        <form method="get" action="/threat-intel" className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="search" className={labelClass}>Search value</label>
            <input id="search" name="search" type="text" placeholder="203.0.113." defaultValue={singleSearchParam(params, "search") ?? ""} className={inputClass} />
          </div>
          <div>
            <label htmlFor="kind" className={labelClass}>Kind</label>
            <select id="kind" name="kind" defaultValue={singleSearchParam(params, "kind") ?? ""} className={inputClass}>
              <option value="">All kinds</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="hash">Hash</option>
            </select>
          </div>
          <div>
            <label htmlFor="confidence" className={labelClass}>Confidence</label>
            <select id="confidence" name="confidence" defaultValue={singleSearchParam(params, "confidence") ?? ""} className={inputClass}>
              <option value="">Any confidence</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/10">
              Apply filters
            </button>
            {hasActiveFilters ? (
              <Link href="/threat-intel" className="rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text">
                Clear
              </Link>
            ) : null}
          </div>
        </form>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ti-table-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Globe className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="ti-table-title" className="text-sm font-semibold text-soc-text">Indicators</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {result.total} total · page {result.page} of {Math.max(result.pages, 1)}
          </span>
        </div>
        {result.items.length === 0 ? (
          <EmptyState
            title="No indicators match"
            message={hasActiveFilters ? "Try widening the filters." : "Add an indicator manually or sync IP indicators from stored alerts."}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Kind</th>
                  <th scope="col" className="px-4 py-3 font-medium">Value</th>
                  <th scope="col" className="px-4 py-3 font-medium">Category</th>
                  <th scope="col" className="px-4 py-3 font-medium">Confidence</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source</th>
                  <th scope="col" className="px-4 py-3 font-medium">First seen</th>
                  <th scope="col" className="px-4 py-3 font-medium">Last seen</th>
                  {canUpdate ? <th scope="col" className="px-4 py-3 font-medium">Manage</th> : null}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {result.items.map((item) => (
                  <tr key={item.id} className="align-top">
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-accent">{item.kind}</td>
                    <td className="max-w-sm px-4 py-3">
                      <span className="block break-all font-mono text-[11px] text-soc-text">{item.value}</span>
                      {item.comment ? <span className="mt-0.5 block text-[11px] text-soc-faint">{item.comment}</span> : null}
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{item.category}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${CONFIDENCE_STYLES[item.confidence] ?? CONFIDENCE_STYLES.low}`}>
                        {item.confidence}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{item.source}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(item.first_seen)}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(item.last_seen)}</td>
                    {canUpdate ? (
                      <td className="whitespace-nowrap px-4 py-3">
                        <ThreatRowActions indicatorId={item.id} confidence={item.confidence} />
                      </td>
                    ) : null}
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
              <Link href={`/threat-intel?${new URLSearchParams({ kind: singleSearchParam(params, "kind") ?? "", confidence: singleSearchParam(params, "confidence") ?? "", search: singleSearchParam(params, "search") ?? "", page: String(result.page - 1) }).toString()}`} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Previous</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
            )}
            {result.page < result.pages ? (
              <Link href={`/threat-intel?${new URLSearchParams({ kind: singleSearchParam(params, "kind") ?? "", confidence: singleSearchParam(params, "confidence") ?? "", search: singleSearchParam(params, "search") ?? "", page: String(result.page + 1) }).toString()}`} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Next</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
            )}
          </div>
        </div>
      </section>
    </>
  );
}

export default async function ThreatIntelPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const user = await requirePermission("incidents:read");
  const params = await searchParams;
  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Threat intelligence"
        description="Known malicious IPs and indicators from your own traffic."
        badge="Local intel"
      />
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <ThreatDashboard params={params} user={user} />
      </Suspense>
    </>
  );
}
