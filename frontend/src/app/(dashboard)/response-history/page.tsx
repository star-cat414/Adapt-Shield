import { formatTimestamp } from "@/lib/format";
import { singleSearchParam } from "@/lib/alert-page";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { ScrollText } from "lucide-react";

import { StatusBadge } from "@/components/badges";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { listResponseActions } from "@/services/dashboard";

export const metadata: Metadata = {
  title: "Response History",
};

type SearchParams = Record<string, string | string[] | undefined>;

const GROUPS = [
  { key: "all", label: "All", status: undefined },
  { key: "successful", label: "Successful", status: "succeeded" },
  { key: "failed", label: "Failed", status: "failed" },
  { key: "simulated", label: "Simulated", status: "skipped" },
  { key: "pending", label: "Pending approvals", status: "pending_approval" },
  { key: "rejected", label: "Rejected", status: "rejected" },
] as const;



function parsePage(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "1", 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : 1;
}

async function HistoryDashboard({ params }: { params: SearchParams }) {
  const groupKey = singleSearchParam(params, "group") ?? "all";
  const group = GROUPS.find((entry) => entry.key === groupKey) ?? GROUPS[0];
  const page = parsePage(singleSearchParam(params, "page"));
  const result = await listResponseActions({
    execution_status: group.status,
    page,
    page_size: 20,
  });

  if (!result) {
    return (
      <ErrorState
        title="Response history is unavailable"
        message="The control-plane API could not be reached. Response history is read from PostgreSQL through FastAPI and cannot be edited from the browser."
      />
    );
  }

  return (
    <>
      <div className="mb-5 flex flex-wrap gap-2" aria-label="Filter by result">
        {GROUPS.map((entry) => (
          <Link
            key={entry.key}
            href={entry.key === "all" ? "/response-history" : `/response-history?group=${entry.key}`}
            aria-current={entry.key === group.key ? "true" : undefined}
            className={`rounded-full border px-3.5 py-1.5 text-xs font-medium transition ${
              entry.key === group.key
                ? "border-soc-accent/40 bg-gradient-to-r from-blue-500/20 to-violet-500/20 text-soc-text"
                : "border-soc-line bg-soc-panel text-soc-muted hover:border-soc-line-strong hover:text-soc-text"
            }`}
          >
            {entry.label}
          </Link>
        ))}
      </div>

      <section className="soc-panel overflow-hidden" aria-labelledby="response-history-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ScrollText className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="response-history-title" className="text-sm font-semibold text-soc-text">
            Response history — {group.label}
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {result.total} records · page {result.page} of {Math.max(result.pages, 1)}
          </span>
        </div>
        {result.items.length === 0 ? (
          <EmptyState
            title="No response actions in this group"
            message="Decisions and executions will appear here as alerts are evaluated and responded to."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1400px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Response ID</th>
                  <th scope="col" className="px-4 py-3 font-medium">Incident</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Detection / rule / severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">Decision</th>
                  <th scope="col" className="px-4 py-3 font-medium">Reputation / whitelist</th>
                  <th scope="col" className="px-4 py-3 font-medium">Result</th>
                  <th scope="col" className="px-4 py-3 font-medium">Approved by</th>
                  <th scope="col" className="px-4 py-3 font-medium">Telegram</th>
                  <th scope="col" className="px-4 py-3 font-medium">Executed / expiry</th>
                  <th scope="col" className="px-4 py-3 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {result.items.map((action) => (
                  <tr key={action.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-accent">{action.id.slice(0, 8)}…</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs">
                      {action.incident_id ? (
                        <Link href={`/incidents/${action.incident_id}`} className="text-soc-accent hover:text-soc-text">
                          {action.incident_number ?? action.incident_id.slice(0, 8)}
                        </Link>
                      ) : (
                        <span className="text-soc-faint">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{action.target_ip ?? "—"}</td>
                    <td className="px-4 py-3">
                      <p className="font-mono text-[10px] text-soc-muted">{action.rule_id ?? "—"}</p>
                      <p className="mt-0.5 font-mono text-[9px] uppercase text-soc-faint">
                        {[action.detection_source, action.severity].filter(Boolean).join(" · ") || "—"}
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">
                      {action.action_type}
                      <span className="block text-soc-faint">{action.execution_mode}</span>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={action.execution_status} />
                      {action.decision_type ? (
                        <span className="mt-1 block font-mono text-[9px] uppercase text-soc-faint">{action.decision_type}</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-3">
                      {action.whitelist?.matched ? (
                        <span className="font-mono text-[9px] uppercase text-soc-amber">Whitelisted</span>
                      ) : action.virustotal ? (
                        <>
                          <span className={`font-mono text-[10px] uppercase ${action.virustotal.reputation === "malicious" ? "text-soc-red" : action.virustotal.reputation === "low_risk" ? "text-soc-green" : "text-soc-amber"}`}>
                            {action.virustotal.reputation}
                          </span>
                          <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                            VT {action.virustotal.malicious_count}/{action.virustotal.threshold}
                          </span>
                        </>
                      ) : (
                        <span className="text-[11px] text-soc-faint">—</span>
                      )}
                    </td>
                    <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">{action.error_message ?? action.result ?? action.reason ?? "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                      {action.approved_by_id?.slice(0, 8) ?? "—"}
                      {action.approved_at ? (
                        <span className="mt-0.5 block text-soc-faint">{formatTimestamp(action.approved_at)}</span>
                      ) : null}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[9px] uppercase text-soc-faint">{action.telegram_status ?? "disabled"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                      {formatTimestamp(action.executed_at)}
                      {action.expires_at ? (
                        <span className="mt-0.5 block text-soc-amber">exp {formatTimestamp(action.expires_at)}</span>
                      ) : null}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <Link href={`/response-history/${action.id}`} className="text-[11px] font-medium text-soc-accent hover:text-soc-text">
                        View →
                      </Link>
                    </td>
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
              <Link href={`/response-history?group=${group.key}&page=${result.page - 1}`} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Previous</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Previous</span>
            )}
            {result.page < result.pages ? (
              <Link href={`/response-history?group=${group.key}&page=${result.page + 1}`} className="rounded-lg border border-soc-line px-3 py-1.5 hover:text-soc-text">Next</Link>
            ) : (
              <span className="rounded-lg border border-soc-line/50 px-3 py-1.5 opacity-50">Next</span>
            )}
          </div>
        </div>
      </section>
    </>
  );
}

export default async function ResponseHistoryPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("firewall:read");
  const params = await searchParams;
  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Response history"
        description="History of every block, approval, and response."
        badge="Audit trail"
      />
      <Suspense fallback={<TableSkeleton rows={8} />}>
        <HistoryDashboard params={params} />
      </Suspense>
    </>
  );
}
