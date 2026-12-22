import { formatTimestamp } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import {
  CircleDashed,
  Clock,
  Flame,
  ShieldAlert,
  Zap,
} from "lucide-react";

import { StatusBadge } from "@/components/badges";
import { PageHeader } from "@/components/page-header";
import {
  AutoBlockWarning,
  ManualResponseControls,
  ResponseDecisionButtons,
  ResponseModeControls,
} from "@/components/response-panels";
import { StatCard } from "@/components/stat-card";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import {
  getResponseStatus,
  listExpiringBlocks,
  listResponseActions,
} from "@/services/dashboard";
import type { CurrentUser, ResponseActionRecord } from "@/types";

export const metadata: Metadata = {
  title: "Response Center",
};


const MODE_META: Record<string, { label: string; banner: string; blurb: string }> = {
  dry_run: {
    label: "DRY_RUN",
    banner: "border-blue-400/25 bg-gradient-to-r from-blue-500/10 via-violet-500/10 to-cyan-500/10",
    blurb: "Decisions are simulated and recorded only. No firewall command is ever sent in this mode.",
  },
  approval_required: {
    label: "APPROVAL_REQUIRED",
    banner: "border-violet-400/25 bg-gradient-to-r from-violet-500/15 via-blue-500/10 to-cyan-500/10",
    blurb: "Block/unblock intents wait for an authorized operator/administrator approval before any execution.",
  },
  auto_block: {
    label: "AUTO_BLOCK",
    banner: "border-red-400/30 bg-gradient-to-r from-red-500/15 via-orange-500/10 to-amber-500/10",
    blurb: "Qualifying attacks may trigger real firewall actions automatically when every safety gate passes.",
  },
};

function ActionRows({
  actions,
  canExecute,
  showActions,
}: {
  actions: ResponseActionRecord[];
  canExecute: boolean;
  showActions: boolean;
}) {
  if (actions.length === 0) {
    return <p className="px-4 py-8 text-center text-xs text-soc-faint">No response actions recorded.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[1180px] text-left text-sm">
        <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
          <tr>
            <th scope="col" className="px-4 py-3 font-medium">Decision / Action</th>
            <th scope="col" className="px-4 py-3 font-medium">Incident / context</th>
            <th scope="col" className="px-4 py-3 font-medium">Target IP</th>
            <th scope="col" className="px-4 py-3 font-medium">Status</th>
            <th scope="col" className="px-4 py-3 font-medium">Reputation</th>
            <th scope="col" className="px-4 py-3 font-medium">Reason / result</th>
            <th scope="col" className="px-4 py-3 font-medium">Created / expiry</th>
            {showActions ? <th scope="col" className="px-4 py-3 font-medium">Review</th> : null}
          </tr>
        </thead>
        <tbody className="divide-y divide-soc-line/70">
          {actions.map((action) => (
            <tr key={action.id} className="align-top">
              <td className="px-4 py-3">
                <p className="font-mono text-[10px] uppercase text-soc-accent">
                  {action.decision_type ?? action.action_type}
                </p>
                <p className="mt-0.5 font-mono text-[9px] text-soc-faint">{action.id.slice(0, 8)}…</p>
                <p className="mt-0.5 font-mono text-[9px] uppercase text-soc-faint">{action.execution_mode}</p>
              </td>
              <td className="px-4 py-3">
                <p className="font-mono text-[10px] text-soc-text">
                  {action.incident_number ?? (action.incident_id ? action.incident_id.slice(0, 8) : "—")}
                </p>
                <p className="mt-0.5 font-mono text-[9px] text-soc-faint">
                  {[action.detection_source, action.rule_id, action.severity].filter(Boolean).join(" · ") || "No alert context"}
                </p>
                <p className="mt-0.5 font-mono text-[9px] uppercase text-soc-faint">
                  Telegram: {action.telegram_status ?? "disabled"}
                </p>
              </td>
              <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{action.target_ip ?? "—"}</td>
              <td className="px-4 py-3"><StatusBadge status={action.execution_status} /></td>
              <td className="px-4 py-3">
                {action.whitelist?.matched ? (
                  <span className="block font-mono text-[9px] uppercase text-soc-amber">Whitelisted</span>
                ) : action.virustotal ? (
                  <>
                    <span className={`font-mono text-[10px] uppercase ${action.virustotal.reputation === "malicious" ? "text-soc-red" : action.virustotal.reputation === "low_risk" ? "text-soc-green" : "text-soc-amber"}`}>
                      {action.virustotal.reputation}
                    </span>
                    <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                      VT {action.virustotal.malicious_count}/{action.virustotal.threshold} malicious
                    </span>
                  </>
                ) : (
                  <span className="text-[11px] text-soc-faint">—</span>
                )}
              </td>
              <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">{action.error_message ?? action.result ?? action.reason ?? "—"}</td>
              <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                {formatTimestamp(action.created_at)}
                {action.expires_at ? (
                  <span className="mt-0.5 block text-soc-amber">exp {formatTimestamp(action.expires_at)}</span>
                ) : null}
              </td>
              {showActions ? (
                <td className="whitespace-nowrap px-4 py-3">
                  {canExecute && action.execution_status === "pending_approval" ? (
                    <ResponseDecisionButtons decisionId={action.id} />
                  ) : (
                    <span className="text-[11px] text-soc-faint">—</span>
                  )}
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

async function ResponseDashboard({ user }: { user: CurrentUser }) {
  const canManage = user.permissions.includes("policies:manage");
  const canExecute = user.permissions.includes("firewall:execute");

  const [status, pending, recent, counts, expiring] = await Promise.all([
    getResponseStatus(),
    listResponseActions({ execution_status: "pending_approval", page: 1, page_size: 10 }),
    listResponseActions({ page: 1, page_size: 10 }),
    Promise.all([
      listResponseActions({ execution_status: "succeeded", page: 1, page_size: 1 }),
      listResponseActions({ execution_status: "failed", page: 1, page_size: 1 }),
      listResponseActions({ execution_status: "skipped", page: 1, page_size: 1 }),
      listResponseActions({ page: 1, page_size: 1 }),
    ]),
    listExpiringBlocks(3600),
  ]);

  if (!status) {
    return (
      <ErrorState
        title="Response status is unavailable"
        message="The control-plane API could not be reached. Response modes and executions are controlled exclusively by FastAPI."
      />
    );
  }

  const meta = MODE_META[status.mode] ?? MODE_META.dry_run;
  const [succeeded, failed, simulated, total] = counts;

  return (
    <>
      <section className={`rounded-2xl border p-5 ${meta.banner}`} aria-labelledby="response-mode-title">
        <div className="flex flex-wrap items-center gap-3">
          <Zap className="size-6 text-soc-accent" aria-hidden="true" />
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-soc-faint">Active response mode</p>
            <h3 id="response-mode-title" className="soc-gradient-text text-2xl font-bold tracking-tight">
              {meta.label}
            </h3>
          </div>
          <span className="ml-auto flex gap-2">
            <span className={`rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${status.dry_run ? "border-amber-400/30 bg-amber-400/10 text-amber-600" : "border-red-400/30 bg-red-500/10 text-red-600"}`}>
              Backend dry-run: {status.dry_run ? "ON" : "OFF"}
            </span>
            <span className={`rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${status.helper_dry_run ? "border-amber-400/30 bg-amber-400/10 text-amber-600" : "border-soc-line-strong bg-soc-raised text-soc-muted"}`}>
              Helper dry-run: {status.helper_dry_run === null ? "unknown" : status.helper_dry_run ? "ON" : "OFF"}
            </span>
          </span>
        </div>
        <p className="mt-2 max-w-3xl text-xs leading-5 text-soc-muted">{meta.blurb}</p>
        {status.execution_block_reason ? (
          <p className="mt-2 font-mono text-[10px] uppercase tracking-[0.08em] text-soc-amber">
            Execution gate: {status.execution_block_reason}
          </p>
        ) : null}
        {status.mode === "auto_block" ? (
          <div className="mt-3">
            <AutoBlockWarning />
          </div>
        ) : null}
      </section>

      <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        <StatCard label="Total response actions" value={String(total?.total ?? 0)} note="Decisions + executions, all time" icon={Zap} gradient="from-blue-500 to-violet-500" />
        <StatCard label="Successful actions" value={String(succeeded?.total ?? 0)} note="Verified firewall executions" icon={ShieldAlert} gradient="from-emerald-500 to-teal-300" />
        <StatCard label="Failed actions" value={String(failed?.total ?? 0)} note="Execution or verification failures" icon={Flame} gradient="from-red-500 to-rose-400" />
        <StatCard label="Simulated actions" value={String(simulated?.total ?? 0)} note="Dry-run only — nothing executed" icon={CircleDashed} gradient="from-amber-500 to-yellow-400" />
        <StatCard label="Pending approvals" value={String(status.pending_approvals)} note={`Active blocks: ${status.active_blocks}`} icon={Clock} gradient="from-violet-500 to-fuchsia-400" />
        <StatCard label="Expiring within 1 hour" value={String(status.expiring_soon)} note={status.last_successful_action_at ? `Last success ${formatTimestamp(status.last_successful_action_at)}` : "No successful execution yet"} icon={Flame} gradient="from-cyan-500 to-blue-500" />
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="response-mode-controls-title">
        <h3 id="response-mode-controls-title" className="text-sm font-semibold text-soc-text">Response mode controls</h3>
        <p className="mt-1 text-[11px] leading-5 text-soc-faint">
          Administrator-only. AUTO_BLOCK never enables automatically and still requires every
          environment/helper gate to allow execution.
        </p>
        <div className="mt-4">
          <ResponseModeControls currentMode={status.mode} canManage={canManage} />
        </div>
      </section>

      <section className="soc-panel mt-5 p-4" aria-labelledby="manual-response-title">
        <h3 id="manual-response-title" className="text-sm font-semibold text-soc-text">Manual block / unblock</h3>
        <p className="mt-1 text-[11px] leading-5 text-soc-faint">
          Operator/administrator action. Every request is audited; whitelist, protected-IP,
          duplicate, dry-run and helper gates are enforced by FastAPI.
        </p>
        <div className="mt-4">
          <ManualResponseControls canExecute={canExecute} />
        </div>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="pending-approvals-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Clock className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="pending-approvals-title" className="text-sm font-semibold text-soc-text">Pending approvals</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{pending?.total ?? 0} waiting</span>
        </div>
        {!pending ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">Pending approvals are unavailable.</p>
        ) : (
          <ActionRows actions={pending.items} canExecute={canExecute} showActions />
        )}
      </section>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,0.6fr)]">
        <section className="soc-panel overflow-hidden" aria-labelledby="recent-response-title">
          <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
            <Zap className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 id="recent-response-title" className="text-sm font-semibold text-soc-text">Recent response history</h3>
            <Link href="/response-history" className="ml-auto text-[11px] text-soc-accent hover:text-soc-text">
              Full history →
            </Link>
          </div>
          {!recent ? (
            <p className="px-4 py-8 text-center text-xs text-soc-faint">Response history is unavailable.</p>
          ) : (
            <ActionRows actions={recent.items} canExecute={canExecute} showActions={false} />
          )}
        </section>

        <section className="soc-panel overflow-hidden" aria-labelledby="expiring-title">
          <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
            <Flame className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 id="expiring-title" className="text-sm font-semibold text-soc-text">Expiring blocks (1h)</h3>
          </div>
          {!expiring || expiring.items.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-soc-faint">
              {expiring ? "No blocks expire within the next hour." : "Expiring blocks are unavailable."}
            </p>
          ) : (
            <ul className="divide-y divide-soc-line/70">
              {expiring.items.map((block) => (
                <li key={block.blocked_ip_id} className="px-4 py-3">
                  <p className="font-mono text-xs text-soc-text">{block.ip}</p>
                  <p className="mt-0.5 font-mono text-[9px] text-soc-faint">expires {formatTimestamp(block.expires_at)}</p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}

export default async function ResponseCenterPage() {
  const user = await requirePermission("firewall:read");
  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Automated Response Center"
        description="Response controls, approvals, and action history."
        badge="Response engine"
      />
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <ResponseDashboard user={user} />
      </Suspense>
    </>
  );
}
