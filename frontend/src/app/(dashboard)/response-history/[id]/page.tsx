import { formatTimestampLong } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { ArrowLeft, ScrollText, ShieldAlert } from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { ResponseDecisionButtons } from "@/components/response-panels";
import { StatusBadge } from "@/components/badges";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import {
  getResponseAction,
  getResponseActionAudit,
} from "@/services/dashboard";
import type { CurrentUser } from "@/types";

export const metadata: Metadata = {
  title: "Response detail",
};


function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-soc-line bg-soc-raised px-3 py-2.5">
      <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</p>
      <div className="mt-1 break-words text-xs text-soc-text">{value ?? "—"}</div>
    </div>
  );
}

async function ResponseDetail({
  actionId,
  user,
}: {
  actionId: string;
  user: CurrentUser;
}) {
  const canExecute = user.permissions.includes("firewall:execute");
  const [action, audit] = await Promise.all([
    getResponseAction(actionId),
    getResponseActionAudit(actionId),
  ]);

  if (!action) {
    return (
      <ErrorState
        title="Response action is unavailable"
        message="The action may not exist, or the control-plane API could not be reached. FastAPI remains the only source of response data."
      />
    );
  }

  return (
    <>
      <div className="mb-4">
        <Link
          href="/response-history"
          className="inline-flex items-center gap-1.5 text-[11px] text-soc-accent hover:text-soc-text"
        >
          <ArrowLeft className="size-3.5" aria-hidden="true" />
          Back to response history
        </Link>
      </div>

      <section className="soc-panel p-4" aria-labelledby="response-summary-title">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="response-summary-title" className="text-sm font-semibold text-soc-text">
            Response {action.id.slice(0, 8)}…
          </h3>
          <StatusBadge status={action.execution_status} />
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {action.execution_mode}
          </span>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          <Field
            label="Incident"
            value={
              action.incident_id ? (
                <Link href={`/incidents/${action.incident_id}`} className="text-soc-accent hover:text-soc-text">
                  {action.incident_number ?? action.incident_id}
                </Link>
              ) : (
                "—"
              )
            }
          />
          <Field label="Source IP" value={<span className="font-mono">{action.target_ip ?? "—"}</span>} />
          <Field label="Detection source" value={action.detection_source ?? "—"} />
          <Field label="Rule ID" value={<span className="font-mono">{action.rule_id ?? "—"}</span>} />
          <Field label="Severity" value={action.severity ?? "—"} />
          <Field label="Response decision" value={action.decision_type ?? action.action_type} />
          <Field
            label="VirusTotal"
            value={
              action.virustotal ? (
                <span>
                  <span className="font-mono">
                    {action.virustotal.malicious_count}/{action.virustotal.threshold} malicious
                  </span>{" "}
                  · {action.virustotal.reputation}
                  {action.virustotal.eligible_for_review ? " · eligible for review" : ""}
                  {action.virustotal.source ? ` · ${action.virustotal.source}` : ""}
                </span>
              ) : (
                "not checked"
              )
            }
          />
          <Field
            label="Whitelist"
            value={
              action.whitelist?.matched
                ? `matched${action.whitelist.value ? ` (${action.whitelist.value})` : ""}`
                : "not matched"
            }
          />
          <Field
            label="Approval"
            value={
              action.approved_by_id
                ? `${action.approved_by_id.slice(0, 8)}… · ${formatTimestampLong(action.approved_at)}`
                : "not approved"
            }
          />
          <Field
            label="Firewall result"
            value={action.error_message ?? action.result ?? "—"}
          />
          <Field label="Block expiry" value={formatTimestampLong(action.expires_at)} />
          <Field label="Telegram" value={action.telegram_status ?? "disabled"} />
        </div>

        {canExecute && action.execution_status === "pending_approval" ? (
          <div className="mt-4 rounded-lg border border-soc-line bg-soc-raised px-3 py-3">
            <p className="mb-2 text-[11px] leading-5 text-soc-faint">
              Approval records authorization only. Execution still requires every environment and
              helper gate to allow it.
            </p>
            <ResponseDecisionButtons decisionId={action.id} />
          </div>
        ) : null}

        <p className="mt-4 text-[11px] leading-5 text-soc-faint">
          To unblock a target IP, use the{" "}
          <Link href="/response" className="text-soc-accent hover:text-soc-text">
            manual block / unblock controls
          </Link>
          . Requests are audited and gated by FastAPI.
        </p>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="response-audit-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ScrollText className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="response-audit-title" className="text-sm font-semibold text-soc-text">
            Audit history
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {audit?.total ?? 0} events
          </span>
        </div>
        {!audit || audit.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">
            {audit ? "No audit events recorded for this action." : "Audit history is unavailable."}
          </p>
        ) : (
          <ul className="divide-y divide-soc-line/70">
            {audit.items.map((event) => (
              <li key={event.id} className="px-4 py-3">
                <div className="flex flex-wrap items-baseline gap-2">
                  <p className="font-mono text-[10px] uppercase text-soc-accent">{event.action}</p>
                  <p className="font-mono text-[9px] text-soc-faint">{formatTimestampLong(event.created_at)}</p>
                  <p className="ml-auto font-mono text-[9px] text-soc-faint">
                    {event.actor_username ?? "system"}
                  </p>
                </div>
                {event.details ? (
                  <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap break-words rounded-lg bg-black/30 p-2 font-mono text-[10px] leading-5 text-soc-muted">
                    {JSON.stringify(event.details, null, 2)}
                  </pre>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

export default async function ResponseDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const user = await requirePermission("firewall:read");
  const { id } = await params;
  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Response detail"
        description="Full decision context, reputation, approval, execution result, expiry, Telegram status and audit trail for one response action."
        badge="Response audit"
      />
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <ResponseDetail actionId={id} user={user} />
      </Suspense>
    </>
  );
}
