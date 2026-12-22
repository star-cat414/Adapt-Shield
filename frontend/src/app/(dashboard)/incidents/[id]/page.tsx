import { formatTimestampLong } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { CircleDashed, Radar, ScrollText, ShieldAlert } from "lucide-react";

import { StatusBadge } from "@/components/badges";
import {
  AssociateAlertsForm,
  EditNoteButton,
  EvidenceDeleteButton,
  EvidenceForm,
  IncidentAssignForm,
  IncidentEditForm,
  IncidentNoteForm,
  IncidentStatusForm,
  RemoveAlertButton,
} from "@/components/incident-panels";
import { PageHeader } from "@/components/page-header";
import { requirePermission } from "@/lib/auth";
import { listResponseActions } from "@/services/dashboard";
import { getIncident, listAssignableUsers } from "@/services/incidents";
import type { CurrentUser, TimelineEvent } from "@/types";

export const metadata: Metadata = {
  title: "Incident",
};

const severityStyles: Record<string, string> = {
  critical: "border-soc-red/30 bg-soc-red/10 text-soc-red",
  high: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  medium: "border-soc-accent/30 bg-soc-accent/10 text-soc-accent",
  low: "border-soc-line-strong bg-soc-raised text-soc-muted",
  informational: "border-slate-400/30 bg-slate-400/10 text-slate-600",
};

const statusStyles: Record<string, string> = {
  new: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  open: "border-soc-accent/30 bg-soc-accent/10 text-soc-accent",
  investigating: "border-soc-amber/30 bg-soc-amber/10 text-soc-amber",
  resolved: "border-soc-green/30 bg-soc-green/10 text-soc-green",
  closed: "border-soc-line-strong bg-soc-raised text-soc-muted",
  contained: "border-orange-400/30 bg-orange-500/10 text-orange-600",
  false_positive: "border-slate-400/30 bg-slate-400/10 text-slate-600",
};


function actionLabel(action: string): string {
  return action
    .replace(/^incident\./, "")
    .split(".")
    .join(" ")
    .split("_")
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

function detailSummary(event: TimelineEvent): string | null {
  if (!event.details) {
    return null;
  }
  const parts = Object.entries(event.details)
    .filter(([, value]) => value !== null && value !== undefined)
    .map(([key, value]) => {
      const rendered = Array.isArray(value) ? value.join(", ") : String(value);
      return `${key}: ${rendered.length > 120 ? `${rendered.slice(0, 120)}…` : rendered}`;
    });
  return parts.length ? parts.join(" · ") : null;
}

async function IncidentDetailDashboard({
  incidentId,
  user,
}: {
  incidentId: string;
  user: CurrentUser;
}) {
  const canUpdate = user.permissions.includes("incidents:update");
  const canAssign = user.permissions.includes("incidents:assign");
  const canNote =
    canUpdate || user.roles.some((role) => role.name === "operator");

  const [incident, assignableUsers, responseActions] = await Promise.all([
    getIncident(incidentId),
    canAssign ? listAssignableUsers() : Promise.resolve([]),
    listResponseActions({ incident_id: incidentId, page: 1, page_size: 20 }),
  ]);

  if (!incident) {
    return (
      <section className="soc-panel p-6">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-amber/20 bg-soc-amber/10 text-soc-amber">
            <CircleDashed className="size-4" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-soc-text">Incident not found</h3>
            <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
              This incident does not exist, or the control-plane API could not be reached.
            </p>
            <Link href="/incidents" className="mt-3 inline-block text-xs text-soc-accent hover:text-soc-text">
              ← Back to incidents
            </Link>
          </div>
        </div>
      </section>
    );
  }

  const overview: Array<[string, string]> = [
    ["Incident number", incident.incident_number ?? "—"],
    ["Severity", incident.severity],
    ["Status", incident.status],
    ["Type", incident.incident_type],
    ["Detection source", incident.detection_source ?? "—"],
    ["Protocol", incident.protocol ?? "—"],
    ["Source IP", incident.source_ip ?? "—"],
    ["Destination IP", incident.destination_ip ?? "—"],
    [
      "Assigned user",
      incident.assigned_user
        ? `${incident.assigned_user.username} (${incident.assigned_user.roles.join(", ")})`
        : "Unassigned",
    ],
    ["First seen (UTC)", formatTimestampLong(incident.first_seen)],
    ["Last seen (UTC)", formatTimestampLong(incident.last_seen)],
    ["Resolved at (UTC)", formatTimestampLong(incident.resolved_at)],
    ["Closed at (UTC)", formatTimestampLong(incident.closed_at)],
    ["Created (UTC)", formatTimestampLong(incident.created_at)],
    ["Updated (UTC)", formatTimestampLong(incident.updated_at)],
    ["Associated alerts", String(incident.alert_count)],
    ["Investigation progress", `${incident.progress_pct}%`],
  ];

  return (
    <>
      <section className="soc-panel p-4" aria-labelledby="incident-overview-title">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="incident-overview-title" className="text-sm font-semibold text-soc-text">
            {incident.incident_number ?? "Incident"} overview
          </h3>
          <span className={`ml-auto inline-flex rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${severityStyles[incident.severity] ?? severityStyles.low}`}>
            {incident.severity}
          </span>
          <span className={`inline-flex rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${statusStyles[incident.status] ?? statusStyles.open}`}>
            {incident.status}
          </span>
        </div>

        <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2 xl:grid-cols-4">
          {overview.map(([label, value]) => (
            <div key={label}>
              <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
              <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
            </div>
          ))}
        </dl>

        {incident.description ? (
          <div className="mt-5">
            <h4 className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Description</h4>
            <p className="mt-1 whitespace-pre-wrap text-xs leading-5 text-soc-muted">{incident.description}</p>
          </div>
        ) : null}
        {incident.resolution_summary ? (
          <div className="mt-4 rounded-lg border border-soc-green/20 bg-soc-green/[0.06] p-3">
            <h4 className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-green">Resolution summary</h4>
            <p className="mt-1 whitespace-pre-wrap text-xs leading-5 text-soc-text">{incident.resolution_summary}</p>
          </div>
        ) : null}
      </section>

      {canUpdate || canAssign ? (
        <section className="soc-panel mt-5 p-4" aria-labelledby="incident-actions-title">
          <h3 id="incident-actions-title" className="text-sm font-semibold text-soc-text">
            Incident actions
          </h3>
          {canUpdate ? (
            <div className="mt-4">
              <IncidentStatusForm
                incidentId={incident.id}
                currentStatus={incident.status}
                allowedStatuses={incident.allowed_statuses}
              />
            </div>
          ) : null}
          {canAssign ? (
            <div className="mt-5 border-t border-soc-line pt-4">
              <IncidentAssignForm
                incidentId={incident.id}
                currentAssigneeId={incident.assigned_user_id}
                assignableUsers={assignableUsers}
              />
            </div>
          ) : null}
          {canUpdate ? (
            <div className="mt-5 border-t border-soc-line pt-4">
              <h4 className="mb-3 text-xs font-medium text-soc-text">Edit details</h4>
              <IncidentEditForm incident={incident} />
            </div>
          ) : null}
        </section>
      ) : null}

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="incident-alerts-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Radar className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="incident-alerts-title" className="text-sm font-semibold text-soc-text">
            Associated alerts
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {incident.alerts.length} stored
          </span>
        </div>
        {incident.alerts.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">
            No alerts are associated with this incident yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Description</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source → Destination</th>
                  <th scope="col" className="px-4 py-3 font-medium">Agent</th>
                  {canUpdate ? <th scope="col" className="px-4 py-3 font-medium">Action</th> : null}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {incident.alerts.map((alert) => (
                  <tr key={alert.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(alert.alert_timestamp)}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${severityStyles[alert.severity]}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                      {alert.rule_id}
                      <span className="block text-soc-faint">level {alert.rule_level}</span>
                    </td>
                    <td className="px-4 py-3">
                      <Link href={`/alerts?alert=${alert.id}`} className="max-w-md text-xs font-medium text-soc-text hover:text-soc-accent">
                        {alert.rule_description}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">
                      {alert.source_ip ?? "—"} → {alert.destination_ip ?? "—"}
                    </td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{alert.agent_name ?? "—"}</td>
                    {canUpdate ? (
                      <td className="px-4 py-3">
                        <RemoveAlertButton incidentId={incident.id} alertRef={alert.id} />
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {canUpdate ? (
          <div className="border-t border-soc-line px-4 py-4">
            <AssociateAlertsForm incidentId={incident.id} />
          </div>
        ) : null}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="incident-evidence-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ScrollText className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="incident-evidence-title" className="text-sm font-semibold text-soc-text">Evidence references</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {incident.evidence.length} reference(s)
          </span>
        </div>
        {incident.evidence.length === 0 ? (
          <p className="px-4 py-6 text-center text-xs text-soc-faint">No evidence references recorded yet.</p>
        ) : (
          <ul className="divide-y divide-soc-line/70">
            {incident.evidence.map((item) => (
              <li key={item.id} className="flex items-start gap-3 px-4 py-3">
                <span className="mt-0.5 rounded border border-soc-line bg-soc-raised px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.08em] text-soc-accent">{item.kind}</span>
                <span className="min-w-0 flex-1">
                  <span className="block break-all font-mono text-[11px] text-soc-text">{item.reference}</span>
                  {item.description ? <span className="mt-0.5 block text-xs text-soc-muted">{item.description}</span> : null}
                  <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                    {item.created_by_username ?? "Unknown user"} ? {formatTimestampLong(item.created_at)}
                  </span>
                </span>
                {canUpdate ? <EvidenceDeleteButton incidentId={incident.id} evidenceId={item.id} /> : null}
              </li>
            ))}
          </ul>
        )}
        {canUpdate ? (
          <div className="border-t border-soc-line px-4 py-4">
            <EvidenceForm incidentId={incident.id} />
          </div>
        ) : null}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="incident-response-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ShieldAlert className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="incident-response-title" className="text-sm font-semibold text-soc-text">Response history</h3>
          <Link href="/response-history" className="ml-auto text-[11px] text-soc-accent hover:text-soc-text">
            Full history ?
          </Link>
        </div>
        {!responseActions || responseActions.items.length === 0 ? (
          <p className="px-4 py-6 text-center text-xs text-soc-faint">
            No automated-response actions are linked to this incident.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Decision / Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">Target IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Executed</th>
                  <th scope="col" className="px-4 py-3 font-medium">Expires</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {responseActions.items.map((action) => (
                  <tr key={action.id}>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">
                      {action.decision_type ?? action.action_type}
                      <span className="block text-soc-faint">{action.execution_mode}</span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{action.target_ip ?? "-"}</td>
                    <td className="px-4 py-3"><StatusBadge status={action.execution_status} /></td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(action.executed_at)}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(action.expires_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <section className="soc-panel p-4" aria-labelledby="incident-notes-title">
          <div className="flex items-center gap-2">
            <ScrollText className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 id="incident-notes-title" className="text-sm font-semibold text-soc-text">
              Investigation notes
            </h3>
            <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              Author-editable
            </span>
          </div>
          {incident.notes.length === 0 ? (
            <p className="mt-4 text-xs text-soc-muted">No investigation notes yet.</p>
          ) : (
            <ol className="mt-4 space-y-3">
              {incident.notes.map((note) => (
                <li key={note.id} className="rounded-lg border border-soc-line/80 bg-soc-raised p-3">
                  <p className="flex flex-wrap gap-x-2 text-[10px] text-soc-faint">
                    <span className="font-medium text-soc-text">{note.author_username ?? "Unknown user"}</span>
                    <span className="rounded-full border border-soc-line bg-soc-raised px-1.5 py-0.5 font-mono text-[8px] uppercase tracking-[0.08em] text-soc-accent">{note.kind}</span>
                    <span>{formatTimestampLong(note.created_at)}</span>
                    {canUpdate && (note.author_user_id === user.id || user.roles.some((role) => role.name === "administrator")) ? (
                      <span className="ml-auto">
                        <EditNoteButton incidentId={incident.id} noteId={note.id} currentContent={note.content} />
                      </span>
                    ) : null}
                  </p>
                  <p className="mt-1.5 whitespace-pre-wrap text-xs leading-5 text-soc-muted">{note.content}</p>
                </li>
              ))}
            </ol>
          )}
          {canNote ? (
            <div className="mt-4 border-t border-soc-line pt-4">
              <IncidentNoteForm incidentId={incident.id} />
            </div>
          ) : null}
        </section>

        <section className="soc-panel p-4" aria-labelledby="incident-timeline-title">
          <div className="flex items-center gap-2">
            <Radar className="size-4 text-soc-accent" aria-hidden="true" />
            <h3 id="incident-timeline-title" className="text-sm font-semibold text-soc-text">
              Timeline
            </h3>
            <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              {incident.timeline.length} events
            </span>
          </div>
          {incident.timeline.length === 0 ? (
            <p className="mt-4 text-xs text-soc-muted">No timeline events recorded.</p>
          ) : (
            <ol className="mt-4 space-y-3">
              {incident.timeline.map((event) => (
                <li key={event.id} className="relative pl-4">
                  <span className="absolute left-0 top-1.5 size-1.5 rounded-full bg-soc-accent" aria-hidden="true" />
                  <p className="text-xs font-medium text-soc-text">{actionLabel(event.action)}</p>
                  <p className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.08em] text-soc-faint">
                    {formatTimestampLong(event.created_at)} · {event.actor_username ?? "System"}
                  </p>
                  {detailSummary(event) ? (
                    <p className="mt-1 break-words font-mono text-[10px] leading-4 text-soc-muted">{detailSummary(event)}</p>
                  ) : null}
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </>
  );
}

function IncidentSkeleton() {
  return (
    <div className="animate-pulse space-y-5" aria-hidden="true">
      <div className="h-56 rounded-xl border border-soc-line bg-soc-panel/60" />
      <div className="h-80 rounded-xl border border-soc-line bg-soc-panel/60" />
    </div>
  );
}

export default async function IncidentDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const user = await requirePermission("incidents:read");
  const { id } = await params;

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Incident detail"
        description="Overview, associated alerts, investigation notes and the full incident timeline."
        badge="Lifecycle"
        action={
          <Link
            href="/incidents"
            className="rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text"
          >
            ← All incidents
          </Link>
        }
      />
      <Suspense fallback={<IncidentSkeleton />}>
        <IncidentDetailDashboard incidentId={id} user={user} />
      </Suspense>
    </>
  );
}
