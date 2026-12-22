import { formatTimestamp } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Crosshair, Flame, Globe, ShieldAlert } from "lucide-react";

import { SeverityBadge, StatusBadge } from "@/components/badges";
import { PageHeader } from "@/components/page-header";
import { StatCard } from "@/components/stat-card";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/state-panels";
import { requirePermission } from "@/lib/auth";
import { getIpInvestigation } from "@/services/investigation";

export const metadata: Metadata = {
  title: "IP Investigation",
};

type SearchParams = Record<string, string | string[] | undefined>;

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";


async function IpDashboard({ address }: { address?: string }) {
  if (!address) {
    return (
      <EmptyState
        title="Investigate an IP address"
        message="Enter an IPv4 or IPv6 address above to see locally observed alerts, incidents, response actions and current project-managed firewall status. Nothing is blocked automatically by opening this page."
      />
    );
  }

  const result = await getIpInvestigation(address);
  if (!result) {
    return (
      <ErrorState
        title="IP investigation failed"
        message="The address may be invalid, or the control-plane API could not be reached. Valid IPv4/IPv6 addresses are checked by the backend."
      />
    );
  }

  const maxCategory = Math.max(1, ...result.categories.map((entry) => entry.count));

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Classification" value={result.classification} note={result.is_protected ? `Protected: ${result.protection_reason ?? "yes"}` : "Not in protected configuration"} icon={Globe} gradient="from-blue-500 to-violet-500" />
        <StatCard label="Related alerts" value={String(result.alert_count)} note={`First seen ${formatTimestamp(result.first_seen)}`} icon={Crosshair} gradient="from-cyan-500 to-blue-500" />
        <StatCard label="Related incidents" value={String(result.incident_count)} note={`Last seen ${formatTimestamp(result.last_seen)}`} icon={ShieldAlert} gradient="from-violet-500 to-fuchsia-400" />
        <StatCard label="Firewall status" value={result.firewall_blocked ? "Blocked" : "Not blocked"} note={result.firewall_block_expires_at ? `Expires ${formatTimestamp(result.firewall_block_expires_at)}` : "No active project-managed block"} icon={Flame} gradient="from-orange-500 to-amber-400" />
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]">
        <section className="soc-panel p-4" aria-labelledby="ip-categories-title">
          <h3 id="ip-categories-title" className="text-sm font-semibold text-soc-text">Observed attack categories</h3>
          {result.categories.length === 0 ? (
            <p className="mt-4 text-xs text-soc-faint">No alerts observed for this address.</p>
          ) : (
            <ul className="mt-4 space-y-3">
              {result.categories.map((entry) => (
                <li key={entry.category}>
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-soc-text">{entry.category}</span>
                    <span className="font-mono text-soc-faint">{entry.count}</span>
                  </div>
                  <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-soc-line">
                    <div
                      className="h-full bg-gradient-to-r from-blue-500 via-violet-500 to-cyan-400"
                      style={{ width: `${(entry.count / maxCategory) * 100}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-4 border-t border-soc-line pt-3 text-[11px] leading-5 text-soc-faint">
            Classification is descriptive only. An address appearing here is not automatically
            malicious, and private lab addresses are never sent to external services.
          </p>
        </section>

        <section className="soc-panel p-4" aria-labelledby="ip-incidents-title">
          <h3 id="ip-incidents-title" className="text-sm font-semibold text-soc-text">Related incidents</h3>
          {result.related_incidents.length === 0 ? (
            <p className="mt-4 text-xs text-soc-faint">No incidents reference this address yet.</p>
          ) : (
            <ul className="mt-3 divide-y divide-soc-line/70">
              {result.related_incidents.map((incident) => (
                <li key={incident.id} className="flex items-center gap-3 py-3">
                  <SeverityBadge severity={incident.severity} />
                  <span className="min-w-0 flex-1">
                    <Link href={`/incidents/${incident.id}`} className="block truncate text-xs font-medium text-soc-text hover:text-soc-accent">
                      {incident.incident_number ?? incident.title}
                    </Link>
                    <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">
                      {incident.status} · {incident.alert_count} alert(s) · {formatTimestamp(incident.created_at)}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ip-alerts-title">
        <div className="border-b border-soc-line px-4 py-3">
          <h3 id="ip-alerts-title" className="text-sm font-semibold text-soc-text">Recent alerts for {result.ip}</h3>
        </div>
        {result.recent_alerts.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">No stored alerts from this address.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Timestamp</th>
                  <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                  <th scope="col" className="px-4 py-3 font-medium">Rule</th>
                  <th scope="col" className="px-4 py-3 font-medium">Description</th>
                  <th scope="col" className="px-4 py-3 font-medium">Destination</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {result.recent_alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(alert.alert_timestamp)}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={alert.severity} /></td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{alert.rule_id}</td>
                    <td className="px-4 py-3">
                      <Link href={`/alerts?alert=${alert.id}`} className="text-xs font-medium text-soc-text hover:text-soc-accent">
                        {alert.rule_description}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{alert.destination_ip ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ip-responses-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <h3 id="ip-responses-title" className="text-sm font-semibold text-soc-text">Related response actions</h3>
          <Link href="/response-history" className="ml-auto text-[11px] text-soc-accent hover:text-soc-text">
            Full history →
          </Link>
        </div>
        {result.response_actions.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-soc-faint">No response actions target this address.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">Decision</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Executed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {result.response_actions.map((action) => (
                  <tr key={action.id}>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{action.action_type}</td>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{action.decision_type ?? "—"}</td>
                    <td className="px-4 py-3"><StatusBadge status={action.execution_status} /></td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(action.executed_at)}</td>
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

export default async function IpInvestigationPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  await requirePermission("incidents:read");
  const params = await searchParams;
  const address = typeof params.address === "string" ? params.address.trim() : undefined;

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="IP investigation"
        description="Everything we know about one IP address."
        badge="Investigation"
      />
      <section className="soc-panel mb-5 p-4" aria-labelledby="ip-search-title">
        <h3 id="ip-search-title" className="text-sm font-semibold text-soc-text">Look up an address</h3>
        <form method="get" action="/ip-investigation" className="mt-3 flex flex-wrap items-end gap-3">
          <div className="min-w-64 flex-1">
            <label htmlFor="address" className="mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              IPv4 or IPv6 address
            </label>
            <input id="address" name="address" type="text" required placeholder="203.0.113.66" defaultValue={address ?? ""} className={inputClass} />
          </div>
          <button type="submit" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/15">
            Investigate
          </button>
        </form>
      </section>
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <IpDashboard address={address} />
      </Suspense>
    </>
  );
}
