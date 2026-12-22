import { formatTimestampLong } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { CircleDashed, Flame, Radar, ShieldAlert } from "lucide-react";

import {
  BlockIpForm,
  TestConnectionButton,
  UnblockIpButton,
} from "@/components/firewall-panels";
import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { requirePermission } from "@/lib/auth";
import {
  getFirewallHealth,
  getFirewallStatus,
  listBlockedIPs,
  listFirewallActions,
} from "@/services/firewall";
import type { CurrentUser } from "@/types";

export const metadata: Metadata = {
  title: "Firewall",
};


async function FirewallDashboard({ user }: { user: CurrentUser }) {
  const canExecute = user.permissions.includes("firewall:execute");
  const [health, status, blocked, activeBlocked, actions] = await Promise.all([
    getFirewallHealth(),
    getFirewallStatus(),
    listBlockedIPs({ page: 1, page_size: 20 }),
    listBlockedIPs({ status: "active", page: 1, page_size: 1 }),
    listFirewallActions({ page: 1, page_size: 10 }),
  ]);

  if (!health) {
    return (
      <section className="soc-panel p-6">
        <div className="flex items-start gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-amber/20 bg-soc-amber/10 text-soc-amber">
            <CircleDashed className="size-4" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-soc-text">Firewall status is unavailable</h3>
            <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">
              The control-plane API could not be reached. Firewall operations are only ever
              performed by the backend through the restricted Ubuntu helper over verified SSH.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const sshLabel = !health.enabled
    ? "Disabled"
    : !health.configured
      ? "Not configured"
      : health.reachable
        ? "Reachable"
        : "Unreachable";
  const dryRun = health.dry_run;

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Ubuntu SSH connection"
          value={sshLabel}
          note={health.detail ?? health.error_category ?? "—"}
          icon={Radar}
          tone={health.reachable ? "green" : "amber"}
        />
        <MetricCard
          label="UFW firewall"
          value={health.ufw_active === null ? "Unknown" : health.ufw_active ? "Active" : "Inactive"}
          note={`Checked ${formatTimestampLong(health.checked_at)}`}
          icon={ShieldAlert}
          tone={health.ufw_active ? "green" : "amber"}
        />
        <MetricCard
          label="Mode"
          value={dryRun ? "Dry-run" : "Live execution"}
          note={
            health.helper_dry_run === null
              ? "Helper dry-run state unknown"
              : `Ubuntu helper dry-run: ${health.helper_dry_run ? "on" : "off"}`
          }
          icon={Flame}
          tone={dryRun ? "amber" : "red"}
        />
        <MetricCard
          label="Active blocked IPs"
          value={String(activeBlocked?.total ?? 0)}
          note="Records in PostgreSQL (project-managed rules)"
          icon={CircleDashed}
          tone="cyan"
        />
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="firewall-connection-title">
        <div className="flex flex-wrap items-start gap-3">
          <div className="min-w-0 flex-1">
            <h3 id="firewall-connection-title" className="text-sm font-semibold text-soc-text">
              Connection detail
            </h3>
            <p className="mt-1 text-xs leading-5 text-soc-muted">
              SSH: <span className="text-soc-text">{sshLabel}</span> · Enabled:{" "}
              {health.enabled ? "yes" : "no"} · Configured: {health.configured ? "yes" : "no"} ·
              Backend dry-run: {dryRun ? "on (simulations only)" : "off"} · Helper dry-run:{" "}
              {health.helper_dry_run === null ? "unknown" : health.helper_dry_run ? "on" : "off"}
            </p>
            {health.error_category ? (
              <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.08em] text-soc-amber">
                {health.error_category}
              </p>
            ) : null}
          </div>
          {canExecute ? <TestConnectionButton /> : null}
        </div>
        {!health.enabled || !health.configured ? (
          <p className="mt-3 text-[11px] leading-5 text-soc-faint">
            Firewall operations are unavailable until the backend SSH configuration is complete
            and `UBUNTU_FIREWALL_ENABLED` is turned on. No credentials are shown here.
          </p>
        ) : null}
      </section>

      {canExecute && health.enabled && health.configured ? (
        <section className="soc-panel mt-5 p-4" aria-labelledby="manual-block-title">
          <h3 id="manual-block-title" className="text-sm font-semibold text-soc-text">
            Manual block {dryRun ? "(dry-run simulation)" : ""}
          </h3>
          <p className="mt-1 text-[11px] leading-5 text-soc-faint">
            Targets are validated and protected addresses are refused. {dryRun
              ? "Dry-run is on: submitting records a simulation only — no firewall change is made."
              : "Dry-run is off: submitting changes the Ubuntu firewall after verification."}
          </p>
          <div className="mt-4">
            <BlockIpForm dryRun={dryRun} />
          </div>
        </section>
      ) : null}

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="blocked-ips-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ShieldAlert className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="blocked-ips-title" className="text-sm font-semibold text-soc-text">Blocked IP records</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {blocked?.total ?? 0} records
          </span>
        </div>
        {!blocked ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">Blocked IP records are unavailable.</p>
        ) : blocked.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">No blocked IP records yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Reason</th>
                  <th scope="col" className="px-4 py-3 font-medium">Source</th>
                  <th scope="col" className="px-4 py-3 font-medium">Incident</th>
                  <th scope="col" className="px-4 py-3 font-medium">Blocked</th>
                  {canExecute ? <th scope="col" className="px-4 py-3 font-medium">Action</th> : null}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {blocked.items.map((record) => (
                  <tr key={record.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-text">{record.ip_address}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${record.status === "active" ? "border-soc-red/30 bg-soc-red/10 text-soc-red" : "border-soc-line-strong bg-soc-raised text-soc-muted"}`}>
                        {record.status}
                      </span>
                    </td>
                    <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">{record.reason}</td>
                    <td className="px-4 py-3 text-xs text-soc-muted">{record.source}</td>
                    <td className="px-4 py-3 text-xs">
                      {record.incident_id ? (
                        <Link href={`/incidents/${record.incident_id}`} className="text-soc-accent hover:text-soc-text">View</Link>
                      ) : (
                        <span className="text-soc-faint">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(record.blocked_at)}</td>
                    {canExecute ? (
                      <td className="whitespace-nowrap px-4 py-3">
                        {record.status === "active" ? (
                          <UnblockIpButton ip={record.ip_address} dryRun={dryRun} />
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
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="ufw-rules-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Flame className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="ufw-rules-title" className="text-sm font-semibold text-soc-text">UFW rules</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {status ? `${status.total} rules · ${status.active ? "active" : "inactive"}` : "Unavailable"}
          </span>
        </div>
        {!status ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">
            Live UFW status is unavailable (integration disabled, not configured, or unreachable).
          </p>
        ) : status.rules.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">No numbered UFW rules were returned.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">#</th>
                  <th scope="col" className="px-4 py-3 font-medium">To</th>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">From</th>
                  <th scope="col" className="px-4 py-3 font-medium">Comment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {status.rules.map((rule, index) => (
                  <tr key={`${rule.number ?? index}-${rule.from_text}-${rule.to_text}`} className="align-top">
                    <td className="px-4 py-3 font-mono text-[10px] text-soc-faint">{rule.number ?? "—"}</td>
                    <td className="px-4 py-3 font-mono text-[10px] text-soc-muted">{rule.to_text}</td>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{rule.action}</td>
                    <td className="px-4 py-3 font-mono text-[10px] text-soc-muted">{rule.from_text}</td>
                    <td className="px-4 py-3 font-mono text-[10px] text-soc-faint">{rule.comment ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="firewall-actions-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <Radar className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="firewall-actions-title" className="text-sm font-semibold text-soc-text">Recent firewall actions</h3>
        </div>
        {!actions || actions.items.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-soc-muted">No firewall actions have been recorded.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Action</th>
                  <th scope="col" className="px-4 py-3 font-medium">Target IP</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Mode</th>
                  <th scope="col" className="px-4 py-3 font-medium">Result</th>
                  <th scope="col" className="px-4 py-3 font-medium">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {actions.items.map((action) => (
                  <tr key={action.id} className="align-top">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{action.action_type}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-muted">{action.target_ip ?? "—"}</td>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{action.execution_status}</td>
                    <td className="px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">{action.execution_mode}</td>
                    <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">{action.error_message ?? action.result ?? "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestampLong(action.created_at)}</td>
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

function FirewallSkeleton() {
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

export default async function FirewallPage() {
  const user = await requirePermission("firewall:read");

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="Firewall control"
        description="Ubuntu firewall rules. Block or unblock an IP manually."
        badge="Restricted SSH"
      />
      <Suspense fallback={<FirewallSkeleton />}>
        <FirewallDashboard user={user} />
      </Suspense>
      <p className="mt-4 text-[11px] leading-5 text-soc-faint">
        No incident-triggered firewall actions execute automatically from this page; policy decisions remain
        recommendations until execution is approved through the gated response flow. Every attempt is audit-logged.
      </p>
    </>
  );
}
