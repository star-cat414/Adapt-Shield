import { formatTimestampLong } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import { ShieldCheck, ShieldOff } from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import {
  WhitelistCreateForm,
  WhitelistEntryActions,
} from "@/components/whitelist-panels";
import { requirePermission } from "@/lib/auth";
import { listWhitelist } from "@/services/whitelist";

export const metadata: Metadata = {
  title: "Whitelist",
};


function isExpired(value: string | null): boolean {
  return value !== null && new Date(value).getTime() <= Date.now();
}

async function WhitelistDashboard({ canManage }: { canManage: boolean }) {
  const entries = await listWhitelist();

  if (!entries) {
    return (
      <ErrorState
        title="Whitelist is unavailable"
        message="The control-plane API could not be reached, or the whitelist query failed."
      />
    );
  }

  const active = entries.items.filter(
    (entry) => entry.is_active && !isExpired(entry.expires_at),
  ).length;

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="soc-panel p-4">
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            Total entries
          </p>
          <p className="mt-1 font-mono text-xl text-soc-text">{entries.total}</p>
        </div>
        <div className="soc-panel p-4">
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            Active now
          </p>
          <p className="mt-1 font-mono text-xl text-soc-green">{active}</p>
        </div>
        <div className="soc-panel p-4">
          <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            Suppression policy
          </p>
          <p className="mt-1 text-[11px] leading-5 text-soc-muted">
            Matches force <span className="font-mono text-soc-text">ignore</span> before
            VirusTotal. Never authorizes a block.
          </p>
        </div>
      </div>

      <section className="soc-panel mt-5 p-4" aria-labelledby="whitelist-add-title">
        <h3 id="whitelist-add-title" className="text-sm font-semibold text-soc-text">
          Add entry
        </h3>
        <p className="mt-1 text-[11px] leading-5 text-soc-faint">
          Exact IP or CIDR. A whitelist match suppresses the response recommendation and
          skips the VirusTotal lookup. It can never trigger or authorize a firewall action.
        </p>
        <div className="mt-4">
          <WhitelistCreateForm canManage={canManage} />
        </div>
      </section>

      <section className="soc-panel mt-5 overflow-hidden" aria-labelledby="whitelist-table-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <ShieldCheck className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="whitelist-table-title" className="text-sm font-semibold text-soc-text">
            Whitelist entries
          </h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
            {entries.total} total
          </span>
        </div>
        {entries.items.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">
            No whitelist entries have been created yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Value</th>
                  <th scope="col" className="px-4 py-3 font-medium">Type</th>
                  <th scope="col" className="px-4 py-3 font-medium">Reason</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Expires</th>
                  <th scope="col" className="px-4 py-3 font-medium">Created</th>
                  {canManage ? (
                    <th scope="col" className="px-4 py-3 font-medium">Manage</th>
                  ) : null}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {entries.items.map((entry) => {
                  const expired = isExpired(entry.expires_at);
                  const inEffect = entry.is_active && !expired;
                  return (
                    <tr key={entry.id} className="align-top">
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-text">
                        {entry.value}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] uppercase text-soc-muted">
                        {entry.kind}
                      </td>
                      <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">
                        {entry.reason}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${
                            inEffect
                              ? "border-soc-green/30 bg-soc-green/10 text-soc-green"
                              : "border-soc-line-strong bg-soc-raised text-soc-muted"
                          }`}
                        >
                          {inEffect ? (
                            <ShieldCheck className="size-3" aria-hidden="true" />
                          ) : (
                            <ShieldOff className="size-3" aria-hidden="true" />
                          )}
                          {inEffect ? "active" : expired ? "expired" : "inactive"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                        {formatTimestampLong(entry.expires_at)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                        {formatTimestampLong(entry.created_at)}
                      </td>
                      {canManage ? (
                        <td className="whitespace-nowrap px-4 py-3">
                          <WhitelistEntryActions entry={entry} />
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export default async function WhitelistPage() {
  const user = await requirePermission("whitelist:read");
  const canManage = user.permissions.includes("whitelist:manage");

  return (
    <>
      <PageHeader
        eyebrow="Governance"
        title="IP whitelist"
        description="Trusted IPs that are always ignored. They can never be blocked."
        badge="Suppression only"
      />
      <Suspense fallback={<TableSkeleton rows={6} />}>
        <WhitelistDashboard canManage={canManage} />
      </Suspense>
    </>
  );
}
