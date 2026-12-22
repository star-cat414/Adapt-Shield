"use client";
import { formatTimestamp } from "@/lib/format";


import { useState } from "react";
import { useRouter } from "next/navigation";
import { OctagonPause, Play, RefreshCw } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { WazuhSyncStatus } from "@/types";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}


function boolLabel(value: boolean | null | undefined): string {
  if (value === null || value === undefined) return "—";
  return value ? "Open" : "Closed";
}

/**
 * Phase 15 continuous-sync status + runtime controls. Controls render only
 * for users with wazuh:sync; FastAPI still enforces every permission and
 * the scheduler stays off unless started here or via WAZUH_SYNC_ENABLED.
 */
export function WazuhSyncPanel({
  status,
  canSync,
}: {
  status: WazuhSyncStatus | null;
  canSync: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function act(action: "start" | "stop" | "run-once") {
    setPending(action);
    setMessage(null);
    setTone(null);
    try {
      const response = await fetch(`/api/wazuh/sync/${action}`, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({}),
      });
      const payload = (await response.json().catch(() => null)) as
        | { error?: { message?: string }; created?: number; duplicates?: number }
        | null;
      if (!response.ok) {
        setTone("error");
        setMessage(payload?.error?.message ?? "Synchronization control failed.");
        return;
      }
      setTone("ok");
      setMessage(
        action === "run-once"
          ? `Run complete: ${payload?.created ?? 0} new, ${payload?.duplicates ?? 0} duplicates.`
          : action === "start"
            ? "Scheduled synchronization started."
            : "Scheduled synchronization stopped.",
      );
      router.refresh();
    } catch {
      setTone("error");
      setMessage("The control-plane API could not be reached.");
    } finally {
      setPending(null);
    }
  }

  const rows: Array<[string, string]> = status
    ? [
        ["Scheduler (config)", status.scheduler_enabled_by_config ? "Enabled at boot" : "Manual / API start only"],
        ["Scheduler (runtime)", status.scheduler_running ? "Running" : "Stopped"],
        ["Leader instance", status.scheduler_leader ? "This process" : "—"],
        ["Tunnel → Manager port", boolLabel(status.tunnel.manager_port_open)],
        ["Tunnel → Indexer port", boolLabel(status.tunnel.indexer_port_open)],
        ["Interval / lookback", `${status.interval_seconds}s / ${status.lookback_minutes}m`],
        ["Last successful sync", formatTimestamp(status.last_success_at ?? status.ingestion_last_successful_sync_at)],
        ["Last error", status.last_error_category ?? status.ingestion_error_summary ?? "—"],
        ["Consecutive failures", String(status.consecutive_failures)],
        ["Next run", formatTimestamp(status.next_run_at)],
        ["Last run counts", status.last_fetched === null ? "—" : `fetched ${status.last_fetched} · new ${status.last_created ?? 0} · dup ${status.last_duplicates ?? 0}`],
        ["Ingestion (persisted)", status.ingestion_status ?? "—"],
      ]
    : [];

  return (
    <section className="soc-panel mb-5 p-4" aria-labelledby="wazuh-sync-title">
      <div className="flex flex-wrap items-center gap-2">
        <RefreshCw className="size-4 text-soc-accent" aria-hidden="true" />
        <h3 id="wazuh-sync-title" className="text-sm font-semibold text-soc-text">
          Continuous synchronization
        </h3>
        {canSync ? (
          <span className="ml-auto flex flex-wrap gap-2">
            <button
              type="button"
              disabled={pending !== null || status?.scheduler_running}
              onClick={() => void act("start")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-400/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-600 transition hover:bg-emerald-500/20 disabled:opacity-50"
            >
              <Play className="size-3.5" aria-hidden="true" />
              {pending === "start" ? "Starting…" : "Start"}
            </button>
            <button
              type="button"
              disabled={pending !== null || !status?.scheduler_running}
              onClick={() => void act("stop")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-400/30 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-600 transition hover:bg-red-500/20 disabled:opacity-50"
            >
              <OctagonPause className="size-3.5" aria-hidden="true" />
              {pending === "stop" ? "Stopping…" : "Stop"}
            </button>
            <button
              type="button"
              disabled={pending !== null}
              onClick={() => void act("run-once")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-soc-accent/30 bg-soc-accent/10 px-3 py-1.5 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/20 disabled:opacity-50"
            >
              <RefreshCw className={`size-3.5 ${pending === "run-once" ? "animate-spin" : ""}`} aria-hidden="true" />
              {pending === "run-once" ? "Syncing…" : "Run once"}
            </button>
          </span>
        ) : null}
      </div>
      {!status ? (
        <p className="mt-3 text-xs text-soc-faint">Synchronization status is unavailable from the control plane.</p>
      ) : (
        <dl className="mt-4 grid gap-x-6 gap-y-2.5 sm:grid-cols-2 xl:grid-cols-4">
          {rows.map(([label, value]) => (
            <div key={label}>
              <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
              <dd className="mt-0.5 text-xs text-soc-text">{value}</dd>
            </div>
          ))}
        </dl>
      )}
      {message ? (
        <p role="status" className={`mt-3 text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}>
          {message}
        </p>
      ) : null}
      <p className="mt-3 text-[11px] leading-5 text-soc-faint">
        Scheduled sync runs only while started here or enabled with WAZUH_SYNC_ENABLED at
        backend boot. It requires the SSH tunnel (local 55000/9200); tunnel outages retry
        with bounded backoff. One scheduler instance runs at a time.
      </p>
    </section>
  );
}
