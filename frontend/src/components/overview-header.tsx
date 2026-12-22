"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { RefreshCw } from "lucide-react";

export interface OverviewHeaderRange {
  hours: number;
  label: string;
}

export function OverviewHeader({
  rangeHours,
  ranges,
  lastUpdated,
  liveLabel,
}: {
  rangeHours: number;
  ranges: readonly OverviewHeaderRange[];
  lastUpdated: string;
  liveLabel: "Live" | "Connecting" | "Reconnecting" | "Offline" | "Error";
}) {
  const router = useRouter();
  const [refreshing, setRefreshing] = useState(false);

  const refresh = () => {
    setRefreshing(true);
    router.refresh();
    window.setTimeout(() => setRefreshing(false), 600);
  };

  return (
    <section className="soc-panel mb-5 flex flex-col gap-4 p-4 sm:p-5" aria-labelledby="overview-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="soc-kicker">SOC console</p>
          <h2 id="overview-title" className="mt-1 text-[22px] font-semibold leading-tight tracking-[-0.02em] text-soc-text sm:text-2xl">
            Security Overview
          </h2>
          <p className="mt-1 max-w-2xl text-sm leading-6 text-soc-muted">
            Monitor network activity, web security, threats, and infrastructure health.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] ${
              liveLabel === "Live"
                ? "border-green-400/30 bg-green-500/10 text-green-600"
                : liveLabel === "Connecting" || liveLabel === "Reconnecting"
                  ? "border-amber-400/30 bg-amber-500/10 text-amber-600"
                  : "border-red-400/30 bg-red-500/10 text-red-600"
            }`}
            title={`WebSocket ${liveLabel}`}
          >
            <span className={`size-1.5 rounded-full ${liveLabel === "Live" ? "bg-green-500 status-pulse" : liveLabel === "Connecting" || liveLabel === "Reconnecting" ? "bg-amber-500" : "bg-red-500"}`} aria-hidden="true" />
            {liveLabel === "Live" ? "Live Monitoring" : liveLabel}
          </span>
          <span className="hidden font-mono text-[10px] text-soc-faint md:block" title={lastUpdated}>
            Updated {lastUpdated}
          </span>
          <button type="button" className="btn btn-secondary" onClick={refresh} disabled={refreshing} title="Refresh Overview data">
            <RefreshCw className={`size-3.5 ${refreshing ? "animate-spin" : ""}`} aria-hidden="true" />
            {refreshing ? "Refreshing" : "Refresh"}
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5" aria-label="Time range">
        {ranges.map((range) => (
          <Link
            key={range.hours}
            href={`/overview?range=${range.hours}`}
            aria-current={range.hours === rangeHours ? "true" : undefined}
            className={`rounded-full border px-3 py-1 text-[11px] font-medium transition hover:-translate-y-px ${
              range.hours === rangeHours
                ? "border-soc-accent/40 bg-blue-500/10 text-soc-accent shadow-sm"
                : "border-soc-line bg-soc-panel text-soc-muted hover:border-soc-line-strong hover:text-soc-text"
            }`}
          >
            {range.label}
          </Link>
        ))}
        <span className="ml-auto font-mono text-[10px] text-soc-faint md:hidden">Updated {lastUpdated}</span>
      </div>
    </section>
  );
}
