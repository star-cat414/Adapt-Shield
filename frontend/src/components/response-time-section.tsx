"use client";

import { useState } from "react";
import { Activity, Clock3, Globe, Percent, Wifi } from "lucide-react";

import { ChartCard } from "@/components/chart-card";
import { ResponseTimeChart, type OverviewLatencyPoint } from "@/components/charts";
import { formatTimestamp } from "@/lib/format";
import type {
  RealtimeLatencyMessage,
  RealtimeMessage,
} from "@/lib/realtime-client";
import type { LatencyOverviewData, LatencyTarget } from "@/services/network";

const STATUS_STYLES: Record<string, string> = {
  Excellent: "border-green-400/30 bg-green-500/10 text-green-600",
  Good: "border-green-400/30 bg-green-500/10 text-green-600",
  Moderate: "border-amber-400/30 bg-amber-500/10 text-amber-600",
  Slow: "border-orange-400/30 bg-orange-500/10 text-orange-600",
  Critical: "border-red-400/30 bg-red-500/10 text-red-600",
  Offline: "border-red-400/30 bg-red-500/10 text-red-600",
  Unknown: "border-slate-400/30 bg-slate-500/10 text-slate-500",
};

function formatMs(value: number | null | undefined): string {
  return value == null ? "N/A" : `${Math.round(value * 10) / 10} ms`;
}

function targetValue(targets: LatencyTarget[], key: string): LatencyTarget | undefined {
  return targets.find((target) => target.target_key === key);
}

function boxLabel(ts: string): string {
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  const sameDay = date.getUTCHours() === 0 && date.getUTCMinutes() === 0;
  return new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "short",
    ...(sameDay ? {} : { hour: "2-digit" }),
    timeZone: "UTC",
  }).format(date);
}

function buildChartData(
  overview: LatencyOverviewData,
  live: Record<string, RealtimeLatencyMessage>,
): OverviewLatencyPoint[] {
  const buckets = new Map<string, OverviewLatencyPoint>();
  const series = overview.series ?? {};
  const networkSeries = series["ubuntu-icmp"] ?? [];
  const webSeries = series["school-http"] ?? [];

  for (const point of networkSeries) {
    const bucket = boxLabel(point.measured_at);
    buckets.set(bucket, { bucket, network_ms: point.avg_ms ?? point.response_ms, web_ms: null });
  }
  for (const point of webSeries) {
    const bucket = boxLabel(point.measured_at);
    const existing = buckets.get(bucket) ?? { bucket, network_ms: null, web_ms: null };
    existing.web_ms = point.response_ms;
    buckets.set(bucket, existing);
  }

  const liveNetwork = live["ubuntu-icmp"];
  const liveWeb = live["school-http"];
  if (liveNetwork || liveWeb) {
    const stamp = liveNetwork?.measured_at ?? liveWeb?.measured_at ?? new Date().toISOString();
    const bucket = boxLabel(stamp);
    const existing = buckets.get(bucket) ?? { bucket, network_ms: null, web_ms: null };
    if (liveNetwork) existing.network_ms = liveNetwork.avg_ms ?? liveNetwork.response_ms;
    if (liveWeb) existing.web_ms = liveWeb.response_ms;
    buckets.set(bucket, existing);
  }

  return [...buckets.values()].slice(-120);
}

export function ResponseTimeSection({
  overview,
  liveEvents,
}: {
  overview: LatencyOverviewData | null;
  liveEvents: RealtimeMessage[];
}) {
  const [liveByKey, setLiveByKey] = useState<Record<string, RealtimeLatencyMessage>>({});
  const [prevLiveEvents, setPrevLiveEvents] = useState<RealtimeMessage[]>([]);

  if (prevLiveEvents !== liveEvents) {
    setPrevLiveEvents(liveEvents);
    const incoming = liveEvents.filter(
      (message): message is RealtimeLatencyMessage => message.type === "latency_measurement",
    );
    if (incoming.length) {
      const next = { ...liveByKey };
      for (const message of incoming) next[message.target_key] = message;
      setLiveByKey(next);
    }
  }

  const mergedLive = liveByKey;

  const targets = overview?.targets ?? [];
  const network = targetValue(targets, "ubuntu-icmp");
  const web = targetValue(targets, "school-http");
  const liveNetwork = mergedLive["ubuntu-icmp"];
  const liveWeb = mergedLive["school-http"];
  const networkMs = liveNetwork?.avg_ms ?? liveNetwork?.response_ms ?? network?.avg_ms ?? network?.response_ms ?? null;
  const webMs = liveWeb?.response_ms ?? web?.response_ms ?? null;
  const packetLoss = liveNetwork?.packet_loss_pct ?? network?.packet_loss_pct ?? null;
  const availability = overview?.summaries.find((summary) => summary.target_key === "school-http")?.availability_pct ?? null;
  const lastMeasured = liveWeb?.measured_at ?? liveNetwork?.measured_at ?? web?.measured_at ?? network?.measured_at ?? null;
  const chartData = overview ? buildChartData(overview, mergedLive) : [];

  const cards = [
    {
      label: "Network Latency",
      value: formatMs(networkMs),
      note: network ? network.target : "Ubuntu ICMP",
      status: network?.status ?? "Unknown",
      icon: Wifi,
      className: "text-cyan-600 border-cyan-500/20 bg-cyan-500/10",
    },
    {
      label: "Web Response Time",
      value: formatMs(webMs),
      note: web ? `${web.target}${web.http_status_code ? ` · HTTP ${web.http_status_code}` : ""}` : "School portal HTTP",
      status: web?.status ?? "Unknown",
      icon: Globe,
      className: "text-blue-600 border-blue-500/20 bg-blue-500/10",
    },
    {
      label: "Packet Loss",
      value: packetLoss == null ? "N/A" : `${packetLoss}%`,
      note: "Latest Ubuntu ICMP sample",
      status: packetLoss == null ? "Unknown" : packetLoss === 0 ? "Excellent" : packetLoss >= 50 ? "Critical" : "Moderate",
      icon: Activity,
      className: "text-violet-600 border-violet-500/20 bg-violet-500/10",
    },
    {
      label: "Web Availability",
      value: availability == null ? "N/A" : `${availability}%`,
      note: "Successful school HTTP probes in range",
      status: availability == null ? "Unknown" : availability >= 99 ? "Excellent" : availability >= 90 ? "Good" : "Slow",
      icon: Clock3,
      className: "text-green-600 border-green-500/20 bg-green-500/10",
    },
  ];

  return (
    <section className="mt-5" aria-labelledby="response-time-title">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
        <div>
          <h3 id="response-time-title" className="text-sm font-semibold text-soc-text">Live Response Time</h3>
          <p className="mt-0.5 text-[11px] text-soc-faint">
            {overview
              ? `Worker ${overview.worker_status} · every ${overview.interval_seconds}s`
              : "Response-time monitoring unavailable"}
          </p>
        </div>
        <p className="font-mono text-[10px] text-soc-faint">
          {lastMeasured ? `Last measurement ${formatTimestamp(lastMeasured)}` : "No measurements yet"}
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <article key={card.label} className="soc-panel soc-card-hover relative overflow-hidden p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="truncate text-xs font-medium text-soc-muted">{card.label}</p>
                  <p className="mt-1.5 text-[26px] font-semibold leading-none tracking-[-0.03em] text-soc-text">{card.value}</p>
                  <p className="mt-2 truncate text-[11px] text-soc-faint" title={card.note}>{card.note}</p>
                </div>
                <span className={`flex size-9 shrink-0 items-center justify-center rounded-lg border ${card.className}`}>
                  <Icon className="size-[18px]" aria-hidden="true" />
                </span>
              </div>
              <div className="mt-3">
                <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${STATUS_STYLES[card.status] ?? STATUS_STYLES.Unknown}`}>
                  {card.status}
                </span>
              </div>
            </article>
          );
        })}
      </div>

      <ChartCard title="Response Time" subtitle="Network latency vs school web response time (ms)" className="mt-4">
        <ResponseTimeChart data={chartData} />
        {overview ? (
          <p className="mt-2 flex items-center gap-1.5 text-[10px] text-soc-faint">
            <Percent className="size-3" aria-hidden="true" />
            Thresholds: slow above {overview.series_meta.slow_threshold_ms} ms · critical above {overview.series_meta.critical_threshold_ms} ms
          </p>
        ) : null}
      </ChartCard>
    </section>
  );
}
