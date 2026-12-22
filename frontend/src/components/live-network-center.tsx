"use client";

import { useEffect, useRef, useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Download,
  Gauge,
  Monitor,
  Network,
  Plug,
  Server,
  Terminal,
  Upload,
} from "lucide-react";

import { MetricCard } from "@/components/metric-card";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
} from "@/lib/auth-constants";
import type {
  LiveInterface,
  LiveSnapshot,
  NetworkSeriesPoint,
} from "@/services/network";

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "N/A";
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(2)} GB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  if (bytes >= 1_024) return `${(bytes / 1_024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function formatRate(value: number | null | undefined, unit: string): string {
  return value == null ? "N/A" : `${value.toLocaleString(undefined, { maximumFractionDigits: 2 })} ${unit}`;
}

function primaryInterface(snapshot: LiveSnapshot | null): LiveInterface | null {
  if (!snapshot) return null;
  return (
    snapshot.interfaces.find((iface) => iface.name !== "lo" && iface.ipv4) ??
    snapshot.interfaces.find((iface) => iface.name !== "lo") ??
    snapshot.interfaces[0] ??
    null
  );
}

interface BufferPoint {
  t: number;
  rx: number;
  tx: number;
  rxp: number;
  txp: number;
}

function FreshnessBadge({ sampledAt, stale }: { sampledAt: string | null; stale: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  if (!sampledAt) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-400/30 bg-slate-500/10 px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] text-slate-500">
        <span className="size-1.5 rounded-full bg-slate-400" aria-hidden="true" />
        No data yet
      </span>
    );
  }
  const ageSeconds = Math.max(0, Math.round((now - new Date(sampledAt).getTime()) / 1000));
  const mode = stale || ageSeconds > 30 ? "stale" : ageSeconds > 10 ? "delayed" : "fresh";
  const styles = {
    fresh: "border-green-400/30 bg-green-500/10 text-green-600",
    delayed: "border-amber-400/30 bg-amber-500/10 text-amber-600",
    stale: "border-red-400/30 bg-red-500/10 text-red-600",
  }[mode];
  const dot = { fresh: "bg-green-500 status-pulse", delayed: "bg-amber-500", stale: "bg-red-500" }[mode];
  const label = mode === "fresh" ? "Live" : mode === "delayed" ? "Delayed" : "Stale";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${styles}`}
      title={`Sampled at ${sampledAt}`}
    >
      <span className={`size-1.5 rounded-full ${dot}`} aria-hidden="true" />
      {label} · {ageSeconds}s ago
    </span>
  );
}

const HOST_ICONS: Record<string, typeof Server> = {
  ubuntu: Server,
  windows: Monitor,
  kali: Terminal,
};

export function LiveNetworkCenter({ initial }: { initial: LiveSnapshot | null }) {
  const [snapshot, setSnapshot] = useState<LiveSnapshot | null>(initial);
  const [buffer, setBuffer] = useState<BufferPoint[]>([]);
  const [connFilter, setConnFilter] = useState("all");
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      try {
        const response = await fetch("/api/network/live", { cache: "no-store" });
        if (!response.ok) return;
        const data = (await response.json()) as LiveSnapshot;
        if (!alive) return;
        setSnapshot(data);
        const iface = primaryInterface(data);
        const rx = iface?.rx_mbps;
        const tx = iface?.tx_mbps;
        if (rx != null && tx != null) {
          setBuffer((prev) => [
            ...prev.slice(-119),
            {
              t: Date.now(),
              rx,
              tx,
              rxp: iface?.rx_pps ?? 0,
              txp: iface?.tx_pps ?? 0,
            },
          ]);
        }
      } catch {
        // Keep the last snapshot; the freshness badge shows staleness.
      }
    };
    timerRef.current = window.setInterval(() => void tick(), 3000);
    return () => {
      alive = false;
      if (timerRef.current !== null) window.clearInterval(timerRef.current);
    };
  }, []);

  const iface = primaryInterface(snapshot);
  const globalStatus = snapshot?.global_status;
  const globalTone =
    globalStatus?.key === "active"
      ? "border-green-400/30 bg-green-500/10 text-green-600"
      : globalStatus?.key === "degraded"
        ? "border-amber-400/30 bg-amber-500/10 text-amber-600"
        : "border-red-400/30 bg-red-500/10 text-red-600";

  const connections = snapshot?.connections ?? [];
  const filteredConnections = connections.filter((conn) => {
    switch (connFilter) {
      case "tcp":
        return conn.protocol === "TCP";
      case "udp":
        return conn.protocol === "UDP";
      case "listening":
        return conn.state === "LISTEN";
      case "established":
        return conn.state === "ESTABLISHED";
      case "suspicious":
        return ["SYN-SENT", "SYN-RECEIVED", "CLOSE-WAIT"].includes(conn.state ?? "");
      default:
        return true;
    }
  });

  return (
    <section aria-labelledby="live-network-title" className="space-y-5">
      <div className="soc-panel flex flex-wrap items-center gap-3 px-4 py-3">
        <Activity className="size-4 text-soc-accent" aria-hidden="true" />
        <h3 id="live-network-title" className="text-sm font-semibold text-soc-text">
          Live network telemetry
        </h3>
        <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.1em] ${globalTone}`}>
          {globalStatus?.label ?? "Unknown"}
        </span>
        <FreshnessBadge sampledAt={snapshot?.sampled_at ?? null} stale={snapshot?.stale ?? false} />
        <span className="ml-auto hidden text-[11px] text-soc-faint sm:block">
          {snapshot?.collector.status === "ok"
            ? "Interface counters + socket snapshots via restricted helper"
            : snapshot?.collector.detail ?? "Waiting for the first collection…"}
        </span>
      </div>

      {!snapshot ? (
        <p className="soc-panel p-6 text-center text-sm text-soc-muted" role="status">
          Live telemetry unavailable right now. The collector retries automatically every 3 seconds;
          stored security events below remain fully available.
        </p>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Download speed" value={formatRate(iface?.rx_mbps, "Mbps")} note={iface ? `Interface ${iface.name} · sampled ${snapshot.stale ? "stale" : "live"}` : "No interface data"} icon={ArrowDownToLine} tone="cyan" />
            <MetricCard label="Upload speed" value={formatRate(iface?.tx_mbps, "Mbps")} note="From counter deltas between samples" icon={ArrowUpFromLine} tone="green" />
            <MetricCard label="Incoming packets" value={formatRate(iface?.rx_pps, "pkt/s")} note="Received packet rate" icon={Download} tone="amber" />
            <MetricCard label="Outgoing packets" value={formatRate(iface?.tx_pps, "pkt/s")} note="Transmitted packet rate" icon={Upload} tone="red" />
            <MetricCard label="Total received" value={formatBytes(iface?.rx_bytes)} note={`${(iface?.rx_packets ?? 0).toLocaleString()} packets received`} icon={Gauge} tone="cyan" />
            <MetricCard label="Total transmitted" value={formatBytes(iface?.tx_bytes)} note={`${(iface?.tx_packets ?? 0).toLocaleString()} packets sent`} icon={Gauge} tone="green" />
            <MetricCard label="Link utilization" value={iface?.utilization_pct != null ? `${iface.utilization_pct}%` : "N/A"} note={iface?.speed_mbps ? `Of ${iface.speed_mbps} Mbps link` : "Link speed unknown on this interface"} icon={Network} tone="amber" />
            <MetricCard label="Interface state" value={iface?.operstate ? iface.operstate.toUpperCase() : "N/A"} note={iface ? `${iface.name} · ${iface.ipv4 ?? "no IPv4"} · MTU ${iface.mtu ?? "—"}` : "No interface sampled"} icon={Plug} tone="red" />
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            <div className="soc-panel p-4">
              <h4 className="text-sm font-semibold text-soc-text">Bandwidth (Mbps)</h4>
              <p className="mt-0.5 text-[11px] text-soc-faint">Rolling live samples · updates every 3s</p>
              <div className="mt-3 h-56">
                {buffer.length >= 2 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={buffer} margin={{ top: 5, right: 12, left: 0, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="t" tickFormatter={(v: number) => new Date(v).toLocaleTimeString("en-GB")} tick={{ fontSize: 10 }} minTickGap={40} />
                      <YAxis tick={{ fontSize: 10 }} width={52} />
                      <Tooltip labelFormatter={(label: unknown) => new Date(Number(label)).toLocaleTimeString("en-GB")} />
                      <Legend />
                      <Area type="monotone" dataKey="rx" name="Download Mbps" stroke="#0891b2" fill="#0891b2" fillOpacity={0.25} strokeWidth={2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="tx" name="Upload Mbps" stroke="#7c3aed" fill="#7c3aed" fillOpacity={0.25} strokeWidth={2} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <p className="flex h-full items-center justify-center text-xs text-soc-faint">Collecting samples — rates appear after the second sample (~3s).</p>
                )}
              </div>
            </div>
            <div className="soc-panel p-4">
              <h4 className="text-sm font-semibold text-soc-text">Packets per second</h4>
              <p className="mt-0.5 text-[11px] text-soc-faint">Rolling live samples · updates every 3s</p>
              <div className="mt-3 h-56">
                {buffer.length >= 2 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={buffer} margin={{ top: 5, right: 12, left: 0, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="t" tickFormatter={(v: number) => new Date(v).toLocaleTimeString("en-GB")} tick={{ fontSize: 10 }} minTickGap={40} />
                      <YAxis tick={{ fontSize: 10 }} width={52} />
                      <Tooltip labelFormatter={(label: unknown) => new Date(Number(label)).toLocaleTimeString("en-GB")} />
                      <Legend />
                      <Area type="monotone" dataKey="rxp" name="Incoming pkt/s" stroke="#2563eb" fill="#2563eb" fillOpacity={0.25} strokeWidth={2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="txp" name="Outgoing pkt/s" stroke="#16a34a" fill="#16a34a" fillOpacity={0.25} strokeWidth={2} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <p className="flex h-full items-center justify-center text-xs text-soc-faint">Collecting samples — packet rates appear after the second sample (~3s).</p>
                )}
              </div>
            </div>
          </div>

          <div className="soc-panel overflow-hidden">
            <div className="border-b border-soc-line px-4 py-3">
              <h4 className="text-sm font-semibold text-soc-text">Network interfaces</h4>
              <p className="mt-0.5 text-[11px] text-soc-faint">Data source: Ubuntu kernel counters (/proc/net/dev + /sys/class/net) via the restricted helper.</p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[1080px] text-left text-sm">
                <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <tr>
                    {["Interface", "MAC", "MTU", "IPv4", "State", "Link", "RX bytes", "TX bytes", "RX pkts", "TX pkts", "Errors RX/TX", "Dropped RX/TX", "Down", "Up", "Util"].map((h) => (
                      <th key={h} scope="col" className="px-3 py-3 font-medium">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-line/70">
                  {snapshot.interfaces.map((entry) => (
                    <tr key={entry.name ?? "?"}>
                      <td className="px-3 py-2.5 font-mono text-[11px] font-medium text-soc-text">{entry.name}</td>
                      <td className="px-3 py-2.5 font-mono text-[10px] text-soc-muted">{entry.mac ?? "—"}</td>
                      <td className="px-3 py-2.5 text-xs text-soc-muted">{entry.mtu ?? "—"}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{entry.ipv4 ?? "—"}</td>
                      <td className="px-3 py-2.5 text-xs capitalize text-soc-muted">{entry.operstate ?? "—"}</td>
                      <td className="px-3 py-2.5 text-xs text-soc-muted">{entry.speed_mbps ? `${entry.speed_mbps} Mbps` : "N/A"}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{formatBytes(entry.rx_bytes)}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{formatBytes(entry.tx_bytes)}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{entry.rx_packets?.toLocaleString() ?? "—"}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{entry.tx_packets?.toLocaleString() ?? "—"}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{entry.rx_errors ?? "—"} / {entry.tx_errors ?? "—"}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-soc-muted">{entry.rx_dropped ?? "—"} / {entry.tx_dropped ?? "—"}</td>
                      <td className="px-3 py-2.5 text-xs text-soc-text">{formatRate(entry.rx_mbps, "Mbps")}</td>
                      <td className="px-3 py-2.5 text-xs text-soc-text">{formatRate(entry.tx_mbps, "Mbps")}</td>
                      <td className="px-3 py-2.5 text-xs text-soc-muted">{entry.utilization_pct != null ? `${entry.utilization_pct}%` : "N/A"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="soc-panel overflow-hidden">
            <div className="flex flex-wrap items-center gap-3 border-b border-soc-line px-4 py-3">
              <div>
                <h4 className="text-sm font-semibold text-soc-text">Active connections</h4>
                <p className="mt-0.5 text-[11px] text-soc-faint">
                  Socket snapshot from /proc/net — point-in-time state, not per-packet tracking. Showing {filteredConnections.length} of {connections.length}.
                </p>
              </div>
              <select
                value={connFilter}
                onChange={(event) => setConnFilter(event.target.value)}
                aria-label="Filter connections"
                className="ml-auto rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none"
              >
                <option value="all">All connections</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP sockets</option>
                <option value="listening">Listening ports</option>
                <option value="established">Established</option>
                <option value="suspicious">Suspicious (SYN bursts)</option>
              </select>
            </div>
            <div className="max-h-96 overflow-auto">
              <table className="w-full min-w-[820px] text-left text-sm">
                <thead className="sticky top-0 bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <tr>
                    {["Protocol", "Local address", "Remote address", "State", "Process"].map((h) => (
                      <th key={h} scope="col" className="px-4 py-3 font-medium">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-line/70">
                  {filteredConnections.slice(0, 100).map((conn, index) => (
                    <tr key={index}>
                      <td className="px-4 py-2.5 font-mono text-[11px] font-semibold text-soc-text">{conn.protocol}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-soc-muted">{conn.local_ip}:{conn.local_port}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-soc-muted">{conn.remote_ip}:{conn.remote_port}</td>
                      <td className="px-4 py-2.5">
                        <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${
                          conn.state === "ESTABLISHED"
                            ? "border-green-400/30 bg-green-500/10 text-green-600"
                            : conn.state === "LISTEN"
                              ? "border-blue-400/30 bg-blue-500/10 text-blue-600"
                              : conn.state === "UNCONNECTED"
                                ? "border-slate-400/30 bg-slate-500/10 text-slate-500"
                                : "border-amber-400/30 bg-amber-500/10 text-amber-600"
                        }`}>
                          {conn.state ?? "—"}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-xs text-soc-muted">{conn.process ?? "—"}</td>
                    </tr>
                  ))}
                  {filteredConnections.length === 0 ? (
                    <tr><td colSpan={5} className="px-4 py-8 text-center text-xs text-soc-faint">No connections match this filter in the current snapshot.</td></tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          </div>

          <div className="soc-panel p-4">
            <h4 className="text-sm font-semibold text-soc-text">Lab topology</h4>
            <p className="mt-0.5 text-[11px] text-soc-faint">Known lab relationships only — not a network discovery scan. Host status comes from live TCP/SSH probes.</p>
            <div className="mt-4 flex flex-col items-stretch gap-3 lg:flex-row lg:items-center">
              {snapshot.hosts.map((host, index) => {
                const Icon = HOST_ICONS[host.key] ?? Server;
                return (
                  <div key={host.key} className="flex flex-col items-stretch gap-3 lg:flex-row lg:items-center">
                    {index > 0 ? (
                      <div className="hidden items-center lg:flex" aria-hidden="true">
                        <span className="h-0.5 w-10 border-t-2 border-dashed border-soc-line-strong" />
                        <span className="px-1 font-mono text-[9px] uppercase tracking-wide text-soc-faint">
                          {host.key === "kali" ? "attack path" : "SSH tunnel"}
                        </span>
                        <span className="h-0.5 w-10 border-t-2 border-dashed border-soc-line-strong" />
                      </div>
                    ) : null}
                    <div className="soc-panel min-w-0 flex-1 p-4">
                      <div className="flex items-center gap-3">
                        <span className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-soc-accent/20 bg-soc-accent/10 text-soc-accent">
                          <Icon className="size-5" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold text-soc-text">{host.name}</p>
                          <p className="font-mono text-[10px] text-soc-faint">{host.ip ?? "IP unknown"} · {host.os}</p>
                        </div>
                        <span className={`ml-auto inline-flex shrink-0 rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${
                          host.status === "Reachable"
                            ? "border-green-400/30 bg-green-500/10 text-green-600"
                            : host.status === "Unreachable"
                              ? "border-red-400/30 bg-red-500/10 text-red-600"
                              : "border-slate-400/30 bg-slate-500/10 text-slate-500"
                        }`}>
                          {host.status}
                        </span>
                      </div>
                      <p className="mt-2 text-[11px] leading-4 text-soc-muted">{host.detail}</p>
                      <p className="mt-1 font-mono text-[10px] text-soc-faint">
                        {host.response_ms != null ? `${host.response_ms} ms response` : "No probe response"}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
            <p className="mt-3 text-[10px] text-soc-faint">
              Windows ↔ Ubuntu: LAN + SSH tunnel (Wazuh 55000/9200 stay on Ubuntu loopback). Kali → Ubuntu: authorized lab attack path only.
            </p>
          </div>

          <div className="soc-panel overflow-hidden">
            <div className="border-b border-soc-line px-4 py-3">
              <h4 className="text-sm font-semibold text-soc-text">Service ports</h4>
              <p className="mt-0.5 text-[11px] text-soc-faint">
                Passive TCP/HTTP probes from the control plane. “Auth required” means the service responded and asked for credentials — it is online.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                  <tr>
                    {["Service", "Port", "Host", "Monitoring source", "Status", "Response"].map((h) => (
                      <th key={h} scope="col" className="px-4 py-3 font-medium">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-line/70">
                  {snapshot.ports.map((port) => (
                    <tr key={`${port.name}-${port.port}`}>
                      <td className="px-4 py-2.5 text-xs font-medium text-soc-text">{port.name}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-soc-muted">{port.port}/{port.protocol}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-soc-muted">{port.host}</td>
                      <td className="px-4 py-2.5 text-xs text-soc-muted">{port.source}</td>
                      <td className="px-4 py-2.5">
                        <span
                          title={port.detail}
                          className={`inline-flex whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${
                            port.status.startsWith("Online")
                              ? "border-green-400/30 bg-green-500/10 text-green-600"
                              : port.status === "Warning"
                                ? "border-amber-400/30 bg-amber-500/10 text-amber-600"
                                : port.status === "Offline"
                                  ? "border-red-400/30 bg-red-500/10 text-red-600"
                                  : "border-slate-400/30 bg-slate-500/10 text-slate-500"
                          }`}
                        >
                          {port.status}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-soc-muted">{port.response_ms != null ? `${port.response_ms} ms` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

export function NetworkTimeseriesChart({ data }: { data: NetworkSeriesPoint[] }) {
  if (!data.length) {
    return <p className="flex h-56 items-center justify-center text-xs text-soc-faint">No Suricata events in this window yet.</p>;
  }
  return (
    <div className="h-64">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 5, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
          <XAxis dataKey="ts" tickFormatter={(v: string) => v.slice(5, 16).replace("T", " ")} tick={{ fontSize: 10 }} minTickGap={36} />
          <YAxis tick={{ fontSize: 10 }} width={44} />
          <Tooltip />
          <Legend />
          <Area type="monotone" dataKey="tcp" name="TCP" stackId="1" stroke="#0891b2" fill="#0891b2" fillOpacity={0.55} isAnimationActive={false} />
          <Area type="monotone" dataKey="udp" name="UDP" stackId="1" stroke="#7c3aed" fill="#7c3aed" fillOpacity={0.55} isAnimationActive={false} />
          <Area type="monotone" dataKey="other" name="Other" stackId="1" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.55} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

/** Downloads the filtered-period alerts CSV via the existing reports export. */
export function NetworkCsvExportButton({ hours }: { hours: number }) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const run = async () => {
    setPending(true);
    setMessage(null);
    try {
      const response = await fetch("/api/reports/export/csv", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ report_type: "alerts", range_hours: hours }),
      });
      if (!response.ok) {
        setMessage("Export failed — try the Reports page.");
        return;
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "air-network-events.csv";
      link.click();
      URL.revokeObjectURL(url);
      setMessage("CSV downloaded.");
    } catch {
      setMessage("Export failed — control plane unreachable.");
    } finally {
      setPending(false);
    }
  };

  return (
    <span className="flex flex-col items-start gap-1">
      <button type="button" className="btn btn-secondary" disabled={pending} onClick={() => void run()}>
        <Download className="size-3.5" aria-hidden="true" />
        {pending ? "Exporting…" : "Export CSV"}
      </button>
      {message ? <span className="text-[10px] text-soc-faint">{message}</span> : null}
    </span>
  );
}
