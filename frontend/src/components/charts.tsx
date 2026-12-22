"use client";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { useTheme } from "@/components/theme-toggle";
import type {
  DashboardCategoryCount,
  DashboardResponseBucket,
  DashboardTimeBucket,
} from "@/types";

const COLORS = {
  critical: "#DC2626",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#2563EB",
  violet: "#7C3AED",
  cyan: "#0891B2",
  green: "#16A34A",
  red: "#DC2626",
  amber: "#F59E0B",
  gray: "#64748B",
};

/* CSS variables so tooltips follow the active light/dark theme. */
const tooltipStyle = {
  backgroundColor: "var(--color-soc-panel)",
  border: "1px solid var(--color-soc-line)",
  borderRadius: "8px",
  color: "var(--color-soc-text)",
  fontSize: "11px",
} as const;

function formatBucket(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  const sameDay = date.getUTCHours() === 0 && date.getUTCMinutes() === 0;
  return new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "short",
    ...(sameDay ? {} : { hour: "2-digit" }),
    timeZone: "UTC",
  }).format(date);
}

export function AlertsTrendChart({ data }: { data: DashboardTimeBucket[] }) {
  return (
    <div className="h-72 w-full" role="img" aria-label="Alerts over time by severity">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.5} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={{ stroke: "#263354" }}
            tickLine={false}
            minTickGap={24}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          <Area type="monotone" dataKey="critical" stackId="1" stroke={COLORS.critical} fill={COLORS.critical} fillOpacity={0.55} name="Critical" />
          <Area type="monotone" dataKey="high" stackId="1" stroke={COLORS.high} fill={COLORS.high} fillOpacity={0.55} name="High" />
          <Area type="monotone" dataKey="medium" stackId="1" stroke={COLORS.medium} fill={COLORS.medium} fillOpacity={0.45} name="Medium" />
          <Area type="monotone" dataKey="low" stackId="1" stroke={COLORS.low} fill={COLORS.low} fillOpacity={0.45} name="Low" />
          <Line type="monotone" dataKey="total" stroke="#1E293B" strokeWidth={1.5} dot={false} name="Total" />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityDonut({
  counts,
}: {
  counts: { critical: number; high: number; medium: number; low: number; informational?: number };
}) {
  const data = [
    { name: "Critical", value: counts.critical, fill: COLORS.critical },
    { name: "High", value: counts.high, fill: COLORS.high },
    { name: "Medium", value: counts.medium, fill: COLORS.medium },
    { name: "Low", value: counts.low, fill: COLORS.low },
    { name: "Informational", value: counts.informational ?? 0, fill: "#94A3B8" },
  ].filter((entry) => entry.value > 0);
  const total = data.reduce((sum, entry) => sum + entry.value, 0);

  if (total === 0) {
    return <p className="py-10 text-center text-xs text-soc-faint">No alerts in the selected range.</p>;
  }

  return (
    <div className="h-64 w-full" role="img" aria-label="Alert severity distribution">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            innerRadius="62%"
            outerRadius="88%"
            paddingAngle={2}
            stroke="#FFFFFF"
            strokeWidth={2}
          >
            {data.map((entry) => (
              <Cell key={entry.name} fill={entry.fill} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} formatter={(value, name) => [`${value}`, String(name)]} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export function CategoryBarChart({ data }: { data: DashboardCategoryCount[] }) {
  if (data.length === 0) {
    return <p className="py-10 text-center text-xs text-soc-faint">No categorized alerts in the selected range.</p>;
  }
  return (
    <div className="h-64 w-full" role="img" aria-label="Attack categories">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 16, bottom: 0, left: 8 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.5} horizontal={false} />
          <XAxis type="number" tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <YAxis
            type="category"
            dataKey="category"
            tick={{ fill: "#475569", fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            width={150}
          />
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(37,99,235,0.08)" }} />
          <Bar dataKey="count" name="Alerts" radius={[0, 8, 8, 0]} fill={COLORS.violet} maxBarSize={22} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

const INCIDENT_COLORS: Record<string, string> = {
  new: COLORS.amber,
  open: COLORS.low,
  investigating: COLORS.high,
  resolved: COLORS.green,
  closed: COLORS.gray,
};

export function IncidentStatusDonut({ counts }: { counts: Record<string, number> }) {
  const data = Object.entries(counts)
    .filter(([, value]) => value > 0)
    .map(([name, value]) => ({ name, value, fill: INCIDENT_COLORS[name] ?? COLORS.gray }));
  if (data.length === 0) {
    return <p className="py-10 text-center text-xs text-soc-faint">No incidents recorded.</p>;
  }
  return (
    <div className="h-64 w-full" role="img" aria-label="Incident status distribution">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            innerRadius="62%"
            outerRadius="88%"
            paddingAngle={2}
            stroke="#FFFFFF"
            strokeWidth={2}
          >
            {data.map((entry) => (
              <Cell key={entry.name} fill={entry.fill} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} formatter={(value, name) => [`${value}`, String(name)]} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ResponseActivityChart({ data }: { data: DashboardResponseBucket[] }) {
  return (
    <div className="h-64 w-full" role="img" aria-label="Automated response activity">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.5} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={{ stroke: "#263354" }}
            tickLine={false}
            minTickGap={24}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          <Bar dataKey="succeeded" stackId="a" fill={COLORS.green} name="Succeeded" radius={[0, 0, 0, 0]} />
          <Bar dataKey="simulated" stackId="a" fill={COLORS.amber} name="Simulated" />
          <Bar dataKey="pending" stackId="a" fill={COLORS.low} name="Pending" />
          <Bar dataKey="failed" stackId="a" fill={COLORS.red} name="Failed" radius={[6, 6, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}


const INCIDENT_TREND_COLORS: Record<string, string> = {
  new: "#F59E0B",
  open: "#2563EB",
  investigating: "#F97316",
  contained: "#7C3AED",
  resolved: "#16A34A",
  closed: "#64748B",
  false_positive: "#94A3B8",
};

export interface OverviewSourcePoint {
  bucket: string;
  network: number;
  web: number;
  other: number;
}

export function SecurityActivityChart({ data }: { data: OverviewSourcePoint[] }) {
  if (data.length === 0) {
    return <p className="flex h-56 items-center justify-center text-xs text-soc-faint">No security events in this range.</p>;
  }
  return (
    <div className="h-56 w-full" role="img" aria-label="Network and web security events over time">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -16 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.55} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          <Line type="monotone" dataKey="network" name="Network" stroke="#0891B2" strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line type="monotone" dataKey="web" name="Web" stroke="#2563EB" strokeWidth={2} dot={false} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface OverviewTrafficPoint {
  bucket: string;
  inbound: number | null;
  outbound: number | null;
}

export function NetworkTrafficOverviewChart({ data }: { data: OverviewTrafficPoint[] }) {
  const hasTraffic = data.some((point) => point.inbound != null || point.outbound != null);
  if (!hasTraffic) {
    return <p className="flex h-56 items-center justify-center text-xs text-soc-faint">No traffic measurements in this range.</p>;
  }
  return (
    <div className="h-56 w-full" role="img" aria-label="Inbound and outbound network traffic over time">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.55} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} formatter={(value, name) => [`${value} Mbps`, String(name)]} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          <Area type="monotone" dataKey="inbound" name="Inbound" stroke="#0891B2" fill="#0891B2" fillOpacity={0.16} strokeWidth={2} connectNulls isAnimationActive={false} />
          <Area type="monotone" dataKey="outbound" name="Outbound" stroke="#7C3AED" fill="#7C3AED" fillOpacity={0.14} strokeWidth={2} connectNulls isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface OverviewLatencyPoint {
  bucket: string;
  network_ms: number | null;
  web_ms: number | null;
}

export function ResponseTimeChart({ data }: { data: OverviewLatencyPoint[] }) {
  const hasData = data.some((point) => point.network_ms != null || point.web_ms != null);
  if (!hasData) {
    return <p className="flex h-52 items-center justify-center text-xs text-soc-faint">No response-time measurements yet.</p>;
  }
  return (
    <div className="h-52 w-full" role="img" aria-label="Network and web response time over time">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.55} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} unit=" ms" />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} formatter={(value, name) => [`${value ?? "N/A"} ms`, String(name)]} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          <Line type="monotone" dataKey="network_ms" name="Network latency" stroke="#0891B2" strokeWidth={2} dot={false} connectNulls isAnimationActive={false} />
          <Line type="monotone" dataKey="web_ms" name="Web response" stroke="#2563EB" strokeWidth={2} dot={false} connectNulls isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function IncidentTrendChart({
  data,
}: {
  data: Array<Record<string, number | string>>;
}) {
  if (data.length === 0) {
    return <p className="py-10 text-center text-xs text-soc-faint">No incident trend data for this period.</p>;
  }
  return (
    <div className="h-64 w-full" role="img" aria-label="Incident trends by status">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
          <CartesianGrid stroke="#E2E8F0" strokeOpacity={0.5} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: "#64748B", fontSize: 10 }}
            axisLine={{ stroke: "#263354" }}
            tickLine={false}
            minTickGap={24}
          />
          <YAxis tick={{ fill: "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(value) => formatBucket(String(value))} />
          <Legend wrapperStyle={{ fontSize: 11, color: "#64748B" }} />
          {Object.keys(INCIDENT_TREND_COLORS).map((status) => (
            <Bar
              key={status}
              dataKey={status}
              stackId="incidents"
              fill={INCIDENT_TREND_COLORS[status]}
              name={status}
              radius={status === "false_positive" ? [6, 6, 0, 0] : undefined}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}


/** Adapt Shield overview: minimalist area chart (total events, blue) with a
 *  purple critical-events line overlaid. Colours follow the active theme. */
export function AttackActivityChart({ data }: { data: DashboardTimeBucket[] }) {
  const { theme } = useTheme();
  const dark = theme === "dark";
  const line = dark ? "#60A5FA" : "#4F7DF3";
  if (!data.length) {
    return <p className="flex h-56 items-center justify-center text-xs text-soc-faint">No security events in this range.</p>;
  }
  return (
    <div className="h-56 w-full" role="img" aria-label="Security events over time">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -16 }}>
          <defs>
            <linearGradient id="attackActivityFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={line} stopOpacity={dark ? 0.32 : 0.24} />
              <stop offset="100%" stopColor={line} stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke={dark ? "#253146" : "#E8EDF5"} strokeOpacity={dark ? 0.6 : 1} vertical={false} />
          <XAxis
            dataKey="bucket"
            tickFormatter={formatBucket}
            tick={{ fill: dark ? "#94A3B8" : "#64748B", fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis tick={{ fill: dark ? "#94A3B8" : "#64748B", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip
            contentStyle={tooltipStyle}
            labelFormatter={(value) => formatBucket(String(value))}
            formatter={(value, name) => [value, name === "total" ? "Events" : name === "critical" ? "Critical" : name]}
          />
          <Legend wrapperStyle={{ fontSize: 11, color: dark ? "#94A3B8" : "#64748B" }} />
          <Area
            type="monotone"
            dataKey="total"
            name="Events"
            stroke={line}
            fill="url(#attackActivityFill)"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="critical"
            name="Critical"
            stroke="#8B7CF6"
            strokeWidth={1.5}
            dot={false}
            isAnimationActive={false}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
