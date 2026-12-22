"use client";

import { useMemo } from "react";
import Link from "next/link";
import { BellRing } from "lucide-react";

import { SeverityBadge } from "@/components/badges";
import { formatTimestamp } from "@/lib/format";
import type { RealtimeAlertMessage, RealtimeMessage } from "@/lib/realtime-client";
import type { StoredAlertSummary } from "@/types";

interface RecentEventRow {
  id: string;
  timestamp: string;
  sourceIp: string;
  eventType: string;
  source: string;
  severity: string;
  status: string;
  href: string;
}

function sourceLabel(sourceType: string | null, decoder: string | null): string {
  const source = (sourceType ?? "").toLowerCase();
  const decoderName = (decoder ?? "").toLowerCase();
  if (source === "suricata" || decoderName.includes("suricata")) return "Suricata";
  if (source === "nginx" || decoderName.includes("nginx") || decoderName.includes("web")) return "Nginx";
  if (decoderName.includes("ufw") || decoderName.includes("firewall")) return "UFW";
  return "Wazuh";
}

function severityFromLevel(level: number): string {
  if (level >= 12) return "critical";
  if (level >= 8) return "high";
  if (level >= 4) return "medium";
  return "low";
}

function eventTypeLabel(alert: {
  event_type?: string | null;
  alert_category?: string | null;
  rule_description: string;
}): string {
  const raw = alert.event_type?.trim();
  if (raw) return raw.replaceAll("_", " ");
  const category = alert.alert_category?.trim();
  if (category) return category;
  return alert.rule_description;
}

function fromStored(alert: StoredAlertSummary): RecentEventRow {
  return {
    id: alert.id,
    timestamp: alert.alert_timestamp,
    sourceIp: alert.source_ip ?? "—",
    eventType: eventTypeLabel(alert),
    source: sourceLabel(alert.source_type, alert.decoder_name),
    severity: alert.severity,
    status: alert.status,
    href: `/alerts?alert=${alert.id}`,
  };
}

function fromLive(message: RealtimeAlertMessage): RecentEventRow | null {
  if (!message.id || !message.timestamp) return null;
  return {
    id: message.id,
    timestamp: message.timestamp,
    sourceIp: message.source_ip ?? "—",
    eventType: eventTypeLabel({
      event_type: message.event_type,
      alert_category: message.alert_category,
      rule_description: message.rule_description,
    }),
    source: sourceLabel(message.source_type, message.decoder_name),
    severity: severityFromLevel(message.severity_level),
    status: message.status ?? "new",
    href: `/alerts?alert=${message.id}`,
  };
}

export function RecentSecurityEvents({
  initial,
  liveEvents,
}: {
  initial: StoredAlertSummary[];
  liveEvents: RealtimeMessage[];
}) {
  const rows = useMemo<RecentEventRow[]>(() => {
    const byId = new Map<string, RecentEventRow>();
    for (const alert of initial) {
      byId.set(alert.id, fromStored(alert));
    }
    for (const message of liveEvents) {
      if (message.type !== "security_event") continue;
      const row = fromLive(message as RealtimeAlertMessage);
      if (row) byId.set(row.id, row);
    }
    return [...byId.values()]
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, 8);
  }, [initial, liveEvents]);

  return (
    <section className="soc-panel overflow-hidden" aria-labelledby="recent-security-events-title">
      <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
        <BellRing className="size-4 text-soc-accent" aria-hidden="true" />
        <h3 id="recent-security-events-title" className="text-sm font-semibold text-soc-text">
          Recent Security Events
        </h3>
        <span className="ml-auto inline-flex items-center gap-1.5 rounded-full border border-green-400/25 bg-green-500/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-green-600">
          <span className="size-1.5 rounded-full bg-green-500 status-pulse" aria-hidden="true" />
          Live
        </span>
        <Link href="/alerts" className="text-[11px] font-medium text-soc-accent hover:text-soc-text">
          View All Events →
        </Link>
      </div>

      {rows.length === 0 ? (
        <p className="px-4 py-10 text-center text-sm text-soc-muted">No security events available yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-sm">
            <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              <tr>
                <th scope="col" className="px-4 py-3 font-medium">Time</th>
                <th scope="col" className="px-4 py-3 font-medium">Source IP</th>
                <th scope="col" className="px-4 py-3 font-medium">Event Type</th>
                <th scope="col" className="px-4 py-3 font-medium">Detection Source</th>
                <th scope="col" className="px-4 py-3 font-medium">Severity</th>
                <th scope="col" className="px-4 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-line/70">
              {rows.map((row) => (
                <tr key={row.id} className="align-top transition hover:bg-soc-raised/60">
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">
                    <Link href={row.href} className="hover:text-soc-accent">
                      {formatTimestamp(row.timestamp)}
                    </Link>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-soc-text">
                    <Link href={`/alerts?source_ip=${encodeURIComponent(row.sourceIp)}`} className="hover:text-soc-accent">
                      {row.sourceIp}
                    </Link>
                  </td>
                  <td className="max-w-[280px] px-4 py-3">
                    <Link href={row.href} className="block truncate text-xs text-soc-muted hover:text-soc-accent" title={row.eventType}>
                      {row.eventType}
                    </Link>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-xs text-soc-muted">{row.source}</td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={row.severity as never} />
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className="inline-flex rounded-full border border-soc-line-strong bg-soc-raised px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-soc-muted">
                      {row.status.replaceAll("_", " ")}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
