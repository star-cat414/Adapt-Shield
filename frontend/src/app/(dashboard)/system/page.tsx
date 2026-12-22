import type { Metadata } from "next";
import Link from "next/link";
import {
  ArrowRight,
  Database,
  Flame,
  Globe,
  Radar,
  RadioTower,
  Server,
  ShieldCheck,
  Sparkles,
  Terminal,
  type LucideIcon,
} from "lucide-react";

import { formatTimestamp } from "@/lib/format";
import { requirePermission } from "@/lib/auth";
import { getIngestionStatus } from "@/services/alerts";
import { getAiOverview } from "@/services/ai";
import { getResponseConfig } from "@/services/dashboard";
import { getFirewallHealth } from "@/services/firewall";
import { getInfrastructureHealth } from "@/services/infrastructure";
import { getHostMetrics, getSystemHealth } from "@/services/system";
import { getWazuhHealth } from "@/services/wazuh";
import type { InfrastructureComponent } from "@/types";

export const metadata: Metadata = {
  title: "System",
};

type ServiceState = "online" | "degraded" | "offline" | "unknown";

const STATE_STYLES: Record<ServiceState, { pill: string; dot: string; label: string }> = {
  online: {
    pill: "border-emerald-400/30 bg-emerald-500/10 text-emerald-500",
    dot: "bg-emerald-500",
    label: "Online",
  },
  degraded: {
    pill: "border-amber-400/30 bg-amber-500/10 text-amber-500",
    dot: "bg-amber-500",
    label: "Degraded",
  },
  offline: {
    pill: "border-red-400/30 bg-red-500/10 text-red-500",
    dot: "bg-red-500",
    label: "Offline",
  },
  unknown: {
    pill: "border-soc-line-strong bg-soc-raised text-soc-muted",
    dot: "bg-soc-faint",
    label: "Unknown",
  },
};

interface ServiceCard {
  name: string;
  detail: string;
  state: ServiceState;
  heartbeat: string | null;
  error?: string | null;
}

const SERVICE_ICONS: Record<string, LucideIcon> = {
  "FastAPI backend": Server,
  "Database (PostgreSQL)": Database,
  Suricata: Radar,
  Nginx: Globe,
  Wazuh: ShieldCheck,
  "WebSocket hub": RadioTower,
  "Ubuntu SSH": Terminal,
  "UFW firewall": Flame,
  "AI provider": Sparkles,
};

function ServiceCardView({ card }: { card: ServiceCard }) {
  const style = STATE_STYLES[card.state];
  const Icon = SERVICE_ICONS[card.name] ?? Server;
  return (
    <article className="soc-panel p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-soc-line bg-soc-accent-soft text-soc-accent">
            <Icon className="size-4" aria-hidden="true" />
          </span>
          <h3 className="truncate text-sm font-medium text-soc-text">{card.name}</h3>
        </div>
        <span
          className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-wide ${style.pill}`}
        >
          <span className={`size-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
          {style.label}
        </span>
      </div>
      <p className="mt-2 text-xs leading-5 text-soc-muted">{card.detail}</p>
      <p className="mt-2 font-mono text-[10px] text-soc-faint">
        {card.heartbeat ? `Last heartbeat ${formatTimestamp(card.heartbeat)}` : "No heartbeat reported"}
      </p>
      {card.error ? (
        <p className="mt-1 font-mono text-[10px] leading-4 text-soc-red">{card.error}</p>
      ) : null}
    </article>
  );
}

function componentState(component: InfrastructureComponent | undefined): ServiceState {
  if (!component) return "unknown";
  if (component.status === "ONLINE") return "online";
  if (component.status === "UNKNOWN" || component.status === "NOT_INSTALLED" || component.status === "CONFIG_ERROR") {
    return "unknown";
  }
  return "offline";
}

function ConfigRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <dt className="text-xs text-soc-muted">{label}</dt>
      <dd className="text-right font-mono text-xs text-soc-text">{value}</dd>
    </div>
  );
}

export default async function SystemPage() {
  await requirePermission("system:health");

  const [system, wazuh, infrastructure, hostMetrics, ingestion, aiOverview, responseConfig] =
    await Promise.all([
      getSystemHealth(),
      getWazuhHealth(),
      getInfrastructureHealth(),
      getHostMetrics(),
      getIngestionStatus(),
      getAiOverview(),
      getResponseConfig(),
    ]);
  const firewall = infrastructure ? null : await getFirewallHealth();

  const components = new Map(
    (infrastructure?.components ?? []).map((c) => [c.component, c]),
  );
  const suricata = components.get("suricata");
  const nginx = components.get("nginx");
  const wazuhComp = components.get("wazuh");
  const websocket = components.get("websocket");
  const ssh = components.get("ubuntu_ssh");
  const ufw = components.get("ufw");

  const database = system?.components.database;
  const aiConfigured = aiOverview?.ai_provider_configured ?? false;
  const aiModel = aiOverview?.ai_model ?? "deterministic-templates";

  const cards: ServiceCard[] = [
    {
      name: "FastAPI backend",
      detail: system
        ? `${system.service} v${system.version} · ${system.environment} · uptime ${Math.floor(system.uptime_seconds / 60)}m`
        : "Control-plane API unreachable from this page.",
      state: !system ? "offline" : system.status === "ok" ? "online" : "degraded",
      heartbeat: system?.timestamp ?? null,
    },
    {
      name: "Database (PostgreSQL)",
      detail: database?.detail ?? "Not reported by the health endpoint.",
      state: !database ? "unknown" : database.status === "ok" ? "online" : "offline",
      heartbeat: system?.timestamp ?? null,
      error: database && database.status !== "ok" ? database.detail : null,
    },
    {
      name: "Suricata",
      detail: suricata?.detail ?? "Telemetry probe not reported by the infrastructure endpoint.",
      state: componentState(suricata),
      heartbeat: suricata?.last_success ?? suricata?.last_checked ?? null,
      error: suricata?.error,
    },
    {
      name: "Nginx",
      detail: nginx?.detail ?? "Telemetry probe not reported by the infrastructure endpoint.",
      state: componentState(nginx),
      heartbeat: nginx?.last_success ?? nginx?.last_checked ?? null,
      error: nginx?.error,
    },
    {
      name: "Wazuh",
      detail: wazuhComp
        ? (wazuhComp.detail ?? "Reported by the infrastructure probe.")
        : wazuh
          ? `Manager ${wazuh.manager.reachable ? "reachable" : wazuh.manager.configured ? "unreachable" : "not configured"} · indexer ${wazuh.indexer.reachable ? "reachable" : wazuh.indexer.configured ? "unreachable" : "not configured"}`
          : "Wazuh health could not be read.",
      state: wazuhComp
        ? componentState(wazuhComp)
        : !wazuh
          ? "unknown"
          : wazuh.manager.reachable && (!wazuh.indexer.configured || wazuh.indexer.reachable)
            ? "online"
            : wazuh.manager.configured
              ? "offline"
              : "unknown",
      heartbeat: wazuhComp?.last_success ?? wazuhComp?.last_checked ?? null,
      error: wazuhComp?.error ?? wazuh?.indexer.error_category ?? null,
    },
    {
      name: "WebSocket hub",
      detail: websocket?.detail ?? "Live state for this browser is shown in the header indicator.",
      state: componentState(websocket),
      heartbeat: websocket?.last_checked ?? null,
      error: websocket?.error,
    },
    {
      name: "Ubuntu SSH",
      detail: ssh
        ? [ssh.host, ssh.hostname, ssh.detail].filter(Boolean).join(" · ") || "SSH probe reported."
        : firewall
          ? firewall.reachable
            ? "Reachable (legacy firewall probe)."
            : "Unreachable (legacy firewall probe)."
          : "SSH probe not reported.",
      state: ssh
        ? componentState(ssh)
        : !firewall
          ? "unknown"
          : firewall.reachable
            ? "online"
            : firewall.enabled
              ? "offline"
              : "unknown",
      heartbeat: ssh?.last_success ?? ssh?.last_checked ?? firewall?.checked_at ?? null,
      error: ssh?.error,
    },
    {
      name: "UFW firewall",
      detail: ufw
        ? [
            ufw.firewall_state ? `state ${ufw.firewall_state}` : null,
            ufw.rule_count != null ? `${ufw.rule_count} rules` : null,
            ufw.detail,
          ].filter(Boolean).join(" · ") || "UFW probe reported."
        : firewall
          ? `active: ${String(firewall.ufw_active ?? "unknown")}`
          : "UFW probe not reported.",
      state: ufw
        ? ufw.status === "ONLINE" && ufw.firewall_state === "INACTIVE"
          ? "degraded"
          : componentState(ufw)
        : firewall?.ufw_active === true
          ? "online"
          : firewall?.ufw_active === false
            ? "offline"
            : "unknown",
      heartbeat: ufw?.last_checked ?? firewall?.checked_at ?? null,
      error: ufw?.error,
    },
    {
      name: "AI provider",
      detail: !aiConfigured
        ? "No LLM provider configured in the backend (AI_ENABLED / AI_MODEL / AI_API_KEY unset). Drafts use deterministic templates — generation, validation, approval and deployment all work; only LLM prose enrichment is off. Set AI_* in backend/.env (Ollama and Groq are OpenAI-compatible) and restart the backend to enable it."
        : aiOverview?.ai_provider_reachable === true
          ? `LLM provider configured and reachable — live check against the provider succeeded (model ${aiModel}, openai-compatible). Used for draft prose enrichment; rule content always comes from deterministic templates and must pass validation.`
          : aiOverview?.ai_provider_reachable === false
            ? `LLM provider is configured (${aiModel}) but the live reachability check failed. Drafts currently fall back to deterministic templates. Check the key, model name, and provider endpoint in backend/.env.`
            : `LLM provider configured (${aiModel}, openai-compatible endpoint in backend config). Reachability unverified — rule generation uses it for prose enrichment.`,
      state: !aiConfigured
        ? "degraded"
        : aiOverview?.ai_provider_reachable === true
          ? "online"
          : aiOverview?.ai_provider_reachable === false
            ? "degraded"
            : "unknown",
      heartbeat: aiOverview?.last_discovery_at ?? null,
      error: null,
    },
  ];

  const advancedLinks = [
    { href: "/settings", label: "Settings", note: "Profile, notifications and configuration" },
    { href: "/tools", label: "Security Tools", note: "Tool status and specialist modules" },
    { href: "/wazuh", label: "Wazuh", note: "Manager, indexer and sync" },
    { href: "/audit-logs", label: "Audit logs", note: "Auditable administrator history" },
    { href: "/telegram", label: "Telegram", note: "Notification delivery" },
  ];

  return (
    <>
      <p className="mb-3 font-mono text-[10px] text-soc-faint">
        Probes generated {formatTimestamp(infrastructure?.generated_at ?? system?.timestamp)}
        {hostMetrics ? " · host metrics available" : ""}
      </p>

      <section aria-label="Sensor and service health" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {cards.map((card) => (
          <ServiceCardView key={card.name} card={card} />
        ))}
      </section>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <section className="soc-panel p-4" aria-label="Ingestion configuration">
          <h2 className="text-sm font-semibold text-soc-text">Ingestion</h2>
          <dl className="mt-2 divide-y divide-soc-line/60">
            <ConfigRow label="Status" value={ingestion ? (ingestion.running ? "running" : ingestion.status ?? "idle") : "unavailable"} />
            <ConfigRow label="Last successful sync" value={formatTimestamp(ingestion?.last_successful_sync_at)} />
            <ConfigRow label="Trigger" value={ingestion?.trigger ?? "—"} />
            <ConfigRow
              label="Last run"
              value={
                ingestion
                  ? `${ingestion.inserted ?? 0} inserted · ${ingestion.duplicates ?? 0} duplicates · ${ingestion.invalid ?? 0} invalid`
                  : "unavailable"
              }
            />
            <ConfigRow label="API ingestion key" value="not exposed by API" />
          </dl>
          {ingestion?.error_summary ? (
            <p className="mt-2 font-mono text-[10px] leading-4 text-soc-red">{ingestion.error_summary}</p>
          ) : null}
        </section>

        <section className="soc-panel p-4" aria-label="AI rule generation configuration">
          <h2 className="text-sm font-semibold text-soc-text">AI rule generation</h2>
          <dl className="mt-2 divide-y divide-soc-line/60">
            <ConfigRow
              label="Provider"
              value={aiConfigured ? `${aiModel} (openai-compatible)` : "deterministic templates"}
            />
            <ConfigRow label="Last discovery" value={formatTimestamp(aiOverview?.last_discovery_at)} />
            <ConfigRow label="Pending approvals" value={aiOverview ? String(aiOverview.pending_review) : "unavailable"} />
            <ConfigRow label="Active AI rules" value={aiOverview ? String(aiOverview.active_ai_rules) : "unavailable"} />
            <ConfigRow label="Automatic deployment" value="never — approval required" />
          </dl>
        </section>

        <section className="soc-panel p-4" aria-label="Detection and response configuration">
          <h2 className="text-sm font-semibold text-soc-text">Detection &amp; response</h2>
          <dl className="mt-2 divide-y divide-soc-line/60">
            <ConfigRow label="Mode" value={responseConfig?.mode ?? "unavailable"} />
            <ConfigRow label="Dry-run" value={responseConfig ? String(responseConfig.dry_run) : "unavailable"} />
            <ConfigRow label="Auto-block" value={responseConfig ? String(responseConfig.auto_block_enabled) : "unavailable"} />
            <ConfigRow label="Firewall execution" value={responseConfig ? String(responseConfig.execution_allowed) : "unavailable"} />
          </dl>
          {responseConfig?.execution_block_reason ? (
            <p className="mt-2 text-[11px] leading-5 text-soc-faint">{responseConfig.execution_block_reason}</p>
          ) : null}
        </section>
      </div>

      <section className="soc-panel mt-4 p-4" aria-label="Advanced configuration">
        <h2 className="text-sm font-semibold text-soc-text">Advanced configuration</h2>
        <ul className="mt-2 divide-y divide-soc-line/60">
          {advancedLinks.map((link) => (
            <li key={link.href}>
              <Link href={link.href} className="flex items-center gap-3 py-2.5 text-xs hover:text-soc-accent">
                <span className="font-medium text-soc-text">{link.label}</span>
                <span className="truncate text-soc-faint">{link.note}</span>
                <ArrowRight className="ml-auto size-3.5 shrink-0 text-soc-faint" aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-[11px] leading-5 text-soc-faint">
          Secrets and API keys are never shown in the UI; they remain in the backend environment.
        </p>
      </section>
    </>
  );
}
