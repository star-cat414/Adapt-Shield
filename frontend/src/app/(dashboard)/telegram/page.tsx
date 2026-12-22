import { formatTimestamp } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "next/link";
import { Send, ShieldAlert, SlidersHorizontal } from "lucide-react";

import { MetricCard } from "@/components/metric-card";
import { PageHeader } from "@/components/page-header";
import { ErrorState, TableSkeleton } from "@/components/state-panels";
import { TestTelegramButton } from "@/components/telegram-panels";
import { requireUser } from "@/lib/auth";
import { getNotificationPreferences, getTelegramStatus } from "@/services/notifications";

export const metadata: Metadata = {
  title: "Telegram Notifications",
};


async function TelegramDashboard({ canTest }: { canTest: boolean }) {
  const [status, preferences] = await Promise.all([
    getTelegramStatus(),
    getNotificationPreferences(),
  ]);

  if (!status) {
    return (
      <ErrorState
        title="Telegram status is unavailable"
        message="The Telegram channel status could not be loaded from the control plane. No notification settings were changed."
      />
    );
  }

  const lastDelivery = status.last_attempted_at
    ? `${status.last_status ?? "unknown"}${status.last_error_class ? ` (${status.last_error_class})` : ""} · ${formatTimestamp(status.last_attempted_at)}`
    : "No delivery attempted yet";

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Telegram channel"
          value={status.enabled ? "Enabled" : "Disabled"}
          note="Backend-only setting (TELEGRAM_ENABLED)"
          icon={Send}
          tone={status.enabled ? "green" : "amber"}
        />
        <MetricCard
          label="Credentials configured"
          value={status.configured ? "Yes" : "No"}
          note="Bot token + chat id live only in backend/.env — never shown here"
          icon={ShieldAlert}
          tone={status.configured ? "green" : "amber"}
        />
        <MetricCard
          label="Last delivery"
          value={status.last_status ?? "—"}
          note={lastDelivery}
          icon={Send}
          tone={status.last_status === "sent" ? "green" : status.last_status ? "amber" : "cyan"}
        />
        <MetricCard
          label="Delivery mode"
          value="Best-effort"
          note="Failures are audited and never block alert processing"
          icon={SlidersHorizontal}
          tone="cyan"
        />
      </div>

      {!status.enabled || !status.configured ? (
        <section className="soc-panel mt-5 border-soc-amber/30 p-4" role="status">
          <h3 className="text-sm font-semibold text-soc-text">Telegram is not live yet</h3>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-soc-muted">
            To enable real delivery, an administrator must set{" "}
            <span className="font-mono text-soc-text">TELEGRAM_ENABLED=true</span>,{" "}
            <span className="font-mono text-soc-text">TELEGRAM_BOT_TOKEN</span> and{" "}
            <span className="font-mono text-soc-text">TELEGRAM_CHAT_ID</span> in{" "}
            <span className="font-mono text-soc-text">backend/.env</span> (backend only — never in frontend code or
            this chat) and restart the backend. Until then every Telegram delivery is a clean no-op recorded as{" "}
            <span className="font-mono text-soc-text">disabled</span>.
          </p>
        </section>
      ) : null}

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <section className="soc-panel p-4" aria-labelledby="telegram-format-title">
          <h3 id="telegram-format-title" className="text-sm font-semibold text-soc-text">
            Notification message format
          </h3>
          <p className="mt-1 text-[11px] leading-5 text-soc-faint">
            Example of the message the backend composes (values are illustrative):
          </p>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-soc-line bg-soc-raised p-3 font-mono text-[11px] leading-5 text-soc-text">{`[AIR-SOC] CRITICAL: Repeated SSH authentication failures

Suricata/Wazuh rule 5763 on Ubuntu Server UMN
Source IP: 192.168.1.22 · 2026-12-10 06:40 UTC
11 authentication failures within 10 minutes.`}</pre>
          <ul className="mt-3 list-disc space-y-1 pl-5 text-[11px] leading-5 text-soc-muted">
            <li>Sent for alert, incident and response events through the backend notification pipeline.</li>
            <li>Duplicate events are de-duplicated; every attempt is audited without secrets.</li>
            <li>Delivery failure never blocks ingestion or response processing.</li>
          </ul>
        </section>

        <section className="soc-panel p-4" aria-labelledby="telegram-prefs-title">
          <h3 id="telegram-prefs-title" className="text-sm font-semibold text-soc-text">
            Severity &amp; preferences
          </h3>
          <p className="mt-1 text-[11px] leading-5 text-soc-faint">
            Channel delivery is controlled server-side by the backend pipeline. Your in-app notification
            preferences (critical/high alerts, incidents, responses) live in Settings:
          </p>
          {preferences ? (
            <ul className="mt-3 space-y-1.5 text-xs text-soc-muted">
              <li>Critical alerts: <span className="text-soc-text">{preferences.alert_critical ? "on" : "off"}</span></li>
              <li>High-severity alerts: <span className="text-soc-text">{preferences.alert_high ? "on" : "off"}</span></li>
              <li>Incident events: <span className="text-soc-text">{preferences.incident_events ? "on" : "off"}</span></li>
              <li>Response executions: <span className="text-soc-text">{preferences.response_executions ? "on" : "off"}</span></li>
            </ul>
          ) : (
            <p className="mt-3 text-xs text-soc-faint">Preferences could not be loaded.</p>
          )}
          <Link
            href="/settings"
            className="mt-4 inline-flex items-center gap-2 rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/15"
          >
            <SlidersHorizontal className="size-3.5" aria-hidden="true" /> Open notification settings
          </Link>
          <div className="mt-4 border-t border-soc-line pt-4">
            <h4 className="text-xs font-semibold text-soc-text">Test delivery</h4>
            <p className="mt-1 text-[11px] leading-5 text-soc-faint">
              Sends one real test message through the configured Telegram channel. Administrator permission
              (<span className="font-mono text-soc-text">system:settings</span>) is enforced by FastAPI.
            </p>
            <div className="mt-3">
              {canTest ? (
                <TestTelegramButton />
              ) : (
                <p className="text-[11px] text-soc-muted">
                  Your role cannot send test messages. Ask an administrator to run the test.
                </p>
              )}
            </div>
          </div>
        </section>
      </div>
    </>
  );
}

export default async function TelegramPage() {
  const user = await requireUser();
  const canTest = user.permissions.includes("system:settings");

  return (
    <>
      <PageHeader
        eyebrow="Notifications"
        title="Telegram Notifications"
        description="Get critical alerts sent to Telegram."
        badge="Backend-only secrets"
      />
      <Suspense fallback={<TableSkeleton rows={5} />}>
        <TelegramDashboard canTest={canTest} />
      </Suspense>
    </>
  );
}
