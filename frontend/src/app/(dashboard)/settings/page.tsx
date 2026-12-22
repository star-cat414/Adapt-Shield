import { formatTimestamp } from "@/lib/format";
import type { Metadata } from "next";
import { Suspense } from "react";
import { BellRing, CircleDashed, Settings as SettingsIcon, ShieldCheck } from "lucide-react";

import { PageHeader } from "@/components/page-header";
import { ThemeToggle } from "@/components/theme-toggle";
import { requireUser } from "@/lib/auth";
import { getResponseConfig } from "@/services/dashboard";
import { getNotificationPreferences } from "@/services/notifications";
import { getSystemHealth } from "@/services/system";
import type { CurrentUser } from "@/types";
import { NotificationPreferences } from "@/components/notification-preferences";

export const metadata: Metadata = {
  title: "Settings",
};


async function SettingsDashboard({ user }: { user: CurrentUser }) {
  const [health, responseConfig, notificationPrefs] = await Promise.all([
    getSystemHealth(),
    getResponseConfig(),
    getNotificationPreferences(),
  ]);

  const detail: Array<[string, string]> = [
    ["Username", user.username],
    ["Email", user.email],
    ["Roles", user.roles.map((role) => role.name).join(", ") || "—"],
    ["Account status", user.is_active ? "Active" : "Inactive"],
    ["Last login", formatTimestamp(user.last_login_at, { year: true })],
  ];

  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <section className="soc-panel p-4" aria-labelledby="profile-title">
        <div className="flex items-center gap-2">
          <ShieldCheck className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="profile-title" className="text-sm font-semibold text-soc-text">User profile</h3>
        </div>
        <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2">
          {detail.map(([label, value]) => (
            <div key={label}>
              <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">{label}</dt>
              <dd className="mt-1 break-words text-xs text-soc-text">{value}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-[11px] leading-5 text-soc-faint">
          Permissions: {user.permissions.length} granted by your roles (backend-enforced).
        </p>
      </section>

      <section className="soc-panel p-4" aria-labelledby="theme-title">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 id="theme-title" className="text-sm font-semibold text-soc-text">Appearance</h3>
            <p className="mt-1 text-[11px] leading-5 text-soc-faint">
              Theme is stored only in this browser.
            </p>
          </div>
          <ThemeToggle />
        </div>
      </section>

      <section className="soc-panel p-4" aria-labelledby="notifications-title">
        <div className="flex items-center gap-2">
          <BellRing className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="notifications-title" className="text-sm font-semibold text-soc-text">Notification preferences</h3>
        </div>
        <div className="mt-4">
          <NotificationPreferences initial={notificationPrefs} />
        </div>
      </section>

      <section className="soc-panel p-4" aria-labelledby="system-config-title">
        <div className="flex items-center gap-2">
          <SettingsIcon className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="system-config-title" className="text-sm font-semibold text-soc-text">System configuration</h3>
        </div>
        <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2">
          <div>
            <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">API connectivity</dt>
            <dd className="mt-1 text-xs text-soc-text">
              {health ? (
                <>
                  <span className="status-pulse mr-2 inline-block size-1.5 rounded-full bg-soc-green" />
                  {health.status} · {health.service} v{health.version}
                </>
              ) : (
                "Unreachable from the server component"
              )}
            </dd>
          </div>
          <div>
            <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Environment</dt>
            <dd className="mt-1 text-xs text-soc-text">{health?.environment ?? "—"}</dd>
          </div>
          <div>
            <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Response mode</dt>
            <dd className="mt-1 font-mono text-xs uppercase text-soc-text">
              {responseConfig?.mode ?? "unknown"}
              {responseConfig ? ` · execution ${responseConfig.execution_allowed ? "allowed" : "blocked"}` : ""}
            </dd>
          </div>
          <div>
            <dt className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Backend dry-run</dt>
            <dd className="mt-1 text-xs text-soc-text">{responseConfig ? (responseConfig.dry_run ? "On" : "Off") : "—"}</dd>
          </div>
        </dl>
        <p className="mt-4 flex items-start gap-2 text-[11px] leading-5 text-soc-faint">
          <CircleDashed className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
          Sensitive configuration (database, Wazuh and SSH credentials) stays on the backend and
          is never displayed or sent to the browser.
        </p>
      </section>
    </div>
  );
}

export default async function SettingsPage() {
  const user = await requireUser();
  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="Settings"
        description="Your profile and preferences."
        badge="Preferences"
      />
      <Suspense
        fallback={
          <div className="animate-pulse space-y-5" aria-hidden="true">
            <div className="h-64 rounded-xl border border-soc-line bg-soc-panel/60" />
          </div>
        }
      >
        <SettingsDashboard user={user} />
      </Suspense>
    </>
  );
}
