"use client";

import { useState } from "react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { NotificationPreferences as Preferences } from "@/types";

type PreferenceKey =
  | "alert_critical"
  | "alert_high"
  | "incident_events"
  | "response_approvals"
  | "response_executions"
  | "system_health";

const OPTIONS: Array<{ key: PreferenceKey; label: string; hint: string }> = [
  { key: "alert_critical", label: "Critical alerts", hint: "Critical alerts always remain visible in the notification center" },
  { key: "alert_high", label: "High-severity alerts", hint: "New high-severity Wazuh/Suricata alerts" },
  { key: "incident_events", label: "Incident events", hint: "Created, assigned, contained, resolved, false positive" },
  { key: "response_approvals", label: "Response approvals", hint: "Approval required, approved and rejected decisions" },
  { key: "response_executions", label: "Response executions", hint: "Executed, failed and expired automated actions" },
  { key: "system_health", label: "System health", hint: "Verified integration failures (e.g. Wazuh ingestion runs)" },
];

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

/**
 * Server-backed per-user preferences (Phase 13). Replaces the former
 * browser-localStorage panel: preferences now apply on the backend and are
 * separate from global response policies.
 */
export function NotificationPreferences({
  initial,
}: {
  initial: Preferences | null;
}) {
  const [prefs, setPrefs] = useState<Preferences | null>(initial);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  if (!prefs) {
    return (
      <p className="rounded-lg border border-soc-line/80 bg-soc-raised px-3 py-2.5 text-[11px] leading-5 text-soc-faint">
        Preferences could not be loaded from the control plane. Critical alerts
        remain visible in the notification center regardless.
      </p>
    );
  }

  async function toggle(key: PreferenceKey) {
    if (!prefs || saving) return;
    const next = { ...prefs, [key]: !prefs[key] };
    setPrefs(next);
    setSaving(true);
    setMessage(null);
    try {
      const response = await fetch("/api/notification-preferences", {
        method: "PUT",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ [key]: next[key] }),
      });
      if (!response.ok) throw new Error("save failed");
      const saved = (await response.json()) as Preferences;
      setPrefs(saved);
      setMessage("Saved.");
    } catch {
      setPrefs(prefs);
      setMessage("Could not save — your previous preferences were kept.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid gap-3">
      {OPTIONS.map((option) => (
        <label key={option.key} className="flex items-start gap-3 rounded-lg border border-soc-line/80 bg-soc-raised px-3 py-2.5">
          <input
            type="checkbox"
            checked={prefs[option.key]}
            disabled={saving}
            onChange={() => void toggle(option.key)}
            className="mt-0.5 accent-soc-accent"
          />
          <span>
            <span className="block text-xs font-medium text-soc-text">{option.label}</span>
            <span className="block text-[10px] text-soc-faint">{option.hint}</span>
          </span>
        </label>
      ))}
      {message ? (
        <p className="text-[10px] leading-4 text-soc-faint" role="status">
          {message}
        </p>
      ) : null}
    </div>
  );
}
