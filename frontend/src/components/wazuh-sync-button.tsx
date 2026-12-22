"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { RefreshCw } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { WazuhSyncStats } from "@/types";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

interface WazuhSyncButtonProps {
  canSync: boolean;
}

export function WazuhSyncButton({ canSync }: WazuhSyncButtonProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  if (!canSync) {
    return null;
  }

  async function handleSync() {
    setPending(true);
    setMessage(null);
    setTone(null);
    try {
      const response = await fetch("/api/wazuh/sync", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ lookback_minutes: 60 }),
      });
      const payload = (await response.json().catch(() => null)) as
        | (WazuhSyncStats & { error?: { message?: string } })
        | { error?: { message?: string } }
        | null;

      if (!response.ok) {
        setTone("error");
        setMessage(
          payload && "error" in payload && payload.error?.message
            ? payload.error.message
            : "Wazuh synchronization failed.",
        );
        return;
      }

      const stats = payload as WazuhSyncStats;
      setTone("ok");
      setMessage(
        `Synced ${stats.created} new alert${stats.created === 1 ? "" : "s"} · ` +
          `${stats.duplicates} duplicate${stats.duplicates === 1 ? "" : "s"} · ` +
          `${stats.skipped_invalid} skipped`,
      );
      router.refresh();
    } catch {
      setTone("error");
      setMessage("The control-plane API could not be reached.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex flex-col items-start gap-1.5 sm:items-end">
      <button
        type="button"
        onClick={handleSync}
        disabled={pending}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent disabled:cursor-wait disabled:opacity-60"
      >
        <RefreshCw
          className={`size-3.5 ${pending ? "animate-spin" : ""}`}
          aria-hidden="true"
        />
        {pending ? "Synchronizing…" : "Sync alerts"}
      </button>
      {message ? (
        <p
          role="status"
          className={`max-w-xs text-[11px] leading-5 ${
            tone === "ok" ? "text-soc-green" : "text-soc-amber"
          }`}
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}
