"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { RefreshCw } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { IngestionResult } from "@/types";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

interface AlertIngestButtonProps {
  canIngest: boolean;
}

export function AlertIngestButton({ canIngest }: AlertIngestButtonProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  if (!canIngest) {
    return null;
  }

  async function handleIngest() {
    setPending(true);
    setMessage(null);
    setTone(null);
    try {
      const response = await fetch("/api/alerts/ingest", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ lookback_minutes: 60 }),
      });
      const payload = (await response.json().catch(() => null)) as
        | (IngestionResult & { error?: { message?: string } })
        | { error?: { message?: string } }
        | null;

      if (!response.ok) {
        setTone("error");
        setMessage(
          payload && "error" in payload && payload.error?.message
            ? payload.error.message
            : "Alert ingestion failed.",
        );
        return;
      }

      const stats = payload as IngestionResult;
      setTone("ok");
      setMessage(
        `Ingested ${stats.inserted} new alert${stats.inserted === 1 ? "" : "s"} · ` +
          `${stats.duplicates} duplicate${stats.duplicates === 1 ? "" : "s"} · ` +
          `${stats.invalid} invalid`,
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
        onClick={handleIngest}
        disabled={pending}
        className="btn btn-primary"
      >
        <RefreshCw
          className={`size-3.5 ${pending ? "animate-spin" : ""}`}
          aria-hidden="true"
        />
        {pending ? "Ingesting…" : "Ingest alerts"}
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
