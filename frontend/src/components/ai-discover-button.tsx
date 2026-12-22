"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Sparkles } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

/** Runs pattern discovery over the last 30 days of stored alerts. */
export function AiDiscoverButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "error" } | null>(null);

  const run = async () => {
    setPending(true);
    setFeedback(null);
    try {
      const response = await fetch("/api/ai/discover", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ days: 30 }),
      });
      const payload = (await response.json().catch(() => null)) as
        | Record<string, unknown>
        | null;
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "error" in payload
            ? (((payload as { error?: { message?: string } }).error?.message ??
                "Discovery failed.") as string)
            : "Discovery failed.";
        setFeedback({ text: message, tone: "error" });
        return;
      }
      const created = Number(payload?.recommendations_created ?? 0);
      const analyzed = Number(payload?.analyzed_events ?? 0);
      setFeedback({
        text: `Analyzed ${analyzed.toLocaleString()} events — ${created} new recommendation${created === 1 ? "" : "s"} created.`,
        tone: "ok",
      });
      router.refresh();
    } catch {
      setFeedback({ text: "The control-plane API could not be reached.", tone: "error" });
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="flex flex-col items-start gap-1.5 sm:items-end">
      <button
        type="button"
        className="btn btn-primary"
        disabled={pending}
        title="Scan stored alerts for new attack patterns"
        onClick={() => void run()}
      >
        <Sparkles className={`size-3.5 ${pending ? "animate-pulse" : ""}`} aria-hidden="true" />
        {pending ? "Discovering…" : "Discover Patterns"}
      </button>
      {feedback ? (
        <p
          role="status"
          className={`max-w-xs text-[11px] leading-5 ${feedback.tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}
        >
          {feedback.text}
        </p>
      ) : null}
    </div>
  );
}
