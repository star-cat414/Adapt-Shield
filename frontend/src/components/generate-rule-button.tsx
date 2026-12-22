"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Loader2, Sparkles } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

/**
 * Runs the existing AI pattern-discovery backend (POST /api/ai/discover)
 * over stored alerts. Generated rules are only ever created as pending
 * recommendations — they never deploy without administrator approval in
 * Rule Approvals.
 */
export function GenerateRuleButton() {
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
                "Rule generation failed.") as string)
            : "Rule generation failed.";
        setFeedback({ text: message, tone: "error" });
        return;
      }
      const created = Number(payload?.recommendations_created ?? 0);
      const analyzed = Number(payload?.analyzed_events ?? 0);
      setFeedback({
        text: `Analyzed ${analyzed.toLocaleString()} stored events — ${created} new rule draft${created === 1 ? "" : "s"} created in Pending. Nothing was deployed.`,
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
    <div>
      <button
        type="button"
        className="btn btn-primary"
        disabled={pending}
        onClick={() => void run()}
        title="Run AI pattern discovery over stored alerts. Drafts appear in Rule Approvals > Pending for your approval — nothing installs automatically."
      >
        {pending ? (
          <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
        ) : (
          <Sparkles className="size-3.5" aria-hidden="true" />
        )}
        {pending ? "Generating rule…" : "Generate AI Rule"}
      </button>
      {feedback ? (
        <div role="status" className="mt-2">
          <p className={`text-[11px] leading-5 ${feedback.tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}>
            {feedback.text}
          </p>
          {feedback.tone === "ok" ? (
            <Link
              href="/rule-approvals?tab=pending"
              className="text-[11px] font-medium text-soc-accent hover:text-soc-text"
            >
              Review pending rules →
            </Link>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
