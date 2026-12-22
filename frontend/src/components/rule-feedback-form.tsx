"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { MessageSquarePlus } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

const VERDICTS = [
  ["true_positive", "True Positive"],
  ["false_positive", "False Positive"],
  ["expected_behavior", "Expected Behavior"],
  ["needs_investigation", "Needs Investigation"],
] as const;

/** Analyst feedback for a deployed rule. A single report never disables a rule. */
export function RuleFeedbackForm({ ruleDbId }: { ruleDbId: string }) {
  const router = useRouter();
  const [verdict, setVerdict] = useState<(typeof VERDICTS)[number][0]>("needs_investigation");
  const [comment, setComment] = useState("");
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const submit = async () => {
    setPending(true);
    setFeedback(null);
    try {
      const response = await fetch(`/api/security-rules/${ruleDbId}/feedback`, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ verdict, comment: comment || undefined }),
      });
      const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "error" in payload
            ? (((payload as { error?: { message?: string } }).error?.message ?? "The operation failed.") as string)
            : "The operation failed.";
        setFeedback(message);
      } else {
        setFeedback("Feedback recorded. The rule stays enabled — review the counts before any change.");
        setComment("");
        router.refresh();
      }
    } catch {
      setFeedback("The control-plane API could not be reached.");
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="rounded-lg border border-soc-line bg-soc-raised/60 p-3">
      <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
        <MessageSquarePlus className="size-3.5" aria-hidden="true" /> Analyst feedback
      </p>
      <div className="mt-2 flex flex-wrap gap-2">
        <select
          className="rounded-lg border border-soc-line bg-soc-panel px-3 py-2 text-xs text-soc-text outline-none focus:border-soc-accent"
          value={verdict}
          onChange={(event) => setVerdict(event.target.value as (typeof VERDICTS)[number][0])}
          aria-label="Feedback verdict"
        >
          {VERDICTS.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <input
          className="min-w-48 flex-1 rounded-lg border border-soc-line bg-soc-panel px-3 py-2 text-xs text-soc-text outline-none focus:border-soc-accent"
          value={comment}
          onChange={(event) => setComment(event.target.value)}
          placeholder="Optional comment (kept in audit history)"
          maxLength={1000}
        />
        <button type="button" className="btn btn-secondary" disabled={pending} onClick={() => void submit()}>
          {pending ? "Saving…" : "Record feedback"}
        </button>
      </div>
      {feedback ? (
        <p role="status" className="mt-2 text-[11px] leading-5 text-soc-muted">
          {feedback}
        </p>
      ) : null}
    </div>
  );
}
