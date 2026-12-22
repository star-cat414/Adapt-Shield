"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { PencilLine } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { AiRecommendation } from "@/services/ai";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-panel px-3 py-2 text-xs text-soc-text outline-none focus:border-soc-accent";
const labelClass = "font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

/**
 * Administrator editor for a recommendation. Saving creates a new draft
 * version on the backend and invalidates validation + approval — the rule
 * must be re-tested and re-approved before it can deploy.
 */
export function RecommendationEditor({ rec }: { rec: AiRecommendation }) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [form, setForm] = useState({
    rule_name: rec.rule_name,
    severity: rec.severity,
    description: rec.description,
    reason: rec.reason,
    expected_behavior: rec.expected_behavior,
    false_positive_risks: rec.false_positive_risks,
    rule_content: rec.rule_content,
    change_description: "",
  });

  const editable = ["pending_review", "approved", "validation_failed", "install_failed"].includes(
    rec.status,
  );
  if (!editable) return null;

  const set = (key: keyof typeof form) => (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) =>
    setForm((prev) => ({ ...prev, [key]: event.target.value }));

  const save = async () => {
    setPending(true);
    setFeedback(null);
    try {
      const response = await fetch(`/api/ai/recommendations/${rec.id}/edit`, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify(form),
      });
      const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "error" in payload
            ? (((payload as { error?: { message?: string } }).error?.message ?? "The operation failed.") as string)
            : "The operation failed.";
        setFeedback(message);
      } else {
        setFeedback(
          `Draft v${String(payload?.draft_version ?? rec.draft_version + 1)} saved. Validation and approval were cleared — test and approve again before deploying.`,
        );
        setOpen(false);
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
      <button
        type="button"
        className="btn btn-secondary"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
      >
        <PencilLine className="size-3.5" aria-hidden="true" />
        {open ? "Close editor" : "Edit recommendation"}
      </button>
      <p className="mt-2 text-[11px] leading-5 text-soc-faint">
        Every save creates draft v{rec.draft_version + 1} and requires re-validation and re-approval.
        Response action stays <span className="font-medium text-soc-text">alert_only</span>.
      </p>
      {feedback ? (
        <p role="status" className="mt-2 text-[11px] leading-5 text-soc-muted">
          {feedback}
        </p>
      ) : null}
      {open ? (
        <div className="mt-3 space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className={labelClass}>Rule name</span>
              <input className={inputClass} value={form.rule_name} onChange={set("rule_name")} maxLength={255} />
            </label>
            <label className="block">
              <span className={labelClass}>Severity</span>
              <select className={inputClass} value={form.severity} onChange={set("severity")}>
                {["informational", "low", "medium", "high", "critical"].map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="block">
            <span className={labelClass}>Description</span>
            <textarea className={inputClass} rows={3} value={form.description} onChange={set("description")} />
          </label>
          <label className="block">
            <span className={labelClass}>Why suspicious (reason)</span>
            <textarea className={inputClass} rows={3} value={form.reason} onChange={set("reason")} />
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className={labelClass}>Expected behavior</span>
              <textarea className={inputClass} rows={3} value={form.expected_behavior} onChange={set("expected_behavior")} />
            </label>
            <label className="block">
              <span className={labelClass}>False-positive risks</span>
              <textarea className={inputClass} rows={3} value={form.false_positive_risks} onChange={set("false_positive_risks")} />
            </label>
          </div>
          <label className="block">
            <span className={labelClass}>Rule content ({rec.target_engine} syntax, max 8192 bytes)</span>
            <textarea
              className={`${inputClass} font-mono text-[11px] leading-5`}
              rows={8}
              value={form.rule_content}
              onChange={set("rule_content")}
            />
          </label>
          <label className="block">
            <span className={labelClass}>Change description</span>
            <input
              className={inputClass}
              value={form.change_description}
              onChange={set("change_description")}
              placeholder="e.g. Raised severity after reviewing evidence"
              maxLength={512}
            />
          </label>
          <button type="button" className="btn btn-primary" disabled={pending} onClick={() => void save()}>
            {pending ? "Saving draft…" : "Save new draft"}
          </button>
        </div>
      ) : null}
    </div>
  );
}
