"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Ban, CheckCheck, Eye } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
} from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

type MutationResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string };

async function mutate(
  url: string,
  method: string,
  body?: Record<string, unknown>,
): Promise<MutationResult> {
  try {
    const response = await fetch(url, {
      method,
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const payload = (await response.json().catch(() => null)) as
      | Record<string, unknown>
      | null;
    if (!response.ok) {
      const message =
        payload && typeof payload === "object" && "error" in payload
          ? (((payload as { error?: { message?: string } }).error?.message ??
              "The operation failed.") as string)
          : "The operation failed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

interface AlertDetailActionsProps {
  alertId: string;
  sourceIp: string | null;
  status: string;
  ruleId: string;
}

export function AlertDetailActions({
  alertId,
  sourceIp,
  status,
  ruleId,
}: AlertDetailActionsProps) {
  const router = useRouter();
  const [confirmBlock, setConfirmBlock] = useState(false);
  const [pending, setPending] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "error" } | null>(null);

  const runStatus = async (nextStatus: string, label: string) => {
    setPending(label);
    setFeedback(null);
    const result = await mutate(`/api/alerts/${alertId}/status`, "PATCH", {
      status: nextStatus,
    });
    setPending(null);
    if (result.ok) {
      setFeedback({ text: `Alert marked as ${label.toLowerCase()}.`, tone: "ok" });
      router.refresh();
    } else {
      setFeedback({ text: result.message, tone: "error" });
    }
  };

  const runBlock = async () => {
    if (!sourceIp) return;
    setPending("Block IP");
    setFeedback(null);
    const result = await mutate("/api/response/manual-block", "POST", {
      ip: sourceIp,
      reason: `Blocked from dashboard alert detail (rule ${ruleId})`,
    });
    setPending(null);
    setConfirmBlock(false);
    if (result.ok) {
      const dryRun = result.data.dry_run === true;
      setFeedback({
        text: dryRun
          ? `Dry-run is active: the block for ${sourceIp} was simulated — no firewall change was made.`
          : `Block submitted for ${sourceIp}.`,
        tone: "ok",
      });
      router.refresh();
    } else {
      setFeedback({ text: result.message, tone: "error" });
    }
  };

  return (
    <div className="mt-5">
      <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
        Actions
      </p>
      <div className="mt-2 flex flex-wrap gap-2">
        <button
          type="button"
          className="btn btn-danger"
          disabled={!sourceIp || pending !== null}
          title={sourceIp ? `Submit a firewall block for ${sourceIp}` : "No source IP on this alert"}
          onClick={() => setConfirmBlock(true)}
        >
          <Ban className="size-3.5 text-soc-red" aria-hidden="true" />
          {pending === "Block IP" ? "Submitting…" : "Block source IP"}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={pending !== null || status !== "new"}
          title="Mark this alert as acknowledged"
          onClick={() => void runStatus("acknowledged", "Acknowledged")}
        >
          <Eye className="size-3.5 text-soc-accent" aria-hidden="true" />
          {pending === "Acknowledged" ? "Saving…" : "Acknowledge"}
        </button>
        <button
          type="button"
          className="btn btn-success"
          disabled={pending !== null || status === "triaged" || status === "closed" || status === "false_positive"}
          title="Mark this alert as investigated (triaged)"
          onClick={() => void runStatus("triaged", "Investigated")}
        >
          <CheckCheck className="size-3.5 text-soc-green" aria-hidden="true" />
          {pending === "Investigated" ? "Saving…" : "Mark investigated"}
        </button>
      </div>
      {feedback ? (
        <p
          role="status"
          className={`mt-2 text-[11px] leading-5 ${feedback.tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}
        >
          {feedback.text}
        </p>
      ) : null}
      <ConfirmDialog
        open={confirmBlock}
        title="Block source IP?"
        message={`Submit a firewall block for ${sourceIp ?? "this address"}? Protected lab hosts can never be blocked, and while dry-run mode is active the action is only simulated — no real firewall change occurs.`}
        confirmLabel="Confirm block"
        destructive
        pending={pending === "Block IP"}
        onConfirm={() => void runBlock()}
        onCancel={() => setConfirmBlock(false)}
      />
    </div>
  );
}
