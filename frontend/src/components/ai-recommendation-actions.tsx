"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { CheckCircle2, FlaskConical, PlayCircle, XCircle } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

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

async function mutate(url: string, body?: Record<string, unknown>): Promise<MutationResult> {
  try {
    const response = await fetch(url, {
      method: "POST",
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

interface AiRecommendationActionsProps {
  recId: string;
  status: string;
  validationPassed: boolean;
  engine: string;
}

export function AiRecommendationActions({
  recId,
  status,
  validationPassed,
  engine,
}: AiRecommendationActionsProps) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [confirmInstall, setConfirmInstall] = useState(false);
  const [confirmReject, setConfirmReject] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "error" } | null>(null);

  const canTest = status === "pending_review" || status === "validation_failed";
  const canApprove = validationPassed && status === "pending_review";
  const canReject = ["pending_review", "approved", "validation_failed"].includes(status);

  const runTest = async () => {
    setPending("Test rule");
    setFeedback(null);
    const result = await mutate(`/api/ai/recommendations/${recId}/validate`);
    setPending(null);
    if (result.ok) {
      const passed = result.data.validation_passed === true;
      setFeedback({
        text: passed
          ? "Validation passed — syntax, safety, and functional checks are green. You can now approve and install."
          : "Validation failed — see the validation results below. Installation stays blocked.",
        tone: passed ? "ok" : "error",
      });
      router.refresh();
    } else {
      setFeedback({ text: result.message, tone: "error" });
    }
  };

  const runApproveInstall = async () => {
    setPending("Installing");
    setFeedback(null);
    const approved = await mutate(`/api/ai/recommendations/${recId}/approve`);
    if (!approved.ok) {
      setPending(null);
      setConfirmInstall(false);
      setFeedback({ text: approved.message, tone: "error" });
      return;
    }
    const installed = await mutate(`/api/ai/recommendations/${recId}/install`);
    setPending(null);
    setConfirmInstall(false);
    if (installed.ok) {
      setFeedback({
        text: `Rule approved and installed into the ${engine} engine. The engine reloaded successfully.`,
        tone: "ok",
      });
      router.refresh();
    } else {
      setFeedback({ text: installed.message, tone: "error" });
      router.refresh();
    }
  };

  const runSimulate = async () => {
    setPending("Simulate");
    setFeedback(null);
    const result = await mutate(`/api/ai/recommendations/${recId}/simulate`);
    setPending(null);
    if (result.ok) {
      const d = result.data;
      setFeedback({
        text: d.sufficient_data
          ? `Simulation over stored history: ${String(d.matched_count)} matched of ${String(d.support_count)} supporting events (${String(d.total_tested)} tested, ${String(d.false_positive_candidates)} possible false-positive candidates outside the evidence set).`
          : "Insufficient Data for Reliable Simulation — not enough stored history yet.",
        tone: d.sufficient_data ? "ok" : "error",
      });
      router.refresh();
    } else {
      setFeedback({ text: result.message, tone: "error" });
    }
  };

  const runReject = async () => {
    setPending("Rejecting");
    setFeedback(null);
    const result = await mutate(`/api/ai/recommendations/${recId}/reject`, {
      reason: "Rejected from AI review",
    });
    setPending(null);
    setConfirmReject(false);
    if (result.ok) {
      setFeedback({ text: "Recommendation rejected. It will not be installed.", tone: "ok" });
      router.refresh();
    } else {
      setFeedback({ text: result.message, tone: "error" });
    }
  };

  return (
    <div>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!canTest || pending !== null}
          title={canTest ? "Validate syntax, safety, and behavior" : "Only pending recommendations can be tested"}
          onClick={() => void runTest()}
        >
          <FlaskConical className="size-3.5" aria-hidden="true" />
          {pending === "Test rule" ? "Testing…" : "Test Rule"}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={pending !== null}
          title="Simulate this rule against stored historical alerts (no engine changes)"
          onClick={() => void runSimulate()}
        >
          <PlayCircle className="size-3.5" aria-hidden="true" />
          {pending === "Simulate" ? "Simulating…" : "Simulate History"}
        </button>
        <button
          type="button"
          className="btn btn-primary"
          disabled={!canApprove || pending !== null}
          title={canApprove ? "Approve and install this rule" : "Test the rule first — approval requires passed validation"}
          onClick={() => setConfirmInstall(true)}
        >
          <CheckCircle2 className="size-3.5" aria-hidden="true" />
          {pending === "Installing" ? "Installing…" : "Approve & Install"}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!canReject || pending !== null}
          title="Reject this recommendation"
          onClick={() => setConfirmReject(true)}
        >
          <XCircle className="size-3.5 text-soc-red" aria-hidden="true" />
          {pending === "Rejecting" ? "Rejecting…" : "Reject"}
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
        open={confirmInstall}
        title="Approve & install this rule?"
        message={`This installs the generated ${engine} rule into the active detection configuration on Ubuntu and reloads the engine. A backup of the previous file is kept for rollback. Validation has passed.`}
        confirmLabel="Approve & Install"
        pending={pending === "Installing"}
        onConfirm={() => void runApproveInstall()}
        onCancel={() => setConfirmInstall(false)}
      />
      <ConfirmDialog
        open={confirmReject}
        title="Reject this recommendation?"
        message="The recommendation will be marked rejected and will not be installed. The underlying pattern stays tracked, but no new recommendation will be generated for it automatically."
        confirmLabel="Reject"
        destructive
        pending={pending === "Rejecting"}
        onConfirm={() => void runReject()}
        onCancel={() => setConfirmReject(false)}
      />
    </div>
  );
}
