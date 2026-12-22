"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { ShieldAlert } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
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
          ? ((payload as { error?: { message?: string } }).error?.message ??
            "The operation failed.")
          : "The operation failed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

function Message({ text, tone }: { text: string | null; tone: "ok" | "error" | null }) {
  if (!text) return null;
  return (
    <p role="status" className={`text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}>
      {text}
    </p>
  );
}

type DialogKind = "approve" | "reject" | "retry" | "auto_block" | "set_mode" | null;

export function ResponseModeControls({
  currentMode,
  canManage,
}: {
  currentMode: string;
  canManage: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);
  const [dialog, setDialog] = useState<DialogKind>(null);
  const [selectedMode, setSelectedMode] = useState(currentMode);

  if (!canManage) {
    return (
      <p className="text-[11px] leading-5 text-soc-faint">
        Only administrators can change the response mode. Current mode:{" "}
        <span className="font-mono text-soc-text">{currentMode}</span>
      </p>
    );
  }

  async function run(kind: Exclude<DialogKind, null>) {
    setPending(true);
    setMessage(null);
    setTone(null);
    let result: MutationResult;
    if (kind === "auto_block") {
      result = await mutate("/api/response/enable-auto-block", "POST");
    } else if (kind === "set_mode") {
      result = await mutate("/api/response/config", "PATCH", { mode: selectedMode });
    } else {
      result = { ok: false, message: "Unknown action." };
    }
    setPending(false);
    setDialog(null);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(kind === "auto_block" ? "AUTO_BLOCK enabled (environment gates still apply)." : "Response mode updated.");
    router.refresh();
  }

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-52">
          <label htmlFor="response-mode" className={labelClass}>Response mode</label>
          <select
            id="response-mode"
            className={inputClass}
            value={selectedMode}
            onChange={(event) => setSelectedMode(event.target.value)}
          >
            <option value="dry_run">DRY_RUN — simulate only</option>
            <option value="approval_required">APPROVAL_REQUIRED — human approval</option>
            <option value="auto_block">AUTO_BLOCK — automatic execution</option>
          </select>
        </div>
        <button
          type="button"
          disabled={pending || selectedMode === currentMode}
          onClick={() => setDialog(selectedMode === "auto_block" ? "auto_block" : "set_mode")}
          className="rounded-lg border border-soc-accent/30 bg-soc-accent/10 px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/20 disabled:cursor-wait disabled:opacity-60"
        >
          Apply mode
        </button>
        {currentMode === "auto_block" ? (
          <button
            type="button"
            disabled={pending}
            onClick={() => {
              setSelectedMode("dry_run");
              setDialog("set_mode");
            }}
            className="rounded-lg border border-soc-red/30 bg-soc-red/10 px-3.5 py-2 text-xs font-medium text-soc-red transition hover:bg-soc-red/20 disabled:opacity-60"
          >
            Disable AUTO_BLOCK now
          </button>
        ) : null}
      </div>
      <Message text={message} tone={tone} />
      <ConfirmDialog
        open={dialog === "auto_block"}
        title="Enable AUTO_BLOCK?"
        message="Qualifying attacks may trigger REAL firewall block actions automatically. This requires administrator authorization and every safety gate (protected IPs, thresholds, environment switches, helper allowlist/dry-run). You can disable it immediately at any time."
        confirmLabel="Enable AUTO_BLOCK"
        destructive
        pending={pending}
        onConfirm={() => void run("auto_block")}
        onCancel={() => setDialog(null)}
      />
      <ConfirmDialog
        open={dialog === "set_mode"}
        title={selectedMode === "auto_block" ? "Enable AUTO_BLOCK?" : "Change response mode?"}
        message={
          selectedMode === "auto_block"
            ? "Qualifying attacks may trigger REAL firewall block actions automatically. Confirm only if you understand the execution gates."
            : `Switch the automated response mode to ${selectedMode}?`
        }
        confirmLabel="Confirm mode change"
        destructive={selectedMode === "auto_block"}
        pending={pending}
        onConfirm={() => void run("set_mode")}
        onCancel={() => setDialog(null)}
      />
    </div>
  );
}

export function ResponseDecisionButtons({
  decisionId,
  showRetry = false,
}: {
  decisionId: string;
  showRetry?: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [dialog, setDialog] = useState<DialogKind>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function run(kind: Exclude<DialogKind, null>) {
    setPending(true);
    setMessage(null);
    const url =
      kind === "retry"
        ? `/api/response/actions/${decisionId}/retry-unblock`
        : `/api/response/actions/${decisionId}/${kind}`;
    const result = await mutate(url, "POST");
    setPending(false);
    setDialog(null);
    if (!result.ok) {
      setMessage(result.message);
      return;
    }
    router.refresh();
  }

  return (
    <span className="flex flex-col items-start gap-1">
      <span className="flex gap-2">
        {!showRetry ? (
          <>
            <button
              type="button"
              disabled={pending}
              onClick={() => setDialog("approve")}
              className="text-[11px] font-medium text-soc-green hover:text-soc-text disabled:opacity-60"
            >
              Approve
            </button>
            <button
              type="button"
              disabled={pending}
              onClick={() => setDialog("reject")}
              className="text-[11px] font-medium text-soc-amber hover:text-soc-red disabled:opacity-60"
            >
              Reject
            </button>
          </>
        ) : (
          <button
            type="button"
            disabled={pending}
            onClick={() => setDialog("retry")}
            className="text-[11px] font-medium text-soc-accent hover:text-soc-text disabled:opacity-60"
          >
            Retry unblock
          </button>
        )}
      </span>
      <Message text={message} tone="error" />
      <ConfirmDialog
        open={dialog === "approve"}
        title="Approve this response?"
        message="Approval records your authorization. Execution happens only if every environment and helper gate also allows it — approval alone never bypasses dry-run or protected-IP checks."
        confirmLabel="Approve"
        pending={pending}
        onConfirm={() => void run("approve")}
        onCancel={() => setDialog(null)}
      />
      <ConfirmDialog
        open={dialog === "reject"}
        title="Reject this response?"
        message="The pending decision will be rejected and no firewall action will be taken for it."
        confirmLabel="Reject"
        destructive
        pending={pending}
        onConfirm={() => void run("reject")}
        onCancel={() => setDialog(null)}
      />
      <ConfirmDialog
        open={dialog === "retry"}
        title="Retry unblock?"
        message="This retries the verified unblock for this block's target IP through the restricted helper."
        confirmLabel="Retry unblock"
        pending={pending}
        onConfirm={() => void run("retry")}
        onCancel={() => setDialog(null)}
      />
    </span>
  );
}

export function AutoBlockWarning() {
  return (
    <p className="flex items-start gap-2 rounded-lg border border-soc-red/25 bg-soc-red/[0.07] px-3 py-2.5 text-[11px] leading-5 text-soc-red">
      <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span>
        AUTO_BLOCK can execute real firewall changes automatically when every gate passes.
        It is disabled by default, requires administrator authorization, and can be turned off
        immediately. Dry-run and helper gates still apply.
      </span>
    </p>
  );
}

export function ManualResponseControls({ canExecute }: { canExecute: boolean }) {
  const router = useRouter();
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [dialog, setDialog] = useState<"block" | "unblock" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  if (!canExecute) {
    return (
      <p className="text-[11px] leading-5 text-soc-faint">
        Manual block/unblock requires <span className="font-mono text-soc-text">firewall:execute</span>.
        FastAPI enforces this regardless of the UI.
      </p>
    );
  }

  const reasonValid = reason.trim().length >= 10;
  const canSubmit = ip.trim().length > 0 && reasonValid && !pending;

  async function run(kind: "block" | "unblock") {
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/response/manual-${kind}`, "POST", {
      ip: ip.trim(),
      reason: reason.trim(),
    });
    setPending(false);
    setDialog(null);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(
      kind === "block"
        ? "Manual block request recorded. Execution follows the current mode and safety gates."
        : "Manual unblock request recorded. Dry-run and helper gates still apply.",
    );
    setIp("");
    setReason("");
    router.refresh();
  }

  return (
    <div className="grid gap-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="manual-ip" className={labelClass}>Target IP</label>
          <input
            id="manual-ip"
            className={inputClass}
            value={ip}
            onChange={(event) => setIp(event.target.value)}
            placeholder="203.0.113.10"
            inputMode="text"
            autoComplete="off"
          />
        </div>
        <div>
          <label htmlFor="manual-reason" className={labelClass}>Reason (min 10 chars)</label>
          <input
            id="manual-reason"
            className={inputClass}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="Analyst-verified malicious activity"
            autoComplete="off"
          />
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={!canSubmit}
          onClick={() => setDialog("block")}
          className="rounded-lg border border-soc-red/30 bg-soc-red/10 px-3.5 py-2 text-xs font-medium text-soc-red transition hover:bg-soc-red/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Manual block
        </button>
        <button
          type="button"
          disabled={!canSubmit}
          onClick={() => setDialog("unblock")}
          className="rounded-lg border border-soc-line-strong bg-soc-raised px-3.5 py-2 text-xs font-medium text-soc-text transition hover:border-soc-accent/40 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Manual unblock
        </button>
      </div>
      <p className="text-[11px] leading-5 text-soc-faint">
        Protected-IP, whitelist and duplicate checks are enforced by FastAPI. Dry-run mode and
        disabled firewall/SSH settings prevent real changes.
      </p>
      <Message text={message} tone={tone} />
      <ConfirmDialog
        open={dialog === "block"}
        title="Request a manual firewall block?"
        message={`Target ${ip || "—"}. FastAPI still enforces protected-IP, whitelist, duplicate and execution gates. In dry-run mode nothing is sent to the firewall.`}
        confirmLabel="Request block"
        destructive
        pending={pending}
        onConfirm={() => void run("block")}
        onCancel={() => setDialog(null)}
      />
      <ConfirmDialog
        open={dialog === "unblock"}
        title="Request a manual unblock?"
        message={`Target ${ip || "—"}. The restricted helper and dry-run gates still apply; FastAPI records an audit entry either way.`}
        confirmLabel="Request unblock"
        pending={pending}
        onConfirm={() => void run("unblock")}
        onCancel={() => setDialog(null)}
      />
    </div>
  );
}
