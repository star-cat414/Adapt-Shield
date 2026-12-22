"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Ban, Eye, ShieldCheck, ShieldOff } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

async function mutate(
  url: string,
  body: Record<string, unknown>,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; message: string }> {
  try {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
      body: JSON.stringify(body),
    });
    const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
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

const inputClass =
  "rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";

export function EntityActions({
  ip,
  blocked,
  dryRun,
}: {
  ip: string;
  blocked: boolean;
  dryRun: boolean;
}) {
  const router = useRouter();
  const [confirm, setConfirm] = useState<"block" | "unblock" | "allowlist" | null>(null);
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [ttl, setTtl] = useState<string>("");

  async function runBlock() {
    setPending(true);
    setFeedback(null);
    const result = await mutate("/api/mitigations/block", {
      ip,
      reason: `Blocked from Entities page for ${ip}`,
      ...(ttl ? { ttl_seconds: Number(ttl) } : {}),
    });
    setPending(false);
    setConfirm(null);
    setFeedback(
      result.ok
        ? result.data.dry_run === true
          ? `Dry-run is active: the block for ${ip} was simulated — no firewall change was made.`
          : String(result.data.message ?? `Block submitted for ${ip}.`)
        : result.message,
    );
    if (result.ok) router.refresh();
  }

  async function runUnblock() {
    setPending(true);
    setFeedback(null);
    const result = await mutate("/api/mitigations/unblock", {
      ip,
      reason: `Unblocked from Entities page for ${ip}`,
    });
    setPending(false);
    setConfirm(null);
    setFeedback(
      result.ok
        ? result.data.dry_run === true
          ? `Dry-run is active: the unblock for ${ip} was simulated — no firewall change was made.`
          : String(result.data.message ?? `Unblock submitted for ${ip}.`)
        : result.message,
    );
    if (result.ok) router.refresh();
  }

  async function runAllowlist() {
    setPending(true);
    setFeedback(null);
    const result = await mutate("/api/whitelist", {
      value: ip,
      reason: `Allowlisted by administrator from Entities page (${ip})`,
    });
    setPending(false);
    setConfirm(null);
    setFeedback(
      result.ok
        ? `${ip} added to the allowlist. Future blocks for this address will be refused.`
        : result.message,
    );
    if (result.ok) router.refresh();
  }

  return (
    <div>
      <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Actions</p>
      {!blocked ? (
        <div className="mt-2 flex flex-wrap items-end gap-2">
          <label className="block">
            <span className="mb-1 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
              Block duration
            </span>
            <select value={ttl} onChange={(event) => setTtl(event.target.value)} className={inputClass}>
              <option value="">No expiry</option>
              <option value="600">10 minutes</option>
              <option value="3600">1 hour</option>
              <option value="86400">24 hours</option>
            </select>
          </label>
        </div>
      ) : null}
      <div className="mt-2 flex flex-wrap gap-2">
        {blocked ? (
          <button
            type="button"
            className="btn btn-success"
            disabled={pending}
            onClick={() => setConfirm("unblock")}
          >
            <ShieldOff className="size-3.5" aria-hidden="true" />
            Unblock
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-danger"
            disabled={pending}
            onClick={() => setConfirm("block")}
          >
            <Ban className="size-3.5" aria-hidden="true" />
            Force block
          </button>
        )}
        <button
          type="button"
          className="btn btn-secondary"
          disabled={pending}
          onClick={() => setConfirm("allowlist")}
        >
          <ShieldCheck className="size-3.5 text-soc-green" aria-hidden="true" />
          Allowlist
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled
          title="Watchlist/rate-limiting is not exposed by the current backend API"
        >
          <Eye className="size-3.5" aria-hidden="true" />
          Watchlist (unavailable)
        </button>
      </div>
      <p className="mt-2 text-[11px] leading-5 text-soc-faint">
        Custom block/unblock use the scoped mitigation endpoints: allowlisted and protected
        addresses are refused by the backend, every attempt is audited, and active blocks stay
        in sync with the Currently blocked list (with expiry when a duration is set).
      </p>
      {feedback ? (
        <p role="status" className="mt-2 text-[11px] leading-5 text-soc-muted">
          {feedback}
        </p>
      ) : null}
      <ConfirmDialog
        open={confirm === "block"}
        title="Force block this IP?"
        message={`Submit a scoped firewall block for ${ip}${ttl ? ` for ${ttl === "600" ? "10 minutes" : ttl === "3600" ? "1 hour" : "24 hours"}` : ""}? Protected lab hosts and allowlisted addresses are refused by the backend${dryRun ? ", and dry-run mode is active so the action will only be simulated" : ""}.`}
        confirmLabel="Confirm block"
        destructive
        pending={pending}
        onConfirm={() => void runBlock()}
        onCancel={() => setConfirm(null)}
      />
      <ConfirmDialog
        open={confirm === "unblock"}
        title="Unblock this IP?"
        message={`Remove the active firewall block for ${ip}?${dryRun ? " Dry-run mode is active, so this will only be simulated." : ""}`}
        confirmLabel="Confirm unblock"
        pending={pending}
        onConfirm={() => void runUnblock()}
        onCancel={() => setConfirm(null)}
      />
      <ConfirmDialog
        open={confirm === "allowlist"}
        title="Allowlist this IP?"
        message={`${ip} will be added to the allowlist. Matching alerts are suppressed and future blocks for this address are refused.`}
        confirmLabel="Allowlist IP"
        pending={pending}
        onConfirm={() => void runAllowlist()}
        onCancel={() => setConfirm(null)}
      />
    </div>
  );
}
