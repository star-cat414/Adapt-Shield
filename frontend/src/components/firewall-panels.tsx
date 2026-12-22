"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { RefreshCw } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { FirewallBlockResult } from "@/types";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass = "btn btn-danger";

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
          ? ((payload as { error?: { message?: string } }).error?.message ??
            "The firewall operation failed.")
          : "The firewall operation failed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

function FormMessage({
  message,
  tone,
}: {
  message: string | null;
  tone: "ok" | "error" | null;
}) {
  if (!message) {
    return null;
  }
  return (
    <p
      role="status"
      className={`text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}
    >
      {message}
    </p>
  );
}

export function TestConnectionButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function handleTest() {
    setPending(true);
    setMessage(null);
    const result = await mutate("/api/firewall/test-connection");
    setPending(false);
    if (result.ok) {
      const reachable = result.data.reachable === true;
      setMessage(
        reachable
          ? "Ubuntu helper reachable."
          : `Not reachable: ${String(result.data.detail ?? result.data.error_category ?? "unknown")}`,
      );
      router.refresh();
    } else {
      setMessage(result.message);
    }
  }

  return (
    <span className="flex flex-col items-start gap-1.5">
      <button
        type="button"
        onClick={handleTest}
        disabled={pending}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 disabled:cursor-wait disabled:opacity-60"
      >
        <RefreshCw className={`size-3.5 ${pending ? "animate-spin" : ""}`} aria-hidden="true" />
        {pending ? "Testing…" : "Test connection"}
      </button>
      <FormMessage message={message} tone={message?.startsWith("Ubuntu") ? "ok" : "error"} />
    </span>
  );
}

export function BlockIpForm({ dryRun }: { dryRun: boolean }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const ip = String(data.get("ip") ?? "").trim();
    const reason = String(data.get("reason") ?? "").trim();
    const incidentId = String(data.get("incident_id") ?? "").trim();
    if (reason.length < 10) {
      setTone("error");
      setMessage("Provide a meaningful reason (at least 10 characters).");
      return;
    }
    const promptText = dryRun
      ? `Dry-run simulation for blocking ${ip}? No firewall change will be applied.`
      : `Really block ${ip} on the Ubuntu firewall? This changes production network rules.`;
    if (!window.confirm(promptText)) {
      return;
    }
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate("/api/firewall/block", {
      ip,
      reason,
      ...(incidentId ? { incident_id: incidentId } : {}),
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    const block = result.data as unknown as FirewallBlockResult;
    setTone("ok");
    setMessage(
      block.dry_run
        ? `Simulation recorded: ${block.message}`
        : `Block executed and verified: ${block.message}`,
    );
    form.reset();
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2">
      <div>
        <label htmlFor="block-ip" className={labelClass}>IP to block *</label>
        <input id="block-ip" name="ip" required placeholder="203.0.113.66" className={inputClass} />
      </div>
      <div>
        <label htmlFor="block-incident" className={labelClass}>Incident UUID (optional)</label>
        <input id="block-incident" name="incident_id" placeholder="Optional linked incident" className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="block-reason" className={labelClass}>Reason (min. 10 characters) *</label>
        <input id="block-reason" name="reason" required minLength={10} maxLength={500} placeholder="Repeated SSH brute force from this source" className={inputClass} />
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Submitting…" : dryRun ? "Simulate block (dry-run)" : "Block IP"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function UnblockIpButton({ ip, dryRun }: { ip: string; dryRun: boolean }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function handleUnblock() {
    const reason = window.prompt(`Reason for unblocking ${ip} (min. 10 characters):`);
    if (reason === null) {
      return;
    }
    if (reason.trim().length < 10) {
      setMessage("Provide a meaningful reason (at least 10 characters).");
      return;
    }
    const promptText = dryRun
      ? `Dry-run simulation for unblocking ${ip}? No firewall change will be applied.`
      : `Really unblock ${ip} on the Ubuntu firewall?`;
    if (!window.confirm(promptText)) {
      return;
    }
    setPending(true);
    setMessage(null);
    const result = await mutate("/api/firewall/unblock", { ip, reason: reason.trim() });
    setPending(false);
    if (result.ok) {
      router.refresh();
    } else {
      setMessage(result.message);
    }
  }

  return (
    <span className="flex flex-col items-start gap-1">
      <button
        type="button"
        onClick={handleUnblock}
        disabled={pending}
        className="btn btn-success"
      >
        {pending ? "Working…" : "Unblock"}
      </button>
      <FormMessage message={message} tone="error" />
    </span>
  );
}
