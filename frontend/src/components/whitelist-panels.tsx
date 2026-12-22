"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { WhitelistEntry } from "@/types";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass =
  "rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 disabled:cursor-wait disabled:opacity-60";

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
            "The change could not be completed.")
          : "The change could not be completed.";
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

function toIso(value: string): string | null {
  if (!value) {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function WhitelistCreateForm({ canManage }: { canManage: boolean }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  if (!canManage) {
    return (
      <p className="text-[11px] leading-5 text-soc-faint">
        Creating whitelist entries requires{" "}
        <span className="font-mono text-soc-text">whitelist:manage</span>. FastAPI
        enforces this regardless of the UI.
      </p>
    );
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const expiresAt = toIso(String(data.get("expires_at") ?? ""));

    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate("/api/whitelist", "POST", {
      value: String(data.get("value") ?? "").trim(),
      reason: String(data.get("reason") ?? "").trim(),
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Whitelist entry created. Matching alerts will be suppressed.");
    form.reset();
    router.refresh();
  }

  return (
    <form className="grid gap-3 sm:grid-cols-2" onSubmit={handleSubmit}>
      <div>
        <label htmlFor="wl-value" className={labelClass}>
          IP address or CIDR
        </label>
        <input
          id="wl-value"
          name="value"
          className={inputClass}
          placeholder="203.0.113.10 or 10.0.0.0/8"
          autoComplete="off"
          required
        />
      </div>
      <div>
        <label htmlFor="wl-reason" className={labelClass}>
          Reason
        </label>
        <input
          id="wl-reason"
          name="reason"
          className={inputClass}
          placeholder="Known-good scanner / trusted partner"
          autoComplete="off"
          required
        />
      </div>
      <div>
        <label htmlFor="wl-expires" className={labelClass}>
          Expires at (optional)
        </label>
        <input
          id="wl-expires"
          name="expires_at"
          type="datetime-local"
          className={inputClass}
        />
      </div>
      <div className="flex items-end">
        <button type="submit" className={submitClass} disabled={pending}>
          {pending ? "Creating…" : "Create entry"}
        </button>
      </div>
      <div className="sm:col-span-2">
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function WhitelistEntryActions({ entry }: { entry: WhitelistEntry }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [dialog, setDialog] = useState<"deactivate" | "reactivate" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function run(kind: "deactivate" | "reactivate") {
    setPending(true);
    setMessage(null);
    setTone(null);
    const result =
      kind === "deactivate"
        ? await mutate(`/api/whitelist/${entry.id}`, "DELETE")
        : await mutate(`/api/whitelist/${entry.id}`, "PATCH", { is_active: true });
    setPending(false);
    setDialog(null);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(kind === "deactivate" ? "Entry deactivated." : "Entry reactivated.");
    router.refresh();
  }

  return (
    <div className="grid gap-1.5">
      {entry.is_active ? (
        <button
          type="button"
          onClick={() => setDialog("deactivate")}
          className="rounded-lg border border-soc-red/25 bg-soc-red/[0.06] px-2.5 py-1.5 text-[11px] font-medium text-soc-red transition hover:bg-soc-red/10"
        >
          Deactivate
        </button>
      ) : (
        <button
          type="button"
          onClick={() => setDialog("reactivate")}
          className="rounded-lg border border-soc-green/25 bg-soc-green/[0.06] px-2.5 py-1.5 text-[11px] font-medium text-soc-green transition hover:bg-soc-green/10"
        >
          Reactivate
        </button>
      )}
      <FormMessage message={message} tone={tone} />
      <ConfirmDialog
        open={dialog === "deactivate"}
        title="Deactivate whitelist entry?"
        message={`${entry.value} will no longer suppress response recommendations. History is retained and the entry can be reactivated later.`}
        confirmLabel="Deactivate"
        destructive
        pending={pending}
        onConfirm={() => void run("deactivate")}
        onCancel={() => setDialog(null)}
      />
      <ConfirmDialog
        open={dialog === "reactivate"}
        title="Reactivate whitelist entry?"
        message={`${entry.value} will suppress matching response recommendations again. It can never trigger a firewall action.`}
        confirmLabel="Reactivate"
        pending={pending}
        onConfirm={() => void run("reactivate")}
        onCancel={() => setDialog(null)}
      />
    </div>
  );
}
