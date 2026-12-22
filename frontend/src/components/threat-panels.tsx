"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { RefreshCw, Trash2 } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass =
  "rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 disabled:cursor-wait disabled:opacity-60";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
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
    const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
    if (!response.ok) {
      const message =
        payload && typeof payload === "object" && "error" in payload
          ? ((payload as { error?: { message?: string } }).error?.message ?? "The operation failed.")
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

export function ThreatCreateForm() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const get = (key: string) => String(data.get(key) ?? "").trim();
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate("/api/threat-intel", "POST", {
      kind: get("kind"),
      value: get("value"),
      category: get("category") || "other",
      confidence: get("confidence") || "medium",
      source: get("source") || "manual",
      comment: get("comment") || null,
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Indicator created.");
    form.reset();
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div>
        <label htmlFor="ti-kind" className={labelClass}>Kind</label>
        <select id="ti-kind" name="kind" className={inputClass} defaultValue="ip">
          <option value="ip">IP address</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="hash">File hash</option>
        </select>
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="ti-value" className={labelClass}>Value *</label>
        <input id="ti-value" name="value" required maxLength={512} placeholder="203.0.113.66 / evil.example / sha256…" className={inputClass} />
      </div>
      <div>
        <label htmlFor="ti-category" className={labelClass}>Category</label>
        <input id="ti-category" name="category" maxLength={64} placeholder="brute-force" className={inputClass} />
      </div>
      <div>
        <label htmlFor="ti-confidence" className={labelClass}>Confidence</label>
        <select id="ti-confidence" name="confidence" className={inputClass} defaultValue="medium">
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
        </select>
      </div>
      <div>
        <label htmlFor="ti-source" className={labelClass}>Source</label>
        <input id="ti-source" name="source" maxLength={128} placeholder="manual" className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="ti-comment" className={labelClass}>Analyst comment</label>
        <input id="ti-comment" name="comment" maxLength={2000} className={inputClass} />
      </div>
      <div className="flex items-end gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Creating…" : "Add indicator"}
        </button>
        <Message text={message} tone={tone} />
      </div>
    </form>
  );
}

export function ThreatSyncButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSync() {
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate("/api/threat-intel/sync-from-alerts", "POST");
    setPending(false);
    setOpen(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(
      `Sync complete: ${String(result.data.created ?? 0)} created, ${String(result.data.updated ?? 0)} updated.`,
    );
    router.refresh();
  }

  return (
    <span className="flex flex-col items-start gap-1.5">
      <button
        type="button"
        onClick={() => setOpen(true)}
        disabled={pending}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-violet/30 bg-soc-violet/10 px-3.5 py-2 text-xs font-medium text-soc-violet transition hover:bg-soc-violet/20 disabled:cursor-wait disabled:opacity-60"
      >
        <RefreshCw className={`size-3.5 ${pending ? "animate-spin" : ""}`} aria-hidden="true" />
        {pending ? "Syncing…" : "Sync from alerts"}
      </button>
      <Message text={message} tone={tone} />
      <ConfirmDialog
        open={open}
        title="Sync indicators from alerts?"
        message="This derives IP indicators from locally stored alerts (last 30 days, at least 3 events per IP). No external service is contacted and no lab data leaves this system."
        confirmLabel="Sync now"
        pending={pending}
        onConfirm={handleSync}
        onCancel={() => setOpen(false)}
      />
    </span>
  );
}

export function ThreatRowActions({
  indicatorId,
  confidence,
}: {
  indicatorId: string;
  confidence: string;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function changeConfidence(next: string) {
    if (next === confidence) return;
    setPending(true);
    setMessage(null);
    const result = await mutate(`/api/threat-intel/${indicatorId}`, "PUT", { confidence: next });
    setPending(false);
    if (result.ok) {
      router.refresh();
    } else {
      setMessage(result.message);
    }
  }

  async function remove() {
    if (!window.confirm("Delete this threat indicator? Its audit history is preserved.")) {
      return;
    }
    setPending(true);
    setMessage(null);
    const result = await mutate(`/api/threat-intel/${indicatorId}`, "DELETE");
    setPending(false);
    if (result.ok) {
      router.refresh();
    } else {
      setMessage(result.message);
    }
  }

  return (
    <span className="flex flex-col items-start gap-1">
      <span className="flex items-center gap-2">
        <select
          aria-label="Confidence"
          value={confidence}
          disabled={pending}
          onChange={(event) => void changeConfidence(event.target.value)}
          className="rounded-md border border-soc-line bg-soc-raised px-1.5 py-1 text-[10px] text-soc-text disabled:opacity-60"
        >
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
        </select>
        <button
          type="button"
          onClick={() => void remove()}
          disabled={pending}
          aria-label="Delete indicator"
          className="text-soc-amber transition hover:text-soc-red disabled:opacity-60"
        >
          <Trash2 className="size-3.5" aria-hidden="true" />
        </button>
      </span>
      <Message text={message} tone="error" />
    </span>
  );
}
