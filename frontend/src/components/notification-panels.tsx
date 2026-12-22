"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { CheckCheck, Trash2 } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

async function csrfFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      ...(init.headers ?? {}),
    },
  });
}

export function MarkReadButton({ id }: { id: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  return (
    <button
      type="button"
      disabled={pending}
      aria-label="Mark notification as read"
      onClick={async () => {
        setPending(true);
        await csrfFetch(`/api/notifications/${id}/read`, { method: "PATCH", body: "{}" });
        setPending(false);
        router.refresh();
      }}
      className="inline-flex items-center gap-1 rounded-md border border-soc-line px-2 py-1 text-[10px] text-soc-muted transition hover:border-soc-accent/40 hover:text-soc-text disabled:opacity-60"
    >
      <CheckCheck className="size-3" aria-hidden="true" />
      {pending ? "Saving…" : "Mark read"}
    </button>
  );
}

export function DeleteNotificationButton({ id }: { id: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  return (
    <button
      type="button"
      disabled={pending}
      aria-label="Delete notification"
      onClick={async () => {
        setPending(true);
        await csrfFetch(`/api/notifications/${id}`, { method: "DELETE" });
        setPending(false);
        router.refresh();
      }}
      className="inline-flex items-center gap-1 rounded-md border border-soc-line px-2 py-1 text-[10px] text-soc-muted transition hover:border-red-400/40 hover:text-soc-red disabled:opacity-60"
    >
      <Trash2 className="size-3" aria-hidden="true" />
      {pending ? "Deleting…" : "Delete"}
    </button>
  );
}

export function MarkAllReadButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <button
        type="button"
        disabled={pending}
        onClick={async () => {
          setPending(true);
          const response = await csrfFetch("/api/notifications/read-all", {
            method: "POST",
            body: "{}",
          });
          setPending(false);
          setMessage(response.ok ? "All notifications marked as read." : "Could not update notifications.");
          router.refresh();
        }}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-accent/30 bg-soc-accent/10 px-3 py-1.5 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/20 disabled:opacity-60"
      >
        <CheckCheck className="size-3.5" aria-hidden="true" />
        {pending ? "Updating…" : "Mark all as read"}
      </button>
      {message ? <span role="status" className="text-[11px] text-soc-faint">{message}</span> : null}
    </span>
  );
}

