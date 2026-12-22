"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Send } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type { TelegramTestResult } from "@/types";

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

export function TestTelegramButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [ok, setOk] = useState<boolean | null>(null);

  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <button
        type="button"
        disabled={pending}
        onClick={async () => {
          setPending(true);
          setMessage(null);
          try {
            const response = await csrfFetch("/api/notifications/telegram/test", {
              method: "POST",
              body: "{}",
            });
            const payload = (await response.json().catch(() => null)) as
              | TelegramTestResult
              | { error?: { message?: string } }
              | null;
            setOk(response.ok && payload !== null && "sent" in payload && payload.sent);
            if (response.ok && payload && "sent" in payload && payload.sent) {
              setMessage("Test Telegram message sent successfully.");
            } else if (response.ok && payload && "status" in payload) {
              setMessage(
                payload.status === "disabled"
                  ? "Telegram is disabled or not configured on the backend — no message was sent."
                  : `Telegram test finished with status: ${payload.status}`,
              );
            } else {
              setMessage(
                payload && "error" in payload
                  ? (payload.error?.message ?? "Test message could not be sent.")
                  : "Test message could not be sent.",
              );
            }
          } catch {
            setOk(false);
            setMessage("The control-plane API could not be reached.");
          }
          setPending(false);
          router.refresh();
        }}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-accent/30 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/15 disabled:opacity-60"
      >
        <Send className="size-3.5" aria-hidden="true" />
        {pending ? "Sending…" : "Send test message"}
      </button>
      {message ? (
        <span role="status" className={`text-[11px] ${ok ? "text-soc-green" : "text-soc-amber"}`}>
          {message}
        </span>
      ) : null}
    </span>
  );
}
