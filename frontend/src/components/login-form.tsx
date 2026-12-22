"use client";

import { useId, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, LockKeyhole, UserRound } from "lucide-react";

import { AuthError, login } from "@/services/auth";

export function LoginForm() {
  const router = useRouter();
  const errorId = useId();
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    const trimmedIdentifier = identifier.trim();
    if (!trimmedIdentifier) {
      setError("Enter your username or email address.");
      return;
    }
    if (!password) {
      setError("Enter your password.");
      return;
    }

    setPending(true);
    try {
      await login({ identifier: trimmedIdentifier, password });
      router.replace("/overview");
      router.refresh();
    } catch (caught) {
      setError(
        caught instanceof AuthError
          ? caught.message
          : "The control-plane API could not be reached.",
      );
      setPassword("");
    } finally {
      setPending(false);
    }
  }

  return (
    <form className="space-y-4" onSubmit={handleSubmit} noValidate>
      <label className="block">
        <span className="mb-1.5 block text-xs font-medium text-soc-muted">
          Username or email
        </span>
        <div className="relative">
          <UserRound
            className="pointer-events-none absolute left-3.5 top-1/2 size-4 -translate-y-1/2 text-soc-faint"
            aria-hidden="true"
          />
          <input
            type="text"
            value={identifier}
            onChange={(event) => setIdentifier(event.target.value)}
            placeholder="analyst or analyst@example.com"
            autoComplete="username"
            maxLength={320}
            required
            aria-invalid={Boolean(error)}
            aria-describedby={error ? errorId : undefined}
            className="w-full rounded-lg border border-soc-line bg-white py-2.5 pl-10 pr-3.5 text-sm text-soc-text outline-none transition placeholder:text-soc-faint/60 focus:border-soc-accent/50 focus:ring-1 focus:ring-soc-accent/30"
          />
        </div>
      </label>

      <label className="block">
        <span className="mb-1.5 block text-xs font-medium text-soc-muted">
          Password
        </span>
        <div className="relative">
          <LockKeyhole
            className="pointer-events-none absolute left-3.5 top-1/2 size-4 -translate-y-1/2 text-soc-faint"
            aria-hidden="true"
          />
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="••••••••••••"
            autoComplete="current-password"
            maxLength={128}
            required
            aria-invalid={Boolean(error)}
            aria-describedby={error ? errorId : undefined}
            className="w-full rounded-lg border border-soc-line bg-white py-2.5 pl-10 pr-3.5 text-sm text-soc-text outline-none transition placeholder:text-soc-faint/60 focus:border-soc-accent/50 focus:ring-1 focus:ring-soc-accent/30"
          />
        </div>
      </label>

      {error ? (
        <p
          id={errorId}
          role="alert"
          className="rounded-lg border border-soc-red/25 bg-soc-red/[0.08] px-3.5 py-2.5 text-[12px] leading-5 text-soc-red"
        >
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={pending}
        className="btn btn-primary w-full text-sm"
      >
        {pending ? "Verifying credentials…" : "Sign in"}
        <ArrowRight className="size-4" aria-hidden="true" />
      </button>

      <p className="rounded-lg border border-soc-line/70 bg-soc-raised px-3.5 py-2.5 text-[11px] leading-5 text-soc-faint">
        Credentials are verified by FastAPI. Your access token is held in an
        HttpOnly cookie and is never stored in browser storage.
      </p>
    </form>
  );
}
