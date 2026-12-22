"use client";

import { useEffect } from "react";

import { ErrorState } from "@/components/state-panels";

export default function Error({
  error,
  retry,
}: {
  error: unknown;
  retry: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <main className="mx-auto w-full max-w-3xl space-y-4 px-4 py-10 sm:px-6">
      <ErrorState
        title="Something went wrong"
        message="An unexpected error occurred while loading this page. Please try again — if the problem persists, the control-plane API may be restarting; check System Health after signing in."
      />
      <button
        type="button"
        onClick={() => retry()}
        className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent"
      >
        Try again
      </button>
    </main>
  );
}
