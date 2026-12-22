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
    <div className="space-y-4">
      <ErrorState
        title="This page could not be loaded"
        message="Something went wrong while loading this view. The control plane may be restarting or temporarily unreachable — wait a few seconds, then try again. If the problem persists, check System Health."
      />
      <button
        type="button"
        onClick={() => retry()}
        className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-soc-accent"
      >
        Try again
      </button>
    </div>
  );
}
