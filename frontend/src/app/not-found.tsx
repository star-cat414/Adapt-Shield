import Link from "next/link";
import { ArrowLeft, ShieldQuestion } from "lucide-react";

export default function NotFound() {
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="soc-panel w-full max-w-md p-8 text-center">
        <ShieldQuestion
          className="mx-auto size-10 text-soc-faint"
          strokeWidth={1.4}
          aria-hidden="true"
        />
        <p className="mt-5 font-mono text-[10px] uppercase tracking-[0.16em] text-soc-accent">
          404 · Route not found
        </p>
        <h1 className="mt-2 text-xl font-semibold text-soc-text">
          This control-plane route does not exist
        </h1>
        <p className="mt-2 text-xs leading-6 text-soc-muted">
          Return to the SOC overview or use the navigation to choose an available
          module.
        </p>
        <Link
          href="/overview"
          className="mt-6 inline-flex items-center gap-2 rounded-lg border border-soc-accent/25 bg-soc-accent/[0.07] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10"
        >
          <ArrowLeft className="size-3.5" aria-hidden="true" />
          Back to overview
        </Link>
      </div>
    </main>
  );
}
