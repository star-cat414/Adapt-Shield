import type { ReactNode } from "react";
import { CircleDashed, ShieldAlert } from "lucide-react";

export function EmptyState({
  title,
  message,
  action,
}: {
  title: string;
  message: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center px-4 py-10 text-center">
      <CircleDashed className="size-8 text-soc-faint" aria-hidden="true" />
      <h3 className="mt-3 text-sm font-semibold text-soc-text">{title}</h3>
      <p className="mt-1 max-w-md text-xs leading-5 text-soc-muted">{message}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ title, message }: { title: string; message: string }) {
  return (
    <section className="soc-panel p-6" role="alert">
      <div className="flex items-start gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-soc-amber/20 bg-soc-amber/10 text-soc-amber">
          <ShieldAlert className="size-4" aria-hidden="true" />
        </span>
        <div>
          <h3 className="text-sm font-semibold text-soc-text">{title}</h3>
          <p className="mt-1 max-w-2xl text-xs leading-6 text-soc-muted">{message}</p>
        </div>
      </div>
    </section>
  );
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="animate-pulse space-y-3 p-4" aria-hidden="true">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="h-10 rounded-lg border border-soc-line bg-soc-panel/60" />
      ))}
    </div>
  );
}
