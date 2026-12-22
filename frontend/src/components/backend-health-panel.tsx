import { getApiBaseUrl } from "@/lib/api";
import { getSystemHealth } from "@/services/system";

function formatUptime(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);

  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${seconds % 60}s`;
  }
  return `${seconds}s`;
}

function formatCheckTime(timestamp: string): string {
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) {
    return "just now";
  }

  return new Intl.DateTimeFormat("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZone: "UTC",
  }).format(parsed);
}

export async function BackendHealthPanel() {
  const health = await getSystemHealth();
  const docsUrl = `${getApiBaseUrl()}/docs`;

  if (!health) {
    return (
      <section className="soc-panel p-5 sm:p-6" aria-labelledby="health-title">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <p className="soc-kicker">Control plane</p>
            <h3
              id="health-title"
              className="mt-1.5 text-base font-semibold text-soc-text"
            >
              Backend health
            </h3>
          </div>
          <span className="inline-flex items-center gap-2 rounded-full border border-soc-red/25 bg-soc-red/10 px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.1em] text-soc-red">
            <span className="size-1.5 rounded-full bg-soc-red" />
            Unreachable
          </span>
        </div>

        <div className="mt-5 rounded-xl border border-dashed border-soc-line-strong bg-soc-raised p-4">
          <p className="text-sm font-medium text-soc-text">
            FastAPI is not responding
          </p>
          <p className="mt-1.5 text-xs leading-5 text-soc-muted">
            Start the backend on port 8000, then refresh this page. This panel
            only reads the public health endpoint; no credentials reach the
            browser.
          </p>
          <a
            href={docsUrl}
            target="_blank"
            rel="noreferrer"
            className="mt-3 inline-flex font-mono text-[11px] text-soc-accent underline decoration-soc-accent/30 underline-offset-4 transition hover:decoration-soc-accent"
          >
            Open API documentation
          </a>
        </div>
      </section>
    );
  }

  const databaseOk = health.components.database.status === "ok";
  const checkedAt = formatCheckTime(health.timestamp);

  return (
    <section className="soc-panel p-5 sm:p-6" aria-labelledby="health-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="soc-kicker">Control plane</p>
          <h3
            id="health-title"
            className="mt-1.5 text-base font-semibold text-soc-text"
          >
            Backend health
          </h3>
        </div>
        <span
          className={`inline-flex items-center gap-2 rounded-full border px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.1em] ${
            health.status === "ok"
              ? "border-soc-green/25 bg-soc-green/10 text-soc-green"
              : "border-soc-amber/25 bg-soc-amber/10 text-soc-amber"
          }`}
        >
          <span
            className={`status-pulse size-1.5 rounded-full ${
              health.status === "ok" ? "bg-soc-green" : "bg-soc-amber"
            }`}
          />
          {health.status === "ok" ? "Operational" : "Degraded"}
        </span>
      </div>

      <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
        <div className="rounded-xl border border-soc-line bg-soc-raised p-3.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-soc-muted">FastAPI</span>
            <span className="inline-flex items-center gap-1.5 text-[11px] text-soc-green">
              <span className="size-1.5 rounded-full bg-soc-green" />
              API reachable
            </span>
          </div>
          <p className="mt-2 font-mono text-[10px] text-soc-faint">
            {health.service} · v{health.version}
          </p>
        </div>

        <div className="rounded-xl border border-soc-line bg-soc-raised p-3.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-soc-muted">PostgreSQL</span>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] ${
                databaseOk ? "text-soc-green" : "text-soc-amber"
              }`}
            >
              <span
                className={`size-1.5 rounded-full ${
                  databaseOk ? "bg-soc-green" : "bg-soc-amber"
                }`}
              />
              {databaseOk ? "Connected" : "Unavailable"}
            </span>
          </div>
          <p className="mt-2 font-mono text-[10px] text-soc-faint">
            {databaseOk
              ? `${health.components.database.latency_ms?.toFixed(1) ?? "0.0"} ms probe`
              : "Complete the database setup step"}
          </p>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-soc-line/70 pt-3.5 font-mono text-[10px] uppercase tracking-[0.09em] text-soc-faint">
        <span>Checked {checkedAt} UTC</span>
        <span>Uptime {formatUptime(health.uptime_seconds)}</span>
        <span>{health.environment}</span>
      </div>
    </section>
  );
}

export function BackendHealthSkeleton() {
  return (
    <section
      className="soc-panel animate-pulse p-5 sm:p-6"
      aria-label="Loading backend health"
    >
      <div className="h-2.5 w-24 rounded bg-soc-line" />
      <div className="mt-3 h-4 w-40 rounded bg-soc-line" />
      <div className="mt-6 grid gap-2.5 sm:grid-cols-2">
        <div className="h-20 rounded-xl bg-soc-line/60" />
        <div className="h-20 rounded-xl bg-soc-line/60" />
      </div>
      <div className="mt-4 h-3 w-full rounded bg-soc-line/50" />
    </section>
  );
}
