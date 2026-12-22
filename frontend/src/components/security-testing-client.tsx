"use client";

import { useCallback, useEffect, useState } from "react";
import {
  FlaskConical,
  Globe,
  KeyRound,
  Play,
  Radar,
  Square,
  Wifi,
} from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import { formatTimestamp } from "@/lib/format";
import { useRealtimeEvents } from "@/lib/realtime-client";
import type { ScanJob } from "@/services/security-testing";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

async function postJson(url: string, body: Record<string, unknown>): Promise<
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string }
> {
  try {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
      body: JSON.stringify(body),
    });
    const payload = (await response.json().catch(() => null)) as
      | Record<string, unknown>
      | null;
    if (!response.ok) {
      const message =
        payload && typeof payload === "object" && "error" in payload
          ? (((payload as { error?: { message?: string } }).error?.message ??
              "The operation failed.") as string)
          : "The operation failed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

const STATUS_STYLES: Record<string, string> = {
  queued: "border-amber-400/30 bg-amber-500/10 text-amber-600",
  running: "border-blue-400/30 bg-blue-500/10 text-blue-600",
  completed: "border-green-400/30 bg-green-500/10 text-green-600",
  failed: "border-red-400/30 bg-red-500/10 text-red-600",
  stopped: "border-slate-400/30 bg-slate-500/10 text-slate-500",
  timeout: "border-orange-400/30 bg-orange-500/10 text-orange-600",
};

interface TestingClientProps {
  initialJobs: ScanJob[];
  canRun: boolean;
  schoolUrl: string;
}

export function SecurityTestingClient({ initialJobs, canRun, schoolUrl }: TestingClientProps) {
  const [jobs, setJobs] = useState<ScanJob[]>(initialJobs);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [detail, setDetail] = useState<Record<string, unknown> | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [pingTarget, setPingTarget] = useState(schoolUrl.replace("http://", "").replace("https://", "").split("/")[0] ?? "");
  const [nmapTarget, setNmapTarget] = useState(schoolUrl.replace("http://", "").replace("https://", "").split("/")[0] ?? "");
  const [nmapProfile, setNmapProfile] = useState("common");
  const [niktoTarget, setNiktoTarget] = useState(schoolUrl);
  const [hydraTarget, setHydraTarget] = useState(schoolUrl.replace("http://", "").replace("https://", "").split("/")[0] ?? "");
  const [hydraPasswords, setHydraPasswords] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const refreshList = useCallback(async () => {
    try {
      const response = await fetch("/api/security-testing?page=1&page_size=50", { cache: "no-store" });
      if (!response.ok) return;
      const payload = (await response.json()) as { items?: ScanJob[] };
      if (Array.isArray(payload.items)) {
        setJobs(payload.items);
      }
    } catch {
      // Keep the last list; the next tick retries.
    }
  }, []);

  // All live views share one authenticated socket via useRealtimeEvents.
  useRealtimeEvents(() => {
    void refreshList();
  });

  useEffect(() => {
    const interval = window.setInterval(() => {
      if (document.visibilityState !== "hidden") {
        void refreshList();
      }
    }, 10000);
    return () => window.clearInterval(interval);
  }, [refreshList]);

  const run = async (tool: string, body: Record<string, unknown>) => {
    setBusy(tool);
    setFeedback(null);
    const result = await postJson(`/api/security-testing/${tool}`, body);
    setBusy(null);
    if (result.ok) {
      setFeedback(`${tool.toUpperCase()} job queued — watch its status below.`);
      void refreshList();
    } else {
      setFeedback(result.message);
    }
  };

  const stop = async (jobId: string) => {
    setFeedback(null);
    const result = await postJson("/api/security-testing/stop", { job_id: jobId });
    setFeedback(result.ok ? "Stop requested." : result.message);
    if (result.ok) void refreshList();
  };

  const toggleDetail = async (job: ScanJob) => {
    if (expanded === job.id) {
      setExpanded(null);
      setDetail(null);
      return;
    }
    setExpanded(job.id);
    try {
      const response = await fetch(`/api/security-testing/${job.id}`, { cache: "no-store" });
      const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      setDetail(payload && response.ok ? payload : null);
    } catch {
      setDetail(null);
    }
  };

  return (
    <div className="space-y-5">
      {feedback ? (
        <p role="status" className="rounded-lg border border-soc-accent/25 bg-soc-accent/[0.06] px-3.5 py-2 text-[11px] leading-5 text-soc-text">
          {feedback}
        </p>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2">
        <section className="soc-panel p-4" aria-labelledby="ping-title">
          <h3 id="ping-title" className="flex items-center gap-2 text-sm font-semibold text-soc-text">
            <Wifi className="size-4 text-soc-accent" aria-hidden="true" /> Ping — reachability
          </h3>
          <p className="mt-1 text-[11px] leading-4 text-soc-faint">ICMP note: Windows hosts may drop ping even when TCP services work. TCP port checks live in Network Monitoring.</p>
          <div className="mt-3">
            <label htmlFor="ping-target" className={labelClass}>Target (lab allowlist)</label>
            <input id="ping-target" value={pingTarget} onChange={(e) => setPingTarget(e.target.value)} className={inputClass} placeholder="192.168.1.8" disabled={!canRun} />
          </div>
          <button type="button" className="btn btn-primary mt-3" disabled={!canRun || busy !== null} onClick={() => void run("ping", { target: pingTarget, count: 4 })} title="Runs from Kali via the forced-command runner">
            <Play className="size-3.5" aria-hidden="true" /> {busy === "ping" ? "Starting…" : "Start Ping"}
          </button>
        </section>

        <section className="soc-panel p-4" aria-labelledby="nmap-title">
          <h3 id="nmap-title" className="flex items-center gap-2 text-sm font-semibold text-soc-text">
            <Radar className="size-4 text-soc-violet" aria-hidden="true" /> Nmap — discovery
          </h3>
          <div className="mt-3 grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="nmap-target" className={labelClass}>Target</label>
              <input id="nmap-target" value={nmapTarget} onChange={(e) => setNmapTarget(e.target.value)} className={inputClass} disabled={!canRun} />
            </div>
            <div>
              <label htmlFor="nmap-profile" className={labelClass}>Scan profile</label>
              <select id="nmap-profile" value={nmapProfile} onChange={(e) => setNmapProfile(e.target.value)} className={inputClass} disabled={!canRun}>
                <option value="host">Host discovery</option>
                <option value="common">Common TCP ports</option>
                <option value="service">Service detection</option>
                <option value="full">Full TCP scan (lab-only)</option>
              </select>
            </div>
          </div>
          <button type="button" className="btn btn-secure mt-3" disabled={!canRun || busy !== null} onClick={() => void run("nmap", { target: nmapTarget, profile: nmapProfile })}>
            <Play className="size-3.5" aria-hidden="true" /> {busy === "nmap" ? "Starting…" : "Start Scan"}
          </button>
        </section>

        <section className="soc-panel p-4" aria-labelledby="nikto-title">
          <h3 id="nikto-title" className="flex items-center gap-2 text-sm font-semibold text-soc-text">
            <Globe className="size-4 text-soc-cyan" aria-hidden="true" /> Nikto — web assessment
          </h3>
          <div className="mt-3">
            <label htmlFor="nikto-target" className={labelClass}>Target URL (school system)</label>
            <input id="nikto-target" value={niktoTarget} onChange={(e) => setNiktoTarget(e.target.value)} className={inputClass} disabled={!canRun} />
          </div>
          <button type="button" className="btn btn-primary mt-3" disabled={!canRun || busy !== null} onClick={() => void run("nikto", { target: niktoTarget, timeout_sec: 60 })} title="Defaults to the school portal; 60s budget">
            <Play className="size-3.5" aria-hidden="true" /> {busy === "nikto" ? "Starting…" : "Start Assessment"}
          </button>
        </section>

        <section className="soc-panel p-4" aria-labelledby="hydra-title">
          <h3 id="hydra-title" className="flex items-center gap-2 text-sm font-semibold text-soc-text">
            <KeyRound className="size-4 text-soc-amber" aria-hidden="true" /> Hydra — SSH resilience test
          </h3>
          <p className="mt-1 text-[11px] leading-4 text-soc-faint">
            Lab test account <span className="font-mono">admin</span> only, against Ubuntu SSH. Passwords are used once and never stored. Max 10, one at a time with a 1s delay.
          </p>
          <div className="mt-3 grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="hydra-target" className={labelClass}>Target SSH host</label>
              <input id="hydra-target" value={hydraTarget} onChange={(e) => setHydraTarget(e.target.value)} className={inputClass} disabled={!canRun} />
            </div>
            <div>
              <label htmlFor="hydra-passwords" className={labelClass}>Test passwords (one per line)</label>
              <textarea id="hydra-passwords" value={hydraPasswords} onChange={(e) => setHydraPasswords(e.target.value)} className={inputClass} rows={3} disabled={!canRun} placeholder={"wrong1\nwrong2"} />
            </div>
          </div>
          <button
            type="button"
            className="btn btn-warning mt-3"
            disabled={!canRun || busy !== null}
            onClick={() => {
              const passwords = hydraPasswords.split("\n").map((p) => p.trim()).filter(Boolean).slice(0, 10);
              void run("hydra", { target: hydraTarget, username: "admin", passwords, delay_seconds: 1 });
            }}
          >
            <Play className="size-3.5" aria-hidden="true" /> {busy === "hydra" ? "Starting…" : "Start Test"}
          </button>
        </section>
      </div>

      <section className="soc-panel overflow-hidden" aria-labelledby="history-title">
        <div className="flex items-center gap-2 border-b border-soc-line px-4 py-3">
          <FlaskConical className="size-4 text-soc-accent" aria-hidden="true" />
          <h3 id="history-title" className="text-sm font-semibold text-soc-text">Test history</h3>
          <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Live via WebSocket</span>
        </div>
        {jobs.length === 0 ? (
          <p className="px-4 py-10 text-center text-sm text-soc-muted">No tests yet. Run Ping, Nmap, Nikto, or the controlled Hydra resilience test above.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-soc-raised font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Tool</th>
                  <th scope="col" className="px-4 py-3 font-medium">Target</th>
                  <th scope="col" className="px-4 py-3 font-medium">Started</th>
                  <th scope="col" className="px-4 py-3 font-medium">Duration</th>
                  <th scope="col" className="px-4 py-3 font-medium">Status</th>
                  <th scope="col" className="px-4 py-3 font-medium">Summary</th>
                  <th scope="col" className="px-4 py-3 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-line/70">
                {jobs.map((job) => (
                  <tr key={job.id} className="align-top">
                    <td className="px-4 py-3">
                      <span className="text-xs font-semibold uppercase text-soc-text">{job.tool}</span>
                      <span className="mt-0.5 block font-mono text-[9px] text-soc-faint">{job.profile}</span>
                    </td>
                    <td className="max-w-[220px] px-4 py-3 font-mono text-[11px] text-soc-muted">{job.target}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-soc-faint">{formatTimestamp(job.started_at ?? job.created_at)}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-soc-muted">{job.duration_seconds != null ? `${job.duration_seconds}s` : "—"}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.1em] ${STATUS_STYLES[job.status] ?? STATUS_STYLES.queued}`}>
                        {job.status}
                      </span>
                    </td>
                    <td className="max-w-xs px-4 py-3 text-xs text-soc-muted">{job.summary || job.error || "—"}</td>
                    <td className="px-4 py-3">
                      <span className="flex flex-wrap gap-1.5">
                        <button type="button" className="btn btn-secondary" onClick={() => void toggleDetail(job)}>
                          {expanded === job.id ? "Hide" : "Results"}
                        </button>
                        {(job.status === "running" || job.status === "queued") && canRun ? (
                          <button type="button" className="btn btn-danger" onClick={() => void stop(job.id)}>
                            <Square className="size-3.5" aria-hidden="true" /> Stop
                          </button>
                        ) : null}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {expanded && detail ? (
          <div className="border-t border-soc-line px-4 py-3">
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">Results</p>
            <pre className="mt-2 max-h-72 overflow-auto rounded-lg border border-soc-line bg-slate-900 p-3 text-[11px] leading-5 text-slate-100">
              {JSON.stringify(detail, null, 2).slice(0, 6000)}
            </pre>
          </div>
        ) : null}
      </section>
    </div>
  );
}
