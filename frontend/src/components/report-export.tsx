"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Download, FileText, Printer } from "lucide-react";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";

const REPORT_TYPES = [
  { value: "overview", label: "Security Overview" },
  { value: "alerts", label: "Alert Analysis" },
  { value: "incidents", label: "Incident Summary" },
  { value: "responses", label: "Automated Response" },
  { value: "firewall", label: "Firewall Activity" },
  { value: "threat-intel", label: "Threat Intelligence" },
  { value: "audit", label: "Audit Activity (admin)" },
] as const;

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

export interface ReportExportBase {
  range_hours?: number;
  start_time?: string;
  end_time?: string;
  severity?: string;
  category?: string;
}

async function downloadExport(
  format: "csv" | "pdf",
  payload: Record<string, unknown>,
): Promise<{ ok: true; truncated: boolean } | { ok: false; message: string }> {
  const response = await fetch(`/api/reports/export/${format}`, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
    },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as
      | { error?: { message?: string } }
      | null;
    return { ok: false, message: body?.error?.message ?? "Report generation failed." };
  }
  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") ?? "";
  const match = disposition.match(/filename="([^"]+)"/);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = match?.[1] ?? `air-soc-report.${format}`;
  link.click();
  URL.revokeObjectURL(url);
  return { ok: true, truncated: response.headers.get("x-export-truncated") === "true" };
}

export function ReportGeneratePanel({ base }: { base: ReportExportBase }) {
  const router = useRouter();
  const [reportType, setReportType] = useState<string>("overview");
  const [pending, setPending] = useState<"csv" | "pdf" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleExport(format: "csv" | "pdf") {
    setPending(format);
    setMessage(null);
    setTone(null);
    const result = await downloadExport(format, { ...base, report_type: reportType });
    setPending(null);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(
      result.truncated
        ? "Report downloaded (row limit reached — narrow the period for a complete dataset)."
        : "Report downloaded.",
    );
    router.refresh();
  }

  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="min-w-52">
        <label htmlFor="report-type" className={labelClass}>Report type</label>
        <select
          id="report-type"
          className={inputClass}
          value={reportType}
          onChange={(event) => setReportType(event.target.value)}
        >
          {REPORT_TYPES.map((entry) => (
            <option key={entry.value} value={entry.value}>{entry.label}</option>
          ))}
        </select>
      </div>
      <button
        type="button"
        disabled={pending !== null}
        onClick={() => void handleExport("csv")}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-accent/30 bg-soc-accent/10 px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:bg-soc-accent/20 disabled:cursor-wait disabled:opacity-60"
      >
        <Download className="size-3.5" aria-hidden="true" />
        {pending === "csv" ? "Generating…" : "Export CSV"}
      </button>
      <button
        type="button"
        disabled={pending !== null}
        onClick={() => void handleExport("pdf")}
        className="inline-flex items-center gap-2 rounded-lg border border-violet-400/30 bg-violet-500/10 px-3.5 py-2 text-xs font-medium text-soc-violet transition hover:bg-violet-500/20 disabled:cursor-wait disabled:opacity-60"
      >
        <FileText className="size-3.5" aria-hidden="true" />
        {pending === "pdf" ? "Generating…" : "Export PDF"}
      </button>
      <button
        type="button"
        onClick={() => window.print()}
        className="inline-flex items-center gap-2 rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text"
      >
        <Printer className="size-3.5" aria-hidden="true" />
        Print page
      </button>
      {message ? (
        <p role="status" className={`text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}>
          {message}
        </p>
      ) : null}
    </div>
  );
}
