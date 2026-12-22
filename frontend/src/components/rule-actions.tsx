"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Power, PowerOff, RefreshCw, Undo2 } from "lucide-react";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";

function readCookie(name: string): string | undefined {
  return document.cookie
    .split(";")
    .map((entry) => entry.trim())
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

type MutationResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string };

async function mutate(url: string): Promise<MutationResult> {
  try {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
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

interface RuleActionsProps {
  ruleDbId: string;
  source: string;
  enabled: boolean;
  engine: string;
  externalId: string;
}

/** Enable/disable/rollback controls — only for AI-generated rules. */
export function RuleActions({ ruleDbId, source, enabled, engine, externalId }: RuleActionsProps) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<"disable" | "rollback" | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  if (source !== "ai_generated") {
    return <span className="text-[11px] text-soc-faint" title="Built-in rules are read-only here">—</span>;
  }

  const run = async (action: "enable" | "disable" | "rollback") => {
    setPending(action);
    setFeedback(null);
    const result = await mutate(`/api/rules/${ruleDbId}/${action}`);
    setPending(null);
    setConfirm(null);
    if (result.ok) {
      setFeedback(
        action === "rollback" ? "Rolled back." : action === "enable" ? "Rule enabled." : "Rule disabled.",
      );
      router.refresh();
    } else {
      setFeedback(result.message);
    }
  };

  return (
    <span className="flex flex-col items-start gap-1">
      <span className="flex flex-wrap gap-1.5">
        {enabled ? (
          <button
            type="button"
            className="btn btn-warning"
            disabled={pending !== null}
            title="Disable this AI rule (engine reloads)"
            onClick={() => setConfirm("disable")}
          >
            <PowerOff className="size-3.5" aria-hidden="true" />
            {pending === "disable" ? "Working…" : "Disable"}
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-success"
            disabled={pending !== null}
            title="Enable this AI rule (engine reloads)"
            onClick={() => void run("enable")}
          >
            <Power className="size-3.5" aria-hidden="true" />
            {pending === "enable" ? "Working…" : "Enable"}
          </button>
        )}
        <button
          type="button"
          className="btn btn-danger"
          disabled={pending !== null}
          title="Remove this AI rule from the engine (previous version restored if any)"
          onClick={() => setConfirm("rollback")}
        >
          <Undo2 className="size-3.5" aria-hidden="true" />
          {pending === "rollback" ? "Working…" : "Rollback"}
        </button>
      </span>
      {feedback ? (
        <span role="status" className="text-[10px] leading-4 text-soc-muted">
          {feedback}
        </span>
      ) : null}
      <ConfirmDialog
        open={confirm === "disable"}
        title="Disable this rule?"
        message={`Rule ${externalId} (${engine}) will be disabled in the ${engine} engine. You can re-enable it anytime.`}
        confirmLabel="Disable rule"
        destructive
        pending={pending === "disable"}
        onConfirm={() => void run("disable")}
        onCancel={() => setConfirm(null)}
      />
      <ConfirmDialog
        open={confirm === "rollback"}
        title="Roll back this AI rule?"
        message={`Rule ${externalId} (${engine}) will be removed from the engine configuration (or restored to its previous version). A backup of the current file is kept.`}
        confirmLabel="Roll back"
        destructive
        pending={pending === "rollback"}
        onConfirm={() => void run("rollback")}
        onCancel={() => setConfirm(null)}
      />
    </span>
  );
}

/** Restore an earlier immutable version (creates a new version; history preserved). */
export function RuleVersionRollback({
  ruleDbId,
  versions,
}: {
  ruleDbId: string;
  versions: Array<{ version_number: number; deployment_status: string }>;
}) {
  const router = useRouter();
  const [pendingVersion, setPendingVersion] = useState<number | null>(null);
  const [confirmVersion, setConfirmVersion] = useState<number | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  if (versions.length < 2) return null;

  const run = async (versionNumber: number) => {
    setPendingVersion(versionNumber);
    setFeedback(null);
    try {
      const response = await fetch(`/api/rules/${ruleDbId}/rollback`, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
        },
        body: JSON.stringify({ target_version_number: versionNumber }),
      });
      const payload = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "error" in payload
            ? (((payload as { error?: { message?: string } }).error?.message ?? "The operation failed.") as string)
            : "The operation failed.";
        setFeedback(message);
      } else {
        setFeedback(`Restored version ${versionNumber} as a new version. Full history preserved.`);
        router.refresh();
      }
    } catch {
      setFeedback("The control-plane API could not be reached.");
    } finally {
      setPendingVersion(null);
      setConfirmVersion(null);
    }
  };

  return (
    <div>
      <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
        Restore earlier version
      </p>
      <div className="mt-1.5 flex flex-wrap gap-1.5">
        {versions.map((version) => (
          <button
            key={version.version_number}
            type="button"
            className="btn btn-secondary"
            disabled={pendingVersion !== null}
            onClick={() => setConfirmVersion(version.version_number)}
          >
            <Undo2 className="size-3.5" aria-hidden="true" />
            v{version.version_number}
          </button>
        ))}
      </div>
      {feedback ? (
        <p role="status" className="mt-1.5 text-[10px] leading-4 text-soc-muted">
          {feedback}
        </p>
      ) : null}
      <ConfirmDialog
        open={confirmVersion !== null}
        title="Restore this version?"
        message={`The content of version ${confirmVersion} will be redeployed as a new version. All previous versions remain in history and a backup of the current file is kept.`}
        confirmLabel="Restore version"
        destructive
        pending={pendingVersion !== null}
        onConfirm={() => confirmVersion !== null && void run(confirmVersion)}
        onCancel={() => setConfirmVersion(null)}
      />
    </div>
  );
}

/** Refreshes the registry from the Ubuntu rule files. */
export function SyncRulesButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const run = async () => {
    setPending(true);
    setFeedback(null);
    const result = await mutate("/api/rules/sync-from-host");
    setPending(false);
    if (result.ok) {
      setFeedback(
        `Synced: ${String(result.data.suricata_existing ?? 0)} Suricata · ${String(result.data.wazuh_existing ?? 0)} Wazuh rules.`,
      );
      router.refresh();
    } else {
      setFeedback(result.message);
    }
  };

  return (
    <span className="flex flex-col items-start gap-1.5 sm:items-end">
      <button
        type="button"
        className="btn btn-primary"
        disabled={pending}
        title="Read the current rule files from Ubuntu and refresh the registry"
        onClick={() => void run()}
      >
        <RefreshCw className={`size-3.5 ${pending ? "animate-spin" : ""}`} aria-hidden="true" />
        {pending ? "Syncing…" : "Sync from Ubuntu"}
      </button>
      {feedback ? (
        <span role="status" className="max-w-xs text-[11px] leading-5 text-soc-muted">
          {feedback}
        </span>
      ) : null}
    </span>
  );
}
