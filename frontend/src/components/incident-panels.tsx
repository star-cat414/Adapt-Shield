"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";

import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from "@/lib/auth-constants";
import type {
  AssignableUser,
  IncidentStatusValue,
  IncidentSummary,
} from "@/types";

const inputClass =
  "w-full rounded-lg border border-soc-line bg-soc-raised px-3 py-2 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none";
const labelClass =
  "mb-1.5 block font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint";
const submitClass =
  "rounded-lg border border-soc-accent/25 bg-soc-accent/[0.08] px-3.5 py-2 text-xs font-medium text-soc-accent transition hover:border-soc-accent/40 hover:bg-soc-accent/10 disabled:cursor-wait disabled:opacity-60";

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  return document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

type MutationResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string };

async function mutate(
  url: string,
  method: string,
  body?: Record<string, unknown>,
): Promise<MutationResult> {
  try {
    const response = await fetch(url, {
      method,
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        [CSRF_HEADER_NAME]: readCookie(CSRF_COOKIE_NAME) ?? "",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const payload = (await response.json().catch(() => null)) as
      | Record<string, unknown>
      | null;
    if (!response.ok) {
      const message =
        payload && typeof payload === "object" && "error" in payload
          ? ((payload as { error?: { message?: string } }).error?.message ??
            "The change could not be completed.")
          : "The change could not be completed.";
      return { ok: false, message };
    }
    return { ok: true, data: (payload ?? {}) as Record<string, unknown> };
  } catch {
    return { ok: false, message: "The control-plane API could not be reached." };
  }
}

function parseAlertIds(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter(Boolean)
    .slice(0, 100);
}

function FormMessage({
  message,
  tone,
}: {
  message: string | null;
  tone: "ok" | "error" | null;
}) {
  if (!message) {
    return null;
  }
  return (
    <p
      role="status"
      className={`text-[11px] leading-5 ${tone === "ok" ? "text-soc-green" : "text-soc-amber"}`}
    >
      {message}
    </p>
  );
}

interface CreateFormProps {
  assignableUsers: AssignableUser[];
  canAssign: boolean;
}

export function IncidentCreateForm({ assignableUsers, canAssign }: CreateFormProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const get = (key: string) => String(data.get(key) ?? "").trim();

    setPending(true);
    setMessage(null);
    setTone(null);

    const payload: Record<string, unknown> = {
      title: get("title"),
      incident_type: get("incident_type") || "unknown",
    };
    if (get("description")) payload.description = get("description");
    if (get("severity")) payload.severity = get("severity");
    if (get("source_ip")) payload.source_ip = get("source_ip");
    if (get("destination_ip")) payload.destination_ip = get("destination_ip");
    if (get("protocol")) payload.protocol = get("protocol");
    if (get("detection_source")) payload.detection_source = get("detection_source");
    if (canAssign && get("assigned_user_id")) {
      payload.assigned_user_id = get("assigned_user_id");
    }
    const alertIds = parseAlertIds(get("alert_ids"));
    if (alertIds.length) payload.alert_ids = alertIds;

    const result = await mutate("/api/incidents", "POST", payload);
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    const number = typeof result.data.incident_number === "string" ? result.data.incident_number : null;
    setMessage(number ? `Created ${number}.` : "Incident created.");
    form.reset();
    router.refresh();
    if (typeof result.data.id === "string") {
      router.push(`/incidents/${result.data.id}`);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div className="sm:col-span-2">
        <label htmlFor="new-title" className={labelClass}>Title *</label>
        <input id="new-title" name="title" required maxLength={255} placeholder="e.g. SSH brute force from 203.0.113.50" className={inputClass} />
      </div>
      <div>
        <label htmlFor="new-severity" className={labelClass}>Severity (auto if empty)</label>
        <select id="new-severity" name="severity" className={inputClass} defaultValue="">
          <option value="">Auto from alerts / medium</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>
      <div>
        <label htmlFor="new-type" className={labelClass}>Incident type</label>
        <input id="new-type" name="incident_type" maxLength={64} placeholder="brute-force" className={inputClass} />
      </div>
      <div>
        <label htmlFor="new-detection" className={labelClass}>Detection source</label>
        <select id="new-detection" name="detection_source" className={inputClass} defaultValue="">
          <option value="">Not specified</option>
          <option value="wazuh">Wazuh</option>
          <option value="suricata">Suricata</option>
          <option value="nginx">Nginx</option>
          <option value="manual">Manual</option>
          <option value="other">Other</option>
        </select>
      </div>
      <div>
        <label htmlFor="new-source-ip" className={labelClass}>Source IP</label>
        <input id="new-source-ip" name="source_ip" placeholder="203.0.113.50" className={inputClass} />
      </div>
      <div>
        <label htmlFor="new-dest-ip" className={labelClass}>Destination IP</label>
        <input id="new-dest-ip" name="destination_ip" placeholder="192.168.56.10" className={inputClass} />
      </div>
      <div>
        <label htmlFor="new-protocol" className={labelClass}>Protocol</label>
        <input id="new-protocol" name="protocol" placeholder="tcp" className={inputClass} />
      </div>
      {canAssign ? (
        <div>
          <label htmlFor="new-assignee" className={labelClass}>Assign to</label>
          <select id="new-assignee" name="assigned_user_id" className={inputClass} defaultValue="">
            <option value="">Unassigned</option>
            {assignableUsers.map((user) => (
              <option key={user.id} value={user.id}>
                {user.username} ({user.roles.join(", ")})
              </option>
            ))}
          </select>
        </div>
      ) : null}
      <div className="sm:col-span-2 xl:col-span-2">
        <label htmlFor="new-description" className={labelClass}>Description</label>
        <textarea id="new-description" name="description" rows={3} maxLength={5000} className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="new-alerts" className={labelClass}>Alerts to associate (one UUID or Wazuh ID per line)</label>
        <textarea id="new-alerts" name="alert_ids" rows={3} placeholder="1796797625.122301" className={inputClass} />
      </div>
      <div className="flex items-end gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Creating…" : "Create incident"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function IncidentEditForm({ incident }: { incident: IncidentSummary }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const get = (key: string) => String(data.get(key) ?? "").trim();
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/incidents/${incident.id}`, "PUT", {
      title: get("title"),
      description: get("description") || null,
      severity: get("severity"),
      incident_type: get("incident_type") || "unknown",
      source_ip: get("source_ip") || null,
      destination_ip: get("destination_ip") || null,
      protocol: get("protocol") || null,
      detection_source: get("detection_source") || null,
      resolution_summary: get("resolution_summary") || null,
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Incident updated.");
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div className="sm:col-span-2">
        <label htmlFor="edit-title" className={labelClass}>Title *</label>
        <input id="edit-title" name="title" required maxLength={255} defaultValue={incident.title} className={inputClass} />
      </div>
      <div>
        <label htmlFor="edit-severity" className={labelClass}>Severity</label>
        <select id="edit-severity" name="severity" defaultValue={incident.severity} className={inputClass}>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>
      <div>
        <label htmlFor="edit-type" className={labelClass}>Incident type</label>
        <input id="edit-type" name="incident_type" maxLength={64} defaultValue={incident.incident_type} className={inputClass} />
      </div>
      <div>
        <label htmlFor="edit-detection" className={labelClass}>Detection source</label>
        <input id="edit-detection" name="detection_source" maxLength={64} defaultValue={incident.detection_source ?? ""} className={inputClass} />
      </div>
      <div>
        <label htmlFor="edit-source-ip" className={labelClass}>Source IP</label>
        <input id="edit-source-ip" name="source_ip" defaultValue={incident.source_ip ?? ""} className={inputClass} />
      </div>
      <div>
        <label htmlFor="edit-dest-ip" className={labelClass}>Destination IP</label>
        <input id="edit-dest-ip" name="destination_ip" defaultValue={incident.destination_ip ?? ""} className={inputClass} />
      </div>
      <div>
        <label htmlFor="edit-protocol" className={labelClass}>Protocol</label>
        <input id="edit-protocol" name="protocol" defaultValue={incident.protocol ?? ""} className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="edit-description" className={labelClass}>Description</label>
        <textarea id="edit-description" name="description" rows={3} maxLength={5000} defaultValue={incident.description ?? ""} className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="edit-resolution" className={labelClass}>Resolution summary</label>
        <textarea id="edit-resolution" name="resolution_summary" rows={3} maxLength={5000} defaultValue={incident.resolution_summary ?? ""} className={inputClass} />
      </div>
      <div className="flex items-end gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Saving…" : "Save changes"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

interface StatusFormProps {
  incidentId: string;
  currentStatus: string;
  allowedStatuses: string[];
}

export function IncidentStatusForm({ incidentId, currentStatus, allowedStatuses }: StatusFormProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  if (allowedStatuses.length === 0) {
    return <p className="text-xs text-soc-faint">No further transitions are available for this incident.</p>;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const target = String(data.get("status") ?? "").trim() as IncidentStatusValue;
    const summary = String(data.get("resolution_summary") ?? "").trim();
    if (target === "resolved" && !summary) {
      setTone("error");
      setMessage("A resolution summary is required to resolve an incident.");
      return;
    }
    const verb = target === "resolved" ? "resolve" : target === "closed" ? "close" : `move to ${target}`;
    if (!window.confirm(`Confirm: ${verb} this incident?`)) {
      return;
    }
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/incidents/${incidentId}/status`, "PATCH", {
      status: target,
      ...(summary ? { resolution_summary: summary } : {}),
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(`Status changed to ${target}.`);
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-[1fr_2fr_auto] sm:items-end">
      <div>
        <label htmlFor="status-target" className={labelClass}>Move from {currentStatus} to</label>
        <select id="status-target" name="status" className={inputClass} defaultValue={allowedStatuses[0]}>
          {allowedStatuses.map((status) => (
            <option key={status} value={status}>{status}</option>
          ))}
        </select>
      </div>
      <div>
        <label htmlFor="status-summary" className={labelClass}>Resolution summary (required to resolve)</label>
        <input id="status-summary" name="resolution_summary" maxLength={5000} placeholder="What was done and confirmed?" className={inputClass} />
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Applying…" : "Change status"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

interface AssignFormProps {
  incidentId: string;
  currentAssigneeId: string | null;
  assignableUsers: AssignableUser[];
}

export function IncidentAssignForm({ incidentId, currentAssigneeId, assignableUsers }: AssignFormProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = String(new FormData(event.currentTarget).get("assignee") ?? "");
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/incidents/${incidentId}/assign`, "PATCH", {
      assigned_user_id: value || null,
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage(value ? "Incident assigned." : "Incident unassigned.");
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="flex flex-wrap items-end gap-3">
      <div className="min-w-56 flex-1">
        <label htmlFor="assignee" className={labelClass}>Assigned user</label>
        <select id="assignee" name="assignee" className={inputClass} defaultValue={currentAssigneeId ?? ""}>
          <option value="">Unassigned</option>
          {assignableUsers.map((user) => (
            <option key={user.id} value={user.id}>
              {user.username} ({user.roles.join(", ")})
            </option>
          ))}
        </select>
      </div>
      <button type="submit" disabled={pending} className={submitClass}>
        {pending ? "Saving…" : "Update assignment"}
      </button>
      <FormMessage message={message} tone={tone} />
    </form>
  );
}

export function AssociateAlertsForm({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const ids = parseAlertIds(String(new FormData(form).get("alert_ids") ?? ""));
    if (ids.length === 0) {
      setTone("error");
      setMessage("Enter at least one alert UUID or Wazuh ID.");
      return;
    }
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/incidents/${incidentId}/alerts`, "POST", { alert_ids: ids });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Alerts associated.");
    form.reset();
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3">
      <div>
        <label htmlFor="associate-alerts" className={labelClass}>Alert UUIDs or Wazuh IDs (one per line)</label>
        <textarea id="associate-alerts" name="alert_ids" rows={3} placeholder={"1796797625.122301\n<alert UUID>"} className={inputClass} />
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Associating…" : "Associate alerts"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function RemoveAlertButton({ incidentId, alertRef }: { incidentId: string; alertRef: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function handleRemove() {
    if (!window.confirm("Remove this alert association? The original alert will be kept.")) {
      return;
    }
    setPending(true);
    const result = await mutate(
      `/api/incidents/${incidentId}/alerts/${encodeURIComponent(alertRef)}`,
      "DELETE",
    );
    setPending(false);
    if (result.ok) {
      router.refresh();
    }
  }

  return (
    <button
      type="button"
      onClick={handleRemove}
      disabled={pending}
      className="text-[11px] font-medium text-soc-amber hover:text-soc-red disabled:opacity-60"
    >
      {pending ? "Removing…" : "Remove"}
    </button>
  );
}

export function IncidentNoteForm({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const content = String(new FormData(form).get("content") ?? "").trim();
    if (!content) {
      setTone("error");
      setMessage("Note content must not be empty.");
      return;
    }
    setPending(true);
    setMessage(null);
    setTone(null);
    const kind = String(new FormData(form).get("kind") ?? "note");
    const result = await mutate(`/api/incidents/${incidentId}/notes`, "POST", { content, kind });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Note added.");
    form.reset();
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3">
      <div>
        <label htmlFor="note-kind" className={labelClass}>Note type</label>
        <select id="note-kind" name="kind" className={inputClass} defaultValue="note">
          <option value="note">Note</option>
          <option value="finding">Finding</option>
          <option value="false_positive">False-positive explanation</option>
        </select>
      </div>
      <div>
        <label htmlFor="note-content" className={labelClass}>Add investigation note</label>
        <textarea
          id="note-content"
          name="content"
          required
          rows={3}
          maxLength={5000}
          placeholder="Findings, evidence, actions taken, next steps…"
          className={inputClass}
        />
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Adding…" : "Add note"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}


export function EditNoteButton({
  incidentId,
  noteId,
  currentContent,
}: {
  incidentId: string;
  noteId: string;
  currentContent: string;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function handleEdit() {
    const next = window.prompt("Edit investigation note:", currentContent);
    if (next === null) return;
    if (!next.trim()) {
      setMessage("Note content must not be empty.");
      return;
    }
    setPending(true);
    setMessage(null);
    const result = await mutate(`/api/incidents/${incidentId}/notes/${noteId}`, "PUT", {
      content: next.trim(),
    });
    setPending(false);
    if (!result.ok) {
      setMessage(result.message);
      return;
    }
    router.refresh();
  }

  return (
    <span className="flex flex-col items-start gap-1">
      <button
        type="button"
        onClick={() => void handleEdit()}
        disabled={pending}
        className="text-[11px] font-medium text-soc-accent hover:text-soc-text disabled:opacity-60"
      >
        {pending ? "Saving?" : "Edit"}
      </button>
      <FormMessage message={message} tone="error" />
    </span>
  );
}

export function EvidenceForm({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [tone, setTone] = useState<"ok" | "error" | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const get = (key: string) => String(data.get(key) ?? "").trim();
    setPending(true);
    setMessage(null);
    setTone(null);
    const result = await mutate(`/api/incidents/${incidentId}/evidence`, "POST", {
      kind: get("kind"),
      reference: get("reference"),
      ...(get("description") ? { description: get("description") } : {}),
    });
    setPending(false);
    if (!result.ok) {
      setTone("error");
      setMessage(result.message);
      return;
    }
    setTone("ok");
    setMessage("Evidence reference added.");
    form.reset();
    router.refresh();
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2">
      <div>
        <label htmlFor="evidence-kind" className={labelClass}>Evidence kind</label>
        <select id="evidence-kind" name="kind" className={inputClass} defaultValue="alert_ref">
          <option value="alert_ref">Wazuh alert reference</option>
          <option value="ip">IP address</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="hash">File hash</option>
          <option value="log_ref">Log reference</option>
          <option value="suricata_ref">Suricata event reference</option>
          <option value="nginx_ref">Nginx access-log reference</option>
          <option value="other">Other</option>
        </select>
      </div>
      <div>
        <label htmlFor="evidence-reference" className={labelClass}>Reference *</label>
        <input id="evidence-reference" name="reference" required maxLength={512} placeholder="Alert UUID / Wazuh ID / IP / log path:line" className={inputClass} />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="evidence-description" className={labelClass}>Description (optional)</label>
        <input id="evidence-description" name="description" maxLength={1000} className={inputClass} />
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" disabled={pending} className={submitClass}>
          {pending ? "Adding?" : "Add evidence"}
        </button>
        <FormMessage message={message} tone={tone} />
      </div>
    </form>
  );
}

export function EvidenceDeleteButton({
  incidentId,
  evidenceId,
}: {
  incidentId: string;
  evidenceId: string;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function handleDelete() {
    if (!window.confirm("Remove this evidence reference? The removal is recorded in the timeline.")) {
      return;
    }
    setPending(true);
    const result = await mutate(`/api/incidents/${incidentId}/evidence/${evidenceId}`, "DELETE");
    setPending(false);
    if (result.ok) {
      router.refresh();
    }
  }

  return (
    <button
      type="button"
      onClick={() => void handleDelete()}
      disabled={pending}
      className="text-[11px] font-medium text-soc-amber hover:text-soc-red disabled:opacity-60"
    >
      {pending ? "Removing?" : "Remove"}
    </button>
  );
}
