"use client";

import { useState, type ReactNode } from "react";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  destructive?: boolean;
  pending?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  destructive = false,
  pending = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  if (!open) {
    return null;
  }
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <button
        type="button"
        aria-label="Close confirmation"
        className="absolute inset-0 bg-black/70 backdrop-blur-sm"
        onClick={onCancel}
      />
      <div className="soc-panel relative w-full max-w-md p-5">
        <h3 className="text-sm font-semibold text-soc-text">{title}</h3>
        <p className="mt-2 text-xs leading-5 text-soc-muted">{message}</p>
        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            disabled={pending}
            className="rounded-lg border border-soc-line px-3.5 py-2 text-xs text-soc-muted transition hover:text-soc-text disabled:opacity-60"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={pending}
            className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition disabled:cursor-wait disabled:opacity-60 ${
              destructive
                ? "border-soc-red/30 bg-soc-red/10 text-soc-red hover:bg-soc-red/20"
                : "border-soc-accent/30 bg-soc-accent/10 text-soc-accent hover:bg-soc-accent/20"
            }`}
          >
            {pending ? "Working…" : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

interface ConfirmTriggerProps {
  title: string;
  message: string;
  confirmLabel?: string;
  destructive?: boolean;
  children: ReactNode;
  onConfirm: () => Promise<void> | void;
}

export function ConfirmButton({
  title,
  message,
  confirmLabel,
  destructive,
  children,
  onConfirm,
}: ConfirmTriggerProps) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);

  async function handleConfirm() {
    setPending(true);
    try {
      await onConfirm();
    } finally {
      setPending(false);
      setOpen(false);
    }
  }

  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        {children}
      </button>
      <ConfirmDialog
        open={open}
        title={title}
        message={message}
        confirmLabel={confirmLabel}
        destructive={destructive}
        pending={pending}
        onConfirm={handleConfirm}
        onCancel={() => setOpen(false)}
      />
    </>
  );
}
