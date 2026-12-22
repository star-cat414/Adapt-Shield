"use client";

import { useEffect, useRef, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Search } from "lucide-react";

/**
 * Debounced free-text search for the alerts page. Updates the `q` query
 * param (preserving every other filter) after 400ms of typing pause, so
 * the server-side filtered list refreshes without a request per keystroke.
 */
export function AlertSearchInput({ initialValue }: { initialValue: string }) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const [value, setValue] = useState(initialValue);
  const [prevInitial, setPrevInitial] = useState(initialValue);
  const timer = useRef<number | null>(null);

  // Keep the draft in sync when the URL param changes externally
  // (React's adjust-state-during-render pattern).
  if (prevInitial !== initialValue) {
    setPrevInitial(initialValue);
    setValue(initialValue);
  }

  useEffect(() => {
    return () => {
      if (timer.current !== null) {
        window.clearTimeout(timer.current);
      }
    };
  }, []);

  const onChange = (next: string) => {
    setValue(next);
    if (timer.current !== null) {
      window.clearTimeout(timer.current);
    }
    timer.current = window.setTimeout(() => {
      const params = new URLSearchParams(searchParams.toString());
      const trimmed = next.trim();
      if (trimmed) {
        params.set("q", trimmed);
      } else {
        params.delete("q");
      }
      params.set("page", "1");
      const serialized = params.toString();
      router.replace(serialized ? `${pathname}?${serialized}` : pathname, {
        scroll: false,
      });
    }, 400);
  };

  return (
    <div className="relative">
      <Search
        className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-soc-faint"
        aria-hidden="true"
      />
      <input
        type="search"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder="Search description, path, IP, agent…"
        aria-label="Search alerts"
        className="w-full rounded-lg border border-soc-line bg-soc-raised py-2 pl-9 pr-3 text-xs text-soc-text focus:border-soc-accent/40 focus:outline-none"
      />
    </div>
  );
}
