import { useCallback, useEffect, useRef, useState } from "react";

const POLL_MS = 15_000;

interface Result<T> {
  data: T | null;
  error: Error | null;
  /** When `data` arrived. */
  updated: Date | null;
}

export interface PollingState<T> extends Result<T> {
  busy: boolean;
  refresh: () => void;
}

// Runs an async fetch function again and again, `every` so often, and at once when `key` changes. One
// call at a time: an old answer cannot replace a newer one, and a slow server does not get ever more to do.
export function usePolling<T>(fn: () => Promise<T>, { every = POLL_MS, key = "" } = {}): PollingState<T> {
  const [result, setResult] = useState<Result<T>>({ data: null, error: null, updated: null });
  const [busy, setBusy] = useState(false);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const poll = useRef({ active: false, running: false, again: false, timer: 0 }).current;

  const refresh = useCallback(async () => {
    poll.again = true;
    if (poll.running) return;
    poll.running = true;
    setBusy(true);
    let wait = every;
    while (poll.again) {
      poll.again = false;
      try {
        const data = await fnRef.current();
        setResult({ data, error: null, updated: new Date() });
        wait = every;
      } catch (e) {
        const error = e instanceof Error ? e : new Error(String(e));
        setResult((last) => ({ ...last, error }));
        wait = Math.min(every, POLL_MS);
      }
    }
    poll.running = false;
    setBusy(false);
    clearTimeout(poll.timer);
    if (poll.active) poll.timer = window.setTimeout(refresh, wait);
  }, [poll, every]);

  useEffect(() => {
    poll.active = true;
    refresh();
    return () => {
      poll.active = false;
      clearTimeout(poll.timer);
    };
  }, [poll, refresh, key]);

  return { ...result, busy, refresh };
}
