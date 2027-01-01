import { useEffect, useRef } from "react";
import { request } from "../api";
import { serverEvents } from "../sse";

const RETRY_MS = 3000;

// Listens to the server's event stream, connects again when it ends, and calls the callback on
// `eventName` events. What is wrong with the connection is reported by the polls.
export function useSSE(path: string, eventName: string, onMessage: (data: unknown) => void) {
  const cbRef = useRef(onMessage);
  cbRef.current = onMessage;

  useEffect(() => {
    const stop = new AbortController();
    const listen = async () => {
      const res = await request(path, { signal: stop.signal });
      for await (const event of serverEvents(res.body!)) {
        if (event.name === eventName) cbRef.current(JSON.parse(event.data));
      }
    };
    const keepListening = async () => {
      while (!stop.signal.aborted) {
        await listen().catch(() => {});
        await new Promise((resolve) => setTimeout(resolve, RETRY_MS));
      }
    };
    keepListening();
    return () => stop.abort();
  }, [path, eventName]);
}
