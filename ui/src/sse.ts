export interface ServerEvent {
  name: string;
  data: string;
}

// Reads a stream of server-sent events. The browser's own EventSource cannot send an API key.
export async function* serverEvents(body: ReadableStream<Uint8Array>): AsyncGenerator<ServerEvent> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      text += decoder.decode(value, { stream: true });
      const events = text.split("\n\n");
      text = events.pop()!; // not complete yet
      for (const event of events) {
        const fields = new Map<string, string>();
        for (const line of event.split("\n")) {
          const colon = line.indexOf(":"); // at the start of a line: a comment, our server's heartbeat
          fields.set(line.slice(0, colon), line.slice(colon + 1).trimStart());
        }
        const data = fields.get("data");
        if (data !== undefined) yield { name: fields.get("event") ?? "message", data };
      }
    }
  } finally {
    await reader.cancel().catch(() => {}); // it has failed already
  }
}
