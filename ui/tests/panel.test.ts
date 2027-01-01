// Run with `npm test`: Node executes the TypeScript directly, no test framework needed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { api, ApiError, request, setApiKey } from "../src/api.ts";
import type { AegisEvent } from "../src/api.ts";
import { serverEvents } from "../src/sse.ts";
import { countSeverities, countUpTo, openPorts } from "../src/summary.ts";
import { ago, parseServerDate, when } from "../src/time.ts";

process.env.TZ = "Europe/Istanbul"; // UTC+3

test("the server's times are UTC, with and without a zone", () => {
  for (const ts of ["2027-01-01T21:56:15.123456", "2027-01-01T21:56:15.123456Z", "2027-01-02T00:56:15.123456+03:00"]) {
    assert.equal(parseServerDate(ts).toISOString(), "2027-01-01T21:56:15.123Z");
  }
});

test("a time is shown as local time, with the date unless it was today", () => {
  const now = new Date();
  assert.equal(when(now.toISOString().replace("Z", "")), now.toLocaleTimeString("tr-TR"));
  assert.equal(when("2026-12-30T22:10:20"), "31.12.2026 01:10:20");
});

test("age of an entry", () => {
  const before = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString().replace("Z", "");
  assert.deepEqual([0, 5, 200, 5000].map((m) => ago(before(m))), ["az önce", "5 dk önce", "3 sa önce", "3 gün önce"]);
});

test("every alert is counted once, whatever its severity is called", () => {
  const counts = countSeverities({ critical: 1, high: 2, HIGH: 3, medium: 4, Warning: 5, constructor: 6 });
  assert.deepEqual(counts, { critical: 1, high: 5, medium: 4, low: 0, other: 11 });
});

test("a list that may be cut off says so", () => {
  assert.equal(countUpTo(200, 199), "199");
  assert.equal(countUpTo(200, 200), "200+");
  assert.equal(countUpTo(1000, 1000, 12), "12+"); // 1000 reports about 12 ports
});

test("a port that several scans have reported is listed once, with the newest report", () => {
  const report = (id: number, port: number) =>
    ({ id, timestamp: `2027-01-0${id}T00:00:00`, data: { host: "10.0.0.5", port, service: "ssh" } }) as unknown as AegisEvent;
  assert.deepEqual(openPorts([report(3, 22), report(2, 80), report(1, 22)]), [
    { address: "10.0.0.5:22", service: "ssh", seen: "2027-01-03T00:00:00" },
    { address: "10.0.0.5:80", service: "ssh", seen: "2027-01-02T00:00:00" },
  ]);
});

test("events are put together from any pieces the network delivers", async () => {
  const bytes = new TextEncoder().encode(
    ': heartbeat\n\nevent: alert\ndata: {"title": "Şüpheli süreç: a"}\n\n: heartbeat\n\nevent: alert\ndata: {"id": 2}\n\nevent: al',
  );
  for (const size of [1, 7, bytes.length]) {
    const pieces = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < bytes.length; i += size) controller.enqueue(bytes.slice(i, i + size));
        controller.close();
      },
    });
    const events = [];
    for await (const event of serverEvents(pieces)) events.push(event);
    assert.deepEqual(events, [
      { name: "alert", data: '{"title": "Şüpheli süreç: a"}' },
      { name: "alert", data: '{"id": 2}' },
    ]);
  }
});

// Answers every request the same way and returns what was asked.
function answerWith(t: { mock: typeof import("node:test").mock }, status: number, body: unknown) {
  const asked: Request[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    asked.push(new Request(url, init));
    return new Response(JSON.stringify(body), { status });
  });
  return asked;
}

test("a refused request fails with the server's reason", async (t) => {
  answerWith(t, 404, { detail: "Alert not found" });
  await assert.rejects(api.updateAlertStatus(7, "closed"), {
    status: 404,
    message: "HTTP 404 Alert not found (/api/alerts/7/status)",
  });
  t.mock.reset();
  answerWith(t, 422, { detail: [{ msg: "String should have at most 128 characters" }] });
  await assert.rejects(api.updateAlertTriage(7, { assignee: "x" }), /at most 128 characters/);
});

test("the API key goes with every request once it was entered", async (t) => {
  const asked = answerWith(t, 401, { detail: "Invalid or missing API key (X-API-Key)" });
  const refused = (path: string, init?: RequestInit) => request(path, init).catch((e) => e as ApiError);

  assert.equal((await refused("/api/stats")).keySent, false);
  setApiKey("k1");
  assert.equal((await refused("/api/stats")).keySent, true); // it is the wrong one
  await refused("/api/stream", { signal: new AbortController().signal });
  await api.updateAlertTriage(7, { assignee: "x" }).catch(() => {});
  assert.deepEqual(asked.map((r) => r.headers.get("X-API-Key")), [null, "k1", "k1", "k1"]);
  assert.equal(asked[3].headers.get("Content-Type"), "application/json");
});
