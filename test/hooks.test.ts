import { describe, expect, it } from "vitest";
import { Bundler, type Scheduler } from "../src/bundler";
import {
  InMemoryDeliveryLog,
  type Deliverer,
  type DeliveryResult,
} from "../src/delivery";
import { createHookHandler, type HookStore } from "../src/hooks";

class MemoryStore implements HookStore {
  map = new Map<string, string>();
  async get(k: string) {
    return this.map.get(k) ?? null;
  }
  async put(k: string, v: string) {
    this.map.set(k, v);
  }
}

class ManualScheduler implements Scheduler {
  timers: Array<{ fn: () => Promise<void>; ms: number; cancelled: boolean }> = [];
  schedule(fn: () => Promise<void>, ms: number) {
    const t = { fn, ms, cancelled: false };
    this.timers.push(t);
    return t;
  }
  cancel(handle: unknown) {
    (handle as { cancelled: boolean }).cancelled = true;
  }
  async runAll() {
    const pending = this.timers.filter((t) => !t.cancelled);
    this.timers = [];
    for (const t of pending) await t.fn();
  }
}

class RecordingDeliverer implements Deliverer {
  calls: Array<{ sessionId: string; text: string }> = [];
  behavior: () => Promise<DeliveryResult> = async () => ({ outcome: "delivered" });
  async deliver(sessionId: string, text: string): Promise<DeliveryResult> {
    this.calls.push({ sessionId, text });
    return this.behavior();
  }
}

const ROUTES = JSON.stringify({
  routes: {
    alpha: { sessionId: "sess-alpha", bundleWindowMs: 5000 },
    beta: { sessionId: "sess-beta", bundleWindowMs: 5000 },
  },
});
const TOKEN = "test-hook-token";
const NOW = Date.parse("2026-12-23T00:00:10.000Z"); // 10s into a minute bucket

function setup() {
  const store = new MemoryStore();
  const scheduler = new ManualScheduler();
  const deliverer = new RecordingDeliverer();
  const log = new InMemoryDeliveryLog();
  const bundler = new Bundler({ deliverer, log, scheduler });
  const handler = createHookHandler({
    store,
    routes: ROUTES,
    hookToken: TOKEN,
    bundler,
    now: () => NOW,
  });
  return { store, scheduler, deliverer, log, bundler, handler };
}

type Handler = ReturnType<typeof setup>["handler"];

function post(
  handler: Handler,
  body: unknown,
  headers: Record<string, string> = {},
  rawBody?: string,
): Promise<Response> {
  return handler(
    new Request("https://bridge.example/v1/hooks/custom", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${TOKEN}`,
        ...headers,
      },
      body: rawBody ?? JSON.stringify(body),
    }),
  );
}

describe("hook endpoint: bundling and routing", () => {
  it("coalesces events inside the window into one delivery", async () => {
    const { handler, scheduler, deliverer, log } = setup();
    for (const message of ["m1", "m2", "m3"]) {
      const res = await post(handler, { source: "alpha", event: "audio-request", message });
      expect(res.status).toBe(202);
    }
    expect(deliverer.calls).toHaveLength(0); // nothing sent before the window closes
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(1);
    expect(deliverer.calls[0].sessionId).toBe("sess-alpha");
    const payload = JSON.parse(deliverer.calls[0].text);
    expect(payload.source).toBe("alpha");
    expect(payload.event).toBe("audio-request");
    expect(payload.count).toBe(3);
    expect(payload.events.map((e: { message: string }) => e.message)).toEqual(["m1", "m2", "m3"]);
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ source: "alpha", count: 3, outcome: "delivered" });
  });

  it("keeps the plain shape for a single event", async () => {
    const { handler, scheduler, deliverer } = setup();
    await post(handler, { source: "alpha", event: "audio-request", message: "only" });
    await scheduler.runAll();
    expect(JSON.parse(deliverer.calls[0].text)).toEqual({
      source: "alpha",
      event: "audio-request",
      message: "only",
    });
  });

  it("routes different sources to different destinations", async () => {
    const { handler, scheduler, deliverer } = setup();
    await post(handler, { source: "alpha", event: "e", message: "for-alpha" });
    await post(handler, { source: "beta", event: "e", message: "for-beta" });
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(2);
    const bySession = new Map(deliverer.calls.map((c) => [c.sessionId, JSON.parse(c.text)]));
    expect(bySession.get("sess-alpha").message).toBe("for-alpha");
    expect(bySession.get("sess-beta").message).toBe("for-beta");
  });

  it("refuses an unknown source", async () => {
    const { handler, scheduler, deliverer } = setup();
    const res = await post(handler, { source: "nope", event: "e", message: "x" });
    expect(res.status).toBe(404);
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(0);
  });
});

describe("hook endpoint: idempotency", () => {
  it("answers a repeated Idempotency-Key from the receipt and delivers once", async () => {
    const { handler, scheduler, deliverer } = setup();
    const headers = { "Idempotency-Key": "req-123" };
    const first = await post(handler, { source: "alpha", event: "e", message: "once" }, headers);
    expect(first.status).toBe(202);
    const second = await post(handler, { source: "alpha", event: "e", message: "once" }, headers);
    expect(second.status).toBe(200);
    const body = (await second.json()) as { duplicate?: boolean; receipt?: string };
    expect(body.duplicate).toBe(true);
    expect(body.receipt).toBe("idem:req-123");
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(1);
    expect(JSON.parse(deliverer.calls[0].text).count).toBeUndefined(); // single-event shape
  });
});

describe("hook endpoint: auth, limits, validation", () => {
  it("rejects missing and wrong bearer tokens", async () => {
    const { handler, scheduler, deliverer } = setup();
    const noAuth = await handler(
      new Request("https://bridge.example/v1/hooks/custom", {
        method: "POST",
        body: JSON.stringify({ source: "alpha", event: "e", message: "x" }),
      }),
    );
    expect(noAuth.status).toBe(401);
    const wrong = await post(
      handler,
      { source: "alpha", event: "e", message: "x" },
      { Authorization: "Bearer wrong-token" },
    );
    expect(wrong.status).toBe(401);
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(0);
  });

  it("rate-limits a source at 10 per minute with Retry-After", async () => {
    const { handler } = setup();
    for (let i = 0; i < 10; i++) {
      const res = await post(handler, { source: "alpha", event: "e", message: `m${i}` });
      expect(res.status).toBe(202);
    }
    const over = await post(handler, { source: "alpha", event: "e", message: "one-too-many" });
    expect(over.status).toBe(429);
    expect(Number(over.headers.get("Retry-After"))).toBeGreaterThan(0);
    // a different source is unaffected
    const other = await post(handler, { source: "beta", event: "e", message: "ok" });
    expect(other.status).toBe(202);
  });

  it("rejects oversized bodies and invalid JSON", async () => {
    const { handler } = setup();
    const big = await post(handler, { source: "alpha", event: "e", message: "x".repeat(33_000) });
    expect(big.status).toBe(413);
    const bad = await post(handler, null, {}, "{not json");
    expect(bad.status).toBe(400);
    const missing = await post(handler, { source: "alpha", event: "e" });
    expect(missing.status).toBe(400);
  });
});

describe("delivery outcomes", () => {
  it("records a throwing deliverer as unknown and never retries", async () => {
    const { handler, scheduler, deliverer, log } = setup();
    deliverer.behavior = async () => {
      throw new Error("socket died mid-send");
    };
    await post(handler, { source: "alpha", event: "e", message: "x" });
    await scheduler.runAll();
    expect(deliverer.calls).toHaveLength(1);
    expect(log.entries[0].outcome).toBe("unknown");
    expect(log.entries[0].detail).toContain("socket died");
  });

  it("records a refused delivery as failed", async () => {
    const { handler, scheduler, deliverer, log } = setup();
    deliverer.behavior = async () => ({ outcome: "failed", detail: "no such chat" });
    await post(handler, { source: "alpha", event: "e", message: "x" });
    await scheduler.runAll();
    expect(log.entries[0]).toMatchObject({ outcome: "failed", detail: "no such chat" });
  });
});
