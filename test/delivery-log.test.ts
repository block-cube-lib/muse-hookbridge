import { describe, expect, it } from "vitest";
import { Bundler } from "../src/bundler";
import {
  InMemoryDeliveryLog,
  KvDeliveryLog,
  type DeliveryRecord,
  type Deliverer,
} from "../src/delivery";

class MemoryKv {
  map = new Map<string, string>();
  async put(k: string, v: string) {
    this.map.set(k, v);
  }
}

const BASE: DeliveryRecord = {
  source: "tech-news",
  sessionId: "session-1",
  count: 1,
  outcome: "unknown",
  detail: "delivery started",
  at: "2026-12-23T00:00:00.000Z",
};

describe("KvDeliveryLog started/final records", () => {
  it("begin writes a started record; record with the id overwrites the same key", async () => {
    const kv = new MemoryKv();
    let n = 0;
    const log = new KvDeliveryLog(kv, () => `id-${++n}`);
    const id = await log.begin(BASE);
    expect(id).toBe("id-1");
    expect(kv.map.size).toBe(1);
    const started = JSON.parse(kv.map.get("delivery/2026-12-23T00:00:00.000Z/id-1")!);
    expect(started).toMatchObject({ state: "started", outcome: "unknown", id: "id-1" });

    await log.record({ ...BASE, id, outcome: "delivered", detail: "chat stream HTTP 200" });
    expect(kv.map.size).toBe(1);
    const final = JSON.parse(kv.map.get("delivery/2026-12-23T00:00:00.000Z/id-1")!);
    expect(final).toMatchObject({ state: "final", outcome: "delivered", id: "id-1" });
  });

  it("record without an id still writes a standalone final record", async () => {
    const kv = new MemoryKv();
    const log = new KvDeliveryLog(kv, () => "id-x");
    await log.record({ ...BASE, outcome: "failed", detail: "no VM lease available" });
    expect(kv.map.size).toBe(1);
    const only = JSON.parse([...kv.map.values()][0]);
    expect(only).toMatchObject({ state: "final", outcome: "failed" });
  });
});

describe("InMemoryDeliveryLog started/final records", () => {
  it("begin + record with the id is a single entry, updated in place", async () => {
    const log = new InMemoryDeliveryLog();
    const id = await log.begin(BASE);
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ state: "started", outcome: "unknown" });
    await log.record({ ...BASE, id, outcome: "delivered" });
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ state: "final", outcome: "delivered", id });
  });
});

describe("Bundler started record", () => {
  it("the started record is in the log while the delivery is still running, then updated in place", async () => {
    let release!: (r: { outcome: "delivered"; detail: string }) => void;
    const deliverer: Deliverer = {
      deliver: () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    };
    const log = new InMemoryDeliveryLog();
    const bundler = new Bundler({ deliverer, log });
    bundler.enqueue(
      { sessionId: "session-1", windowMs: 60_000 },
      {
        source: "tech-news",
        event: "audio-request",
        message: "wake",
        receivedAt: "2026-12-23T00:00:00.000Z",
      },
    );
    const flushed = bundler.flush("tech-news");
    // Let flush reach the deliverer: the started record must already
    // exist — this is the trace an invocation cancelled mid-delivery
    // would leave behind.
    await new Promise((r) => setTimeout(r, 10));
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ state: "started", outcome: "unknown" });

    release({ outcome: "delivered", detail: "chat stream HTTP 200" });
    await flushed;
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ state: "final", outcome: "delivered" });
  });

  it("a delivery whose begin() fails still runs and records its outcome", async () => {
    const log = new InMemoryDeliveryLog();
    log.begin = async () => {
      throw new Error("kv unavailable");
    };
    const deliverer: Deliverer = {
      deliver: async () => ({ outcome: "delivered", detail: "ok" }),
    };
    const bundler = new Bundler({ deliverer, log });
    bundler.enqueue(
      { sessionId: "session-1", windowMs: 60_000 },
      {
        source: "tech-news",
        event: "audio-request",
        message: "wake",
        receivedAt: "2026-12-23T00:00:00.000Z",
      },
    );
    await bundler.flush("tech-news");
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0]).toMatchObject({ state: "final", outcome: "delivered" });
  });
});
