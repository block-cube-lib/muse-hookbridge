import { describe, expect, it } from "vitest";
import { UpgradeRejected } from "../src/protocol/link";
import {
  createWorkersConnect,
  upgradeUrl,
  type WorkerWebSocketLike,
} from "../src/ws-client";

class FakeWebSocket implements WorkerWebSocketLike {
  binaryType = "blob";
  accepted = false;
  sent: Uint8Array[] = [];
  closed = false;
  private listeners = new Map<string, Array<(event: { data?: unknown; code?: number }) => void>>();

  accept() {
    this.accepted = true;
  }
  send(data: ArrayBuffer) {
    this.sent.push(new Uint8Array(data));
  }
  close() {
    this.closed = true;
  }
  addEventListener(
    type: "message" | "close" | "error",
    listener: (event: { data?: unknown; code?: number }) => void,
  ) {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }
  emit(type: "message" | "close" | "error", event: { data?: unknown; code?: number }) {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }
}

describe("upgradeUrl", () => {
  it("rewrites wss/ws to https/http for Workers fetch", () => {
    expect(upgradeUrl("wss://hatch.metaaivm.com/v1/noise?vm_id=x")).toBe(
      "https://hatch.metaaivm.com/v1/noise?vm_id=x",
    );
    expect(upgradeUrl("ws://localhost:9/x")).toBe("http://localhost:9/x");
  });
});

describe("createWorkersConnect", () => {
  it("upgrades with headers, accepts, queues inbound, sends exact bytes", async () => {
    const ws = new FakeWebSocket();
    let seenUrl = "";
    let seenHeaders: Record<string, string> = {};
    const connect = createWorkersConnect(async (url, init) => {
      seenUrl = url;
      seenHeaders = init.headers;
      return { status: 101, webSocket: ws };
    });
    const socket = await connect("wss://hatch.metaaivm.com/v1/noise?vm_id=vm-1", {
      Authorization: "Bearer vm-auth",
    });
    expect(seenUrl).toBe("https://hatch.metaaivm.com/v1/noise?vm_id=vm-1");
    expect(seenHeaders.Upgrade).toBe("websocket");
    expect(seenHeaders.Authorization).toBe("Bearer vm-auth");
    expect(ws.binaryType).toBe("arraybuffer");
    expect(ws.accepted).toBe(true);

    // A message arriving before recv() is queued, in order.
    ws.emit("message", { data: new Uint8Array([1, 2]).buffer });
    ws.emit("message", { data: new Uint8Array([3]).buffer });
    expect([...(await socket.recv())]).toEqual([1, 2]);
    expect([...(await socket.recv())]).toEqual([3]);

    // A pending recv() resolves on the next message.
    const pending = socket.recv();
    ws.emit("message", { data: new Uint8Array([4, 5, 6]).buffer });
    expect([...(await pending)]).toEqual([4, 5, 6]);

    // send() passes exactly the frame bytes (a view into a larger
    // buffer must not leak its neighbours).
    const backing = new Uint8Array([9, 7, 8, 9]);
    await socket.send(backing.subarray(1, 3));
    expect([...ws.sent[0]]).toEqual([7, 8]);
  });

  it("a refused upgrade becomes UpgradeRejected with the HTTP status", async () => {
    const connect = createWorkersConnect(async () => ({ status: 403, webSocket: null }));
    const err = await connect("wss://hatch.metaaivm.com/v1/noise?vm_id=vm-1", {}).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(UpgradeRejected);
    expect((err as UpgradeRejected).status).toBe(403);
  });

  it("close and error events reject a pending recv", async () => {
    for (const type of ["close", "error"] as const) {
      const ws = new FakeWebSocket();
      const connect = createWorkersConnect(async () => ({ status: 101, webSocket: ws }));
      const socket = await connect("wss://hatch.metaaivm.com/v1/noise?vm_id=vm-1", {});
      const pending = socket.recv();
      const assertion = expect(pending).rejects.toThrow(/websocket/);
      ws.emit(type, type === "close" ? { code: 1006 } : {});
      await assertion;
      await expect(socket.recv()).rejects.toThrow(/websocket/);
      await expect(socket.send(new Uint8Array([1]))).rejects.toThrow(/websocket/);
    }
  });

  it("close() closes the socket and rejects waiters", async () => {
    const ws = new FakeWebSocket();
    const connect = createWorkersConnect(async () => ({ status: 101, webSocket: ws }));
    const socket = await connect("wss://hatch.metaaivm.com/v1/noise?vm_id=vm-1", {});
    const pending = socket.recv();
    const assertion = expect(pending).rejects.toThrow(/websocket closed/);
    await socket.close();
    await assertion;
    expect(ws.closed).toBe(true);
  });
});
