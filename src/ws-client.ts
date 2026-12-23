// Outbound WebSocket client for Cloudflare Workers, adapted to the
// NoiseSocket interface the link session consumes (src/protocol/link.ts).
//
// Workers has no WebSocket client constructor for outbound connections:
// the client side is a fetch() with an Upgrade header, and the socket
// arrives as response.webSocket, which must be accept()ed. A refused
// upgrade comes back as an ordinary HTTP response with no webSocket;
// that is converted to UpgradeRejected carrying the HTTP status, which
// is what the link session classifies (401/403/502-504).
//
// The fetch function is injectable so this adapter is unit-testable
// against a fake socket without a network.

import { UpgradeRejected, type ConnectFn, type NoiseSocket } from "./protocol/link";

/** The slice of the Workers WebSocket API this adapter uses. */
export interface WorkerWebSocketLike {
  binaryType: string;
  accept(): void;
  send(data: ArrayBuffer): void;
  close(code?: number, reason?: string): void;
  addEventListener(
    type: "message" | "close" | "error",
    listener: (event: { data?: unknown; code?: number }) => void,
  ): void;
}

export interface UpgradeResponseLike {
  status: number;
  webSocket?: WorkerWebSocketLike | null;
}

export type UpgradeFetchFn = (
  url: string,
  init: { headers: Record<string, string> },
) => Promise<UpgradeResponseLike>;

const defaultFetch: UpgradeFetchFn = async (url, init) => {
  const resp = await fetch(url, init);
  return { status: resp.status, webSocket: resp.webSocket as WorkerWebSocketLike | null };
};

/** Workers fetch() takes https:// URLs even for a WebSocket upgrade. */
export function upgradeUrl(wsUrl: string): string {
  if (wsUrl.startsWith("wss://")) return `https://${wsUrl.slice("wss://".length)}`;
  if (wsUrl.startsWith("ws://")) return `http://${wsUrl.slice("ws://".length)}`;
  return wsUrl;
}

class WorkersNoiseSocket implements NoiseSocket {
  private queue: Uint8Array[] = [];
  private waiters: Array<{
    resolve: (data: Uint8Array) => void;
    reject: (err: Error) => void;
  }> = [];
  private failure: Error | null = null;
  private inbound: Promise<void> = Promise.resolve();

  constructor(private ws: WorkerWebSocketLike) {
    // Set before accept() so no message can arrive as a Blob.
    ws.binaryType = "arraybuffer";
    ws.addEventListener("message", (event) => {
      // Chain conversions so a Blob (should not happen with
      // binaryType=arraybuffer) cannot reorder messages.
      this.inbound = this.inbound.then(async () => {
        const bytes = await toBytes(event.data);
        if (bytes) this.deliver(bytes);
      });
    });
    ws.addEventListener("close", (event) => {
      this.fail(new Error(`websocket closed${event.code ? ` (code ${event.code})` : ""}`));
    });
    ws.addEventListener("error", () => {
      this.fail(new Error("websocket error"));
    });
    ws.accept();
  }

  private deliver(bytes: Uint8Array): void {
    if (this.failure) return;
    const waiter = this.waiters.shift();
    if (waiter) waiter.resolve(bytes);
    else this.queue.push(bytes);
  }

  private fail(err: Error): void {
    if (this.failure) return;
    this.failure = err;
    const waiters = this.waiters;
    this.waiters = [];
    for (const waiter of waiters) waiter.reject(err);
  }

  async send(data: Uint8Array): Promise<void> {
    if (this.failure) throw this.failure;
    // Copy into a standalone ArrayBuffer of exactly the frame's bytes.
    const copy = new Uint8Array(data.length);
    copy.set(data);
    this.ws.send(copy.buffer);
  }

  async recv(): Promise<Uint8Array> {
    const queued = this.queue.shift();
    if (queued) return queued;
    if (this.failure) throw this.failure;
    return new Promise<Uint8Array>((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  async close(): Promise<void> {
    this.fail(new Error("websocket closed"));
    try {
      this.ws.close();
    } catch {
      // Closing is best-effort.
    }
  }
}

async function toBytes(data: unknown): Promise<Uint8Array | null> {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (data instanceof Uint8Array) return data;
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data && typeof data === "object" && "arrayBuffer" in data) {
    const buf = await (data as { arrayBuffer(): Promise<ArrayBuffer> }).arrayBuffer();
    return new Uint8Array(buf);
  }
  return null;
}

/**
 * ConnectFn for LinkSession: fetch-upgrade to the Noise ingress.
 * Throws UpgradeRejected (with the HTTP status) when the upgrade is
 * refused; transport-level fetch failures propagate as-is.
 */
export function createWorkersConnect(fetchFn: UpgradeFetchFn = defaultFetch): ConnectFn {
  return async (url, headers) => {
    const resp = await fetchFn(upgradeUrl(url), {
      headers: { ...headers, Upgrade: "websocket" },
    });
    if (!resp.webSocket) throw new UpgradeRejected(resp.status);
    return new WorkersNoiseSocket(resp.webSocket);
  };
}
