import { describe, expect, it } from "vitest";
import { Bundler } from "../src/bundler";
import { CredentialStore, parseEncryptionKey, type KvLike } from "../src/credentials/store";
import { InMemoryDeliveryLog } from "../src/delivery";
import {
  DEFAULT_API_FETCH_TIMEOUT_MS,
  DEFAULT_SESSION_TIMEOUT_MS,
  LinkDeliverer,
  resolveNoiseHost,
  type DeliverySession,
} from "../src/link-deliverer";
import {
  HANDSHAKE_TIMEOUT_S,
  HttpStreamError,
  REQUEST_TIMEOUT_S,
  UpgradeRejected,
  type LinkSessionOptions,
} from "../src/protocol/link";

class MemoryKv implements KvLike {
  map = new Map<string, string>();
  async get(k: string) {
    return this.map.get(k) ?? null;
  }
  async put(k: string, v: string) {
    this.map.set(k, v);
  }
}

const KEY_HEX = "00".repeat(31) + "01"; // test-only
const SEED_REFRESH = "seed-refresh-secret";
const SDK_TOKEN = "sdk-token-test-secret";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

interface HarnessOpts {
  refreshStatus?: number;
  refreshDelayMs?: number;
  vms?: Array<Record<string, unknown>>;
  preferredVmId?: string;
  noiseHost?: string;
  session?: Partial<DeliverySession> & { startMode?: "ok" | "upgrade-swallowed" };
  connectError?: Error;
  sessionTimeoutMs?: number;
}

function harness(opts: HarnessOpts = {}) {
  const calls: string[] = [];
  const refreshAuths: string[] = [];
  let refreshCount = 0;
  let activeRefresh = 0;
  let maxActiveRefresh = 0;
  const sessionOpts: LinkSessionOptions[] = [];
  const sent: Array<{ text: string; sessionId: string }> = [];
  let stopped = 0;

  const fetchFn = async (url: string, init?: RequestInit): Promise<Response> => {
    const headers = init?.headers as Record<string, string>;
    if (url.endsWith("/device_token/refresh")) {
      calls.push("refresh");
      refreshAuths.push(headers.Authorization);
      activeRefresh += 1;
      maxActiveRefresh = Math.max(maxActiveRefresh, activeRefresh);
      if (opts.refreshDelayMs) {
        await new Promise((r) => setTimeout(r, opts.refreshDelayMs));
      }
      activeRefresh -= 1;
      if (opts.refreshStatus) return jsonResponse({ error: "no" }, opts.refreshStatus);
      refreshCount += 1;
      return jsonResponse({
        access_token: `access-${refreshCount}-secret`,
        refresh_token: `refresh-${refreshCount}-secret`,
      });
    }
    if (url.endsWith("/fetch_vms")) {
      calls.push("fetch_vms");
      return jsonResponse({
        vm_list: opts.vms ?? [
          {
            vm_id: "vm-default",
            vm_ws_url: "wss://vm-default.example/",
            vm_auth_token: "vm-auth-default-secret",
            default: true,
          },
          {
            vm_id: "vm-other",
            vm_ws_url: "wss://vm-other.example/",
            vm_auth_token: "vm-auth-other-secret",
            default: false,
          },
        ],
      });
    }
    throw new Error(`unexpected fetch ${url}`);
  };

  const sessionFactory = (sopts: LinkSessionOptions): DeliverySession => {
    sessionOpts.push(sopts);
    const fake: DeliverySession = {
      registered: true,
      async start() {
        calls.push("start");
        if (opts.session?.startMode === "upgrade-swallowed") {
          // Mirror LinkSession: a classified upgrade refusal is
          // swallowed into the outcome, start() resolves unregistered.
          try {
            await sopts.connect("wss://hatch.metaaivm.com/v1/noise?vm_id=x", {});
          } catch {
            (fake as { registered: boolean }).registered = false;
          }
          return;
        }
        if (opts.session?.start) return opts.session.start();
      },
      async openSideChat(sessionId: string) {
        calls.push("subscribe");
        if (opts.session?.openSideChat) return opts.session.openSideChat(sessionId);
        return { sessionId, exists: true };
      },
      async sendChat(text: string, sessionId: string) {
        calls.push("sendChat");
        sent.push({ text, sessionId });
        if (opts.session?.sendChat) return opts.session.sendChat(text, sessionId);
        return { ok: true, status: 200, response: null };
      },
      async stop() {
        calls.push("stop");
        stopped += 1;
        if (opts.session?.stop) return opts.session.stop();
      },
    };
    return fake;
  };

  const deliverer = new LinkDeliverer({
    nodeId: "gadget-test01",
    sdkToken: SDK_TOKEN,
    seedRefreshToken: SEED_REFRESH,
    store: new CredentialStore(new MemoryKv(), parseEncryptionKey(KEY_HEX)),
    preferredVmId: opts.preferredVmId,
    noiseHost: opts.noiseHost,
    fetchFn,
    sessionTimeoutMs: opts.sessionTimeoutMs,
    connect: async () => {
      if (opts.connectError) throw opts.connectError;
      throw new Error("connect not expected in this test");
    },
    sessionFactory,
  });

  return {
    deliverer,
    calls,
    refreshAuths,
    sessionOpts,
    sent,
    get stopped() {
      return stopped;
    },
    get maxActiveRefresh() {
      return maxActiveRefresh;
    },
  };
}

const SECRETS = [SEED_REFRESH, SDK_TOKEN, "access-1-secret", "refresh-1-secret", "vm-auth"];

function expectNoSecrets(detail: string | undefined) {
  for (const secret of SECRETS) expect(detail ?? "").not.toContain(secret);
}

describe("LinkDeliverer success path", () => {
  it("refreshes, selects the default VM, subscribes, sends, stops", async () => {
    const h = harness();
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("delivered");
    expect(h.calls).toEqual(["refresh", "fetch_vms", "start", "subscribe", "sendChat", "stop"]);
    expect(h.sent).toEqual([{ text: "hello", sessionId: "session-1" }]);
    const sopts = h.sessionOpts[0];
    expect(sopts.noiseHost).toBe("hatch.metaaivm.com");
    expect(sopts.vmId).toBe("vm-default");
    expect(sopts.vmAuthToken).toBe("vm-auth-default-secret");
    expect(sopts.device.nodeId).toBe("gadget-test01");
    expect(sopts.device.commands).toEqual({});
    expect(sopts.device.modelId).toMatch(/^[a-z0-9-]{1,64}$/);
    expect(sopts.device.displayName).toBeTruthy();
    expect(sopts.device.version).toBeTruthy();
    expectNoSecrets(result.detail);
  });

  it("prefers the configured VM id over the default", async () => {
    const h = harness({ preferredVmId: "vm-other" });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("delivered");
    expect(h.sessionOpts[0].vmId).toBe("vm-other");
    expect(h.sessionOpts[0].vmAuthToken).toBe("vm-auth-other-secret");
  });
});

describe("resolveNoiseHost", () => {
  it("defaults when unset or empty, keeps the allowlisted host", () => {
    expect(resolveNoiseHost(undefined)).toBe("hatch.metaaivm.com");
    expect(resolveNoiseHost("")).toBe("hatch.metaaivm.com");
    expect(resolveNoiseHost("hatch.metaaivm.com")).toBe("hatch.metaaivm.com");
  });

  it("falls back to the default for a host outside the allowlist", async () => {
    expect(resolveNoiseHost("evil.example.com")).toBe("hatch.metaaivm.com");
    expect(resolveNoiseHost("other.metaaivm.com")).toBe("hatch.metaaivm.com");
    const h = harness({ noiseHost: "evil.example.com" });
    await h.deliverer.deliver("session-1", "hello");
    expect(h.sessionOpts[0].noiseHost).toBe("hatch.metaaivm.com");
  });
});

describe("LinkDeliverer failed outcomes (settled before/at refusal)", () => {
  it("refresh 401 is failed, names re-pairing, opens no session", async () => {
    const h = harness({ refreshStatus: 401 });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("401");
    expect(result.detail).toContain("re-pairing");
    expect(h.sessionOpts).toHaveLength(0);
    expectNoSecrets(result.detail);
  });

  it("no VM lease is failed", async () => {
    const h = harness({ vms: [] });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("no VM lease");
    expect(h.sessionOpts).toHaveLength(0);
  });

  it("subscribe 404 (chat does not exist) is failed and never sends", async () => {
    const h = harness({
      session: { openSideChat: async (sessionId) => ({ sessionId, exists: false }) },
    });
    const result = await h.deliverer.deliver("session-missing", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("404");
    expect(h.sent).toHaveLength(0);
    expect(h.stopped).toBe(1);
  });

  it("a subscribe error is failed (nothing was sent yet)", async () => {
    const h = harness({
      session: {
        openSideChat: async () => {
          throw new HttpStreamError(500, "/chat/subscribe");
        },
      },
    });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("500");
    expect(h.sent).toHaveLength(0);
    expect(h.stopped).toBe(1);
  });

  it("a classified upgrade refusal swallowed by start() is failed with its status", async () => {
    const h = harness({
      session: { startMode: "upgrade-swallowed" },
      connectError: new UpgradeRejected(403),
    });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("403");
    expect(h.calls).not.toContain("subscribe");
    expect(h.stopped).toBe(1);
    expectNoSecrets(result.detail);
  });

  it("an unclassified upgrade refusal thrown by start() is failed with its status", async () => {
    const h = harness({
      session: {
        start: async () => {
          throw new UpgradeRejected(400);
        },
      },
    });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("400");
    expect(h.stopped).toBe(1);
  });

  it("a non-2xx chat stream response is failed, not delivered", async () => {
    const h = harness({
      session: { sendChat: async () => ({ ok: false, status: 429, response: null }) },
    });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("failed");
    expect(result.detail).toContain("429");
    expect(h.stopped).toBe(1);
  });
});

describe("LinkDeliverer unknown outcome", () => {
  it("sendChat throwing is unknown, and the bundler records it as unknown", async () => {
    const h = harness({
      session: {
        sendChat: async () => {
          throw new Error("socket dropped mid-send");
        },
      },
    });
    const log = new InMemoryDeliveryLog();
    const bundler = new Bundler({ deliverer: h.deliverer, log });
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
    expect(log.entries[0].outcome).toBe("unknown");
    expectNoSecrets(log.entries[0].detail);
    expect(h.stopped).toBe(1);
  });

  it("a stop() failure does not change a delivered outcome", async () => {
    const h = harness({
      session: {
        stop: async () => {
          throw new Error("close failed");
        },
      },
    });
    const result = await h.deliverer.deliver("session-1", "hello");
    expect(result.outcome).toBe("delivered");
  });
});

describe("LinkDeliverer serialisation", () => {
  it("concurrent deliveries never refresh at the same time, and the second uses the rotated token", async () => {
    const h = harness({ refreshDelayMs: 25 });
    const [a, b] = await Promise.all([
      h.deliverer.deliver("session-1", "one"),
      h.deliverer.deliver("session-2", "two"),
    ]);
    expect(a.outcome).toBe("delivered");
    expect(b.outcome).toBe("delivered");
    expect(h.maxActiveRefresh).toBe(1);
    // First refresh presents the seed; the second presents the pair
    // the first rotation persisted to KV.
    expect(h.refreshAuths[0]).toContain(SEED_REFRESH);
    expect(h.refreshAuths[1]).toContain("refresh-1-secret");
    // Whole deliveries do not interleave either.
    expect(h.calls).toEqual([
      "refresh", "fetch_vms", "start", "subscribe", "sendChat", "stop",
      "refresh", "fetch_vms", "start", "subscribe", "sendChat", "stop",
    ]);
  });

  it("a failed delivery does not jam the queue", async () => {
    let first = true;
    const h = harness({
      session: {
        sendChat: async () => {
          if (first) {
            first = false;
            throw new Error("dropped");
          }
          return { ok: true, status: 200, response: null };
        },
      },
    });
    const [a, b] = await Promise.all([
      h.deliverer.deliver("session-1", "one"),
      h.deliverer.deliver("session-1", "two"),
    ]);
    expect(a.outcome).toBe("unknown");
    expect(b.outcome).toBe("delivered");
  });
});

describe("LinkDeliverer session timeout", () => {
  it("a stalled start is failed, never sends later, and does not jam the queue", async () => {
    let releaseStart!: () => void;
    let first = true;
    const h = harness({
      sessionTimeoutMs: 20,
      session: {
        start: async () => {
          if (first) {
            first = false;
            await new Promise<void>((r) => {
              releaseStart = r;
            });
          }
        },
      },
    });
    const timedOut = await h.deliverer.deliver("session-1", "one");
    expect(timedOut.outcome).toBe("failed");
    expect(timedOut.detail).toContain("timed out");
    // The queue moves on even though the first attempt is still parked.
    const next = await h.deliverer.deliver("session-1", "two");
    expect(next.outcome).toBe("delivered");
    // When the parked start finally resolves, it must not send.
    releaseStart();
    await new Promise((r) => setTimeout(r, 10));
    expect(h.sent).toEqual([{ text: "two", sessionId: "session-1" }]);
  });

  it("a stalled sendChat is unknown", async () => {
    const h = harness({
      sessionTimeoutMs: 20,
      session: {
        sendChat: () => new Promise(() => undefined),
      },
    });
    const result = await h.deliverer.deliver("session-1", "one");
    expect(result.outcome).toBe("unknown");
    expect(result.detail).toContain("timeout");
    expectNoSecrets(result.detail);
  });

  it("a stalled session settles through the session timeout and the bundler logs it as failed (final)", async () => {
    const h = harness({
      sessionTimeoutMs: 30,
      session: {
        start: () => new Promise(() => undefined),
      },
    });
    const log = new InMemoryDeliveryLog();
    const bundler = new Bundler({ deliverer: h.deliverer, log });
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
    // One entry: the started record, updated in place with the outcome
    // the session timeout settled on — not left at "started".
    expect(log.entries).toHaveLength(1);
    expect(log.entries[0].state).toBe("final");
    expect(log.entries[0].outcome).toBe("failed");
    expect(log.entries[0].detail).toContain("timed out");
    expectNoSecrets(log.entries[0].detail);
  });
});

describe("waitUntil time budget (minimal B)", () => {
  it("the session cap plus the bundle window fits the ~30s invocation budget", () => {
    // Bundle window default is 10s (config/routes.example.json). The
    // measured healthy total (window + credential phase + session) is
    // ~15s; the caps keep any single-stage stall settling through the
    // bridge's own timeout, and the started record (delivery-log
    // tests) covers a cancellation that still wins the race.
    expect(DEFAULT_SESSION_TIMEOUT_MS).toBe(20_000);
    expect(10_000 + DEFAULT_SESSION_TIMEOUT_MS).toBeLessThanOrEqual(30_000);
    // A stalled first credential fetch settles (failed) well inside
    // the budget: window + one fetch cap.
    expect(10_000 + DEFAULT_API_FETCH_TIMEOUT_MS).toBeLessThanOrEqual(30_000);
  });

  it("per-wait timeouts sit below the session cap so a single stall settles inside it", () => {
    expect(REQUEST_TIMEOUT_S * 1000).toBeLessThan(DEFAULT_SESSION_TIMEOUT_MS);
    expect(HANDSHAKE_TIMEOUT_S * 1000).toBeLessThan(DEFAULT_SESSION_TIMEOUT_MS);
    // One stalled credential fetch must not eat the session budget.
    expect(DEFAULT_API_FETCH_TIMEOUT_MS).toBeLessThan(DEFAULT_SESSION_TIMEOUT_MS);
  });
});
