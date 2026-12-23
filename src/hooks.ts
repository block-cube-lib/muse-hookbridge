// Generic hook endpoint: POST /v1/hooks/custom.
//
// Pipeline, in order: Bearer auth (timing-safe) → body size cap →
// JSON/shape validation → routing (unknown source is refused) →
// idempotency (a repeated Idempotency-Key is answered from the stored
// receipt and never re-delivered) → per-source rate limit → accept
// into the source's bundle. Acceptance answers 202 with a receipt; the
// delivery itself happens when the bundle window closes and its
// outcome is written to the delivery log (src/delivery.ts).

import { Bundler } from "./bundler";
import { bundleWindowMs, parseRoutes, type RoutesConfig } from "./routes";

export const HOOK_PATH = "/v1/hooks/custom";
export const MAX_BODY_BYTES = 32 * 1024;
export const IDEMPOTENCY_TTL_S = 7 * 24 * 60 * 60;
export const RATE_LIMIT_PER_MINUTE = 10;
const RATE_WINDOW_S = 60;

/** The slice of KVNamespace the hook pipeline needs. */
export interface HookStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface HookHandlerDeps {
  store: HookStore;
  /** Raw ROUTES_JSON, or a pre-parsed table. */
  routes: string | RoutesConfig | undefined;
  hookToken: string;
  bundler: Bundler;
  now?: () => number;
  newReceiptId?: () => string;
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time comparison (via fixed-length digests) for the hook token. */
export async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const va = new Uint8Array(ha);
  const vb = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < va.length; i++) diff |= va[i] ^ vb[i];
  return diff === 0;
}

function json(body: unknown, status: number, headers: Record<string, string> = {}): Response {
  return Response.json(body, { status, headers });
}

export function createHookHandler(deps: HookHandlerDeps) {
  const now = deps.now ?? (() => Date.now());
  const newReceiptId = deps.newReceiptId ?? (() => crypto.randomUUID());
  let routesCache: RoutesConfig | null =
    typeof deps.routes === "object" ? deps.routes : null;

  function routes(): RoutesConfig {
    if (!routesCache) routesCache = parseRoutes(deps.routes as string | undefined);
    return routesCache;
  }

  return async function handleHook(
    request: Request,
    track?: (done: Promise<void>) => void,
  ): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== HOOK_PATH) return json({ error: "not_found" }, 404);
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);

    const auth = request.headers.get("Authorization") ?? "";
    const presented = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length) : "";
    if (!presented || !(await timingSafeEqual(presented, deps.hookToken))) {
      return json({ error: "unauthorized" }, 401, { "WWW-Authenticate": "Bearer" });
    }

    const declared = Number(request.headers.get("Content-Length") ?? "0");
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      return json({ error: "body_too_large" }, 413);
    }
    const raw = await request.arrayBuffer();
    if (raw.byteLength > MAX_BODY_BYTES) return json({ error: "body_too_large" }, 413);

    let body: unknown;
    try {
      body = JSON.parse(new TextDecoder().decode(raw));
    } catch {
      return json({ error: "invalid_json" }, 400);
    }
    const fields = body as { source?: unknown; event?: unknown; message?: unknown } | null;
    if (
      !fields ||
      typeof fields !== "object" ||
      typeof fields.source !== "string" ||
      fields.source.length === 0 ||
      typeof fields.event !== "string" ||
      fields.event.length === 0 ||
      typeof fields.message !== "string"
    ) {
      return json({ error: "invalid_body" }, 400);
    }
    const { source, event, message } = fields as {
      source: string;
      event: string;
      message: string;
    };

    let table: RoutesConfig;
    try {
      table = routes();
    } catch {
      return json({ error: "config_error" }, 500);
    }
    const route = table.routes[source];
    if (!route) return json({ error: "unknown_source" }, 404);

    // Idempotency: a repeated key returns the original receipt and is
    // not counted, queued or delivered again. (KV is eventually
    // consistent, so two truly simultaneous first uses can both pass;
    // senders retry sequentially, which this covers.)
    const idemHeader = request.headers.get("Idempotency-Key");
    const receipt = idemHeader ? `idem:${idemHeader}` : `rcpt:${newReceiptId()}`;
    let idemKey: string | null = null;
    if (idemHeader) {
      idemKey = `idem/${await sha256Hex(idemHeader)}`;
      const seen = await deps.store.get(idemKey);
      if (seen) {
        const stored = JSON.parse(seen) as { receipt: string; source: string };
        return json({ accepted: true, duplicate: true, receipt: stored.receipt, source: stored.source }, 200);
      }
    }

    // Per-source rate limit: fixed one-minute buckets in KV.
    const nowMs = now();
    const bucket = Math.floor(nowMs / (RATE_WINDOW_S * 1000));
    const rateKey = `rate/${source}/${bucket}`;
    const current = Number((await deps.store.get(rateKey)) ?? "0") || 0;
    if (current >= RATE_LIMIT_PER_MINUTE) {
      const retryAfterS = Math.max(
        1,
        Math.ceil(((bucket + 1) * RATE_WINDOW_S * 1000 - nowMs) / 1000),
      );
      return json({ error: "rate_limited" }, 429, { "Retry-After": String(retryAfterS) });
    }
    await deps.store.put(rateKey, String(current + 1), { expirationTtl: RATE_WINDOW_S * 2 });

    if (idemKey) {
      await deps.store.put(idemKey, JSON.stringify({ receipt, source }), {
        expirationTtl: IDEMPOTENCY_TTL_S,
      });
    }

    deps.bundler.enqueue(
      { sessionId: route.sessionId, windowMs: bundleWindowMs(route) },
      { source, event, message, receivedAt: new Date(nowMs).toISOString() },
      track,
    );
    return json({ accepted: true, receipt, source }, 202);
  };
}
