// muse-hookbridge — Worker entry point.
//
// Routes POST /v1/hooks/custom through the hook pipeline (auth,
// idempotency, rate limit, routing, bundling; src/hooks.ts). The real
// link-backed deliverer is wired in at integration time (docs/DESIGN.md
// step 6); until then deliveries are recorded as "failed" by
// NotConfiguredDeliverer instead of being sent.

import { Bundler } from "./bundler";
import { KvDeliveryLog, NotConfiguredDeliverer } from "./delivery";
import { createHookHandler, type HookStore } from "./hooks";

export interface Env {
  STORE: KVNamespace;
  ROUTES_JSON?: string;
  MUSE_NODE_ID: string;
  MUSE_SDK_TOKEN: string;
  MUSE_REFRESH_TOKEN: string;
  HOOK_TOKEN: string;
  CREDENTIAL_ENCRYPTION_KEY: string;
}

type HookHandler = ReturnType<typeof createHookHandler>;

// Built once per isolate: the bundler's open windows must survive
// across requests, so the handler cannot be rebuilt per fetch.
let app: { handler: HookHandler } | null = null;

function buildApp(env: Env): { handler: HookHandler } {
  const store: HookStore = {
    get: (key) => env.STORE.get(key),
    put: (key, value, options) => env.STORE.put(key, value, options),
  };
  const bundler = new Bundler({
    deliverer: new NotConfiguredDeliverer(),
    log: new KvDeliveryLog(store),
  });
  const handler = createHookHandler({
    store,
    routes: env.ROUTES_JSON,
    hookToken: env.HOOK_TOKEN,
    bundler,
  });
  return { handler };
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({ ok: true, service: "muse-hookbridge" });
    }
    if (!app) app = buildApp(env);
    // Keep the isolate alive until an opened bundle window has flushed.
    return app.handler(request, (done) => ctx.waitUntil(done));
  },
};
