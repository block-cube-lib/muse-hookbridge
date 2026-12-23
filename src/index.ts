// muse-hookbridge — Worker entry point.
//
// Routes POST /v1/hooks/custom through the hook pipeline (auth,
// idempotency, rate limit, routing, bundling; src/hooks.ts) and
// delivers each bundle over the Gadget link protocol
// (src/link-deliverer.ts): refresh → fetch_vms → Noise link session →
// /chat/subscribe → /chat/stream, single attempt, outcome logged.

import { Bundler } from "./bundler";
import { CredentialStore, parseEncryptionKey } from "./credentials/store";
import { KvDeliveryLog } from "./delivery";
import { createHookHandler, type HookStore } from "./hooks";
import { LinkDeliverer } from "./link-deliverer";

export interface Env {
  STORE: KVNamespace;
  ROUTES_JSON?: string;
  MUSE_NODE_ID: string;
  MUSE_SDK_TOKEN: string;
  MUSE_REFRESH_TOKEN: string;
  HOOK_TOKEN: string;
  CREDENTIAL_ENCRYPTION_KEY: string;
  /** Optional: pairing record's preferred_vm_id, when it names one. */
  MUSE_PREFERRED_VM_ID?: string;
  /** Optional: pairing record's noise_host; allowlist-checked, see
   *  resolveNoiseHost in src/link-deliverer.ts. */
  MUSE_NOISE_HOST?: string;
}

type HookHandler = ReturnType<typeof createHookHandler>;

// Built once per isolate: the bundler's open windows and the
// deliverer's serialisation queue must survive across requests, so
// the handler cannot be rebuilt per fetch.
let app: { handler: HookHandler } | null = null;

function buildApp(env: Env): { handler: HookHandler } {
  const store: HookStore = {
    get: (key) => env.STORE.get(key),
    put: (key, value, options) => env.STORE.put(key, value, options),
  };
  const deliverer = new LinkDeliverer({
    nodeId: env.MUSE_NODE_ID,
    sdkToken: env.MUSE_SDK_TOKEN,
    seedRefreshToken: env.MUSE_REFRESH_TOKEN,
    store: new CredentialStore(store, parseEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)),
    preferredVmId: env.MUSE_PREFERRED_VM_ID,
    noiseHost: env.MUSE_NOISE_HOST,
  });
  const bundler = new Bundler({
    deliverer,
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
