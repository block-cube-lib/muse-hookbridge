// muse-hookbridge — Worker entry point (scaffold).
// Hook endpoints, routing, bundling and the Gadget protocol client are
// added in the steps laid out in docs/DESIGN.md.

export interface Env {
  STORE: KVNamespace;
  ROUTES_JSON?: string;
  MUSE_NODE_ID: string;
  MUSE_SDK_TOKEN: string;
  MUSE_REFRESH_TOKEN: string;
  HOOK_TOKEN: string;
  CREDENTIAL_ENCRYPTION_KEY: string;
}

export default {
  async fetch(request: Request, _env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({ ok: true, service: "muse-hookbridge" });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  },
};
