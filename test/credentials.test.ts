import { describe, expect, it } from "vitest";
import { CredentialStore, parseEncryptionKey, type KvLike } from "../src/credentials/store";
import { DeviceApiClient, DeviceApiError, isPairingGone } from "../src/credentials/client";

class MemoryKv implements KvLike {
  map = new Map<string, string>();
  async get(k: string) { return this.map.get(k) ?? null; }
  async put(k: string, v: string) { this.map.set(k, v); }
}

const KEY_HEX = "00".repeat(31) + "01"; // 64 hex chars, test-only

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("CredentialStore", () => {
  it("round-trips a token pair through encryption", async () => {
    const store = new CredentialStore(new MemoryKv(), parseEncryptionKey(KEY_HEX));
    const pair = { accessToken: "acc-1", refreshToken: "ref-1", updatedAt: "2026-12-23T00:00:00.000Z" };
    await store.save(pair);
    expect(await store.load()).toEqual(pair);
  });

  it("does not store plaintext tokens", async () => {
    const kv = new MemoryKv();
    const store = new CredentialStore(kv, parseEncryptionKey(KEY_HEX));
    await store.save({ accessToken: "acc-secret", refreshToken: "ref-secret", updatedAt: "x" });
    const raw = [...kv.map.values()].join("");
    expect(raw).not.toContain("acc-secret");
    expect(raw).not.toContain("ref-secret");
  });

  it("returns null when empty and rejects a bad key", async () => {
    const store = new CredentialStore(new MemoryKv(), parseEncryptionKey(KEY_HEX));
    expect(await store.load()).toBeNull();
    expect(() => parseEncryptionKey("abcd")).toThrow();
  });
});

describe("DeviceApiClient.refresh", () => {
  it("sends the SDK-shaped request and persists the rotated pair", async () => {
    const kv = new MemoryKv();
    const store = new CredentialStore(kv, parseEncryptionKey(KEY_HEX));
    let seenUrl = "", seenAuth = "", seenBody: Record<string, string> = {};
    const client = new DeviceApiClient("node-abcdef", "mgst_token", store, {
      fetchFn: async (url, init) => {
        seenUrl = url;
        seenAuth = (init?.headers as Record<string, string>).Authorization;
        seenBody = JSON.parse(init?.body as string);
        return jsonResponse({ access_token: "acc-2", refresh_token: "ref-2" });
      },
      now: () => new Date("2026-12-23T00:00:00Z"),
    });
    const pair = await client.refresh("seed-refresh");
    expect(seenUrl).toBe("https://api.muse.ai/device_token/refresh");
    expect(seenAuth).toBe("Bearer hatch_refresh:seed-refresh");
    expect(seenBody).toEqual({ device_id: "node-abcdef", sdk_token: "mgst_token" });
    expect(pair.accessToken).toBe("acc-2");
    // rotated pair is now the stored canonical copy
    expect((await store.load())?.refreshToken).toBe("ref-2");
  });

  it("does not double the hatch_refresh: prefix and unwraps payload", async () => {
    let seenAuth = "";
    const client = new DeviceApiClient("node-abcdef", "", null, {
      fetchFn: async (_url, init) => {
        seenAuth = (init?.headers as Record<string, string>).Authorization;
        return jsonResponse({ payload: { access_token: "a", refresh_token: "r" } });
      },
    });
    await client.refresh("hatch_refresh:raw-1");
    expect(seenAuth).toBe("Bearer hatch_refresh:raw-1");
  });

  it("prefers the stored (rotated) refresh token over the seed", async () => {
    const store = new CredentialStore(new MemoryKv(), parseEncryptionKey(KEY_HEX));
    await store.save({ accessToken: "a0", refreshToken: "rotated-1", updatedAt: "x" });
    let seenAuth = "";
    const client = new DeviceApiClient("n", "s", store, {
      fetchFn: async (_url, init) => {
        seenAuth = (init?.headers as Record<string, string>).Authorization;
        return jsonResponse({ access_token: "a1", refresh_token: "r1" });
      },
    });
    await client.refresh("seed");
    expect(seenAuth).toBe("Bearer hatch_refresh:rotated-1");
  });

  it("maps 401 to pairing-gone and transport failure to status null", async () => {
    const c401 = new DeviceApiClient("n", "s", null, {
      fetchFn: async () => jsonResponse({}, 401),
    });
    await expect(c401.refresh("x")).rejects.toSatisfy((e: unknown) => isPairingGone(e));
    const cNet = new DeviceApiClient("n", "s", null, {
      fetchFn: async () => { throw new Error("boom"); },
    });
    await expect(cNet.refresh("x")).rejects.toSatisfy(
      (e: unknown) => e instanceof DeviceApiError && e.status === null,
    );
  });
});

describe("DeviceApiClient.fetchVms", () => {
  it("parses vm_list and skips entries without url/token", async () => {
    const client = new DeviceApiClient("n", "s", null, {
      fetchFn: async (_url, init) => {
        expect((init?.headers as Record<string, string>)["X-API-Version"]).toBe("1.0.0");
        return jsonResponse({
          vm_list: [
            { vm_ws_url: "wss://vm1.example/", vm_auth_token: "t1", vm_id: "vm1", default: true },
            { vm_url: "wss://vm2.example/", vm_auth_token: "t2" },
            { vm_url: "wss://broken.example/" },
          ],
        });
      },
    });
    const vms = await client.fetchVms("acc");
    expect(vms).toHaveLength(2);
    expect(vms[0]).toMatchObject({ vmId: "vm1", isDefault: true });
    expect(vms[1].vmUrl).toBe("wss://vm2.example/");
  });
});
