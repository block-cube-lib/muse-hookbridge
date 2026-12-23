// Client for the Muse device API: token refresh and VM lease lookup.
//
// Protocol follows the official Muse Gadget SDK (Apache-2.0) Linux
// reference implementation (`musegadget/muse_api.py`):
// - Refresh: POST {apiRoot}/device_token/refresh with
//   Authorization: Bearer hatch_refresh:<raw refresh token> and a JSON
//   body {device_id, sdk_token?}. The response (possibly wrapped in a
//   `payload` object) carries a rotated {access_token, refresh_token}.
//   The access token itself is never presented to this endpoint.
// - VM lookup: GET {apiRoot}/fetch_vms with
//   Authorization: Bearer <access token> and X-API-Version: 1.0.0.

import { CredentialStore, type TokenPair } from "./store";

export const DEFAULT_API_ROOT = "https://api.muse.ai";

export type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

export interface VmLease {
  vmUrl: string;
  vmAuthToken: string;
  vmName: string;
  vmId: string;
  isDefault: boolean;
}

const VM_LABEL = /^[A-Za-z0-9-]+$/;

/**
 * The VM id a session names for a fetch_vms entry: its vm_id, else the
 * first host label of its vm_url (letters, digits and dashes only). A
 * VM's name is never an id. Mirrors the reference's vm_session_id and is
 * checked against protocols/test-vectors/vm-select-v1.json.
 */
export function vmSessionId(vm: Pick<VmLease, "vmId" | "vmUrl">): string {
  if (vm.vmId) return vm.vmId;
  if (!vm.vmUrl.includes("://")) return "";
  const host = vm.vmUrl.split("://", 2)[1];
  const dot = host.indexOf(".");
  if (dot < 0) return "";
  const label = host.slice(0, dot);
  const rest = host.slice(dot + 1);
  return rest && VM_LABEL.test(label) ? label : "";
}

/**
 * The VM to connect to: the preferred one (matched by session id), else
 * the account's default, else the first. Mirrors the reference's
 * select_vm; checked against vm-select-v1.json.
 */
export function selectVm(vms: VmLease[], preferredVmId?: string | null): VmLease | null {
  if (preferredVmId) {
    const match = vms.find((vm) => vmSessionId(vm) === preferredVmId);
    if (match) return match;
  }
  return vms.find((vm) => vm.isDefault) ?? vms[0] ?? null;
}

export class DeviceApiError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
  ) {
    super(message);
    this.name = "DeviceApiError";
  }
}

/** A 401 from refresh means the pairing itself is gone: re-pairing is required. */
export function isPairingGone(err: unknown): boolean {
  return err instanceof DeviceApiError && err.status === 401;
}

export interface DeviceApiClientOptions {
  apiRoot?: string;
  fetchFn?: FetchFn;
  now?: () => Date;
}

export class DeviceApiClient {
  private apiRoot: string;
  private fetchFn: FetchFn;
  private now: () => Date;

  constructor(
    private nodeId: string,
    private sdkToken: string,
    private store: CredentialStore | null,
    opts: DeviceApiClientOptions = {},
  ) {
    this.apiRoot = (opts.apiRoot ?? DEFAULT_API_ROOT).replace(/\/$/, "");
    this.fetchFn = opts.fetchFn ?? ((url, init) => fetch(url, init));
    this.now = opts.now ?? (() => new Date());
  }

  /** The current refresh token: the rotated KV copy when present, else the seed. */
  async currentRefreshToken(seedRefreshToken: string): Promise<string> {
    if (this.store) {
      const stored = await this.store.load();
      if (stored) return stored.refreshToken;
    }
    return seedRefreshToken;
  }

  /**
   * Rotate the token pair and persist the new pair BEFORE returning it.
   * If persistence fails this throws and the caller must treat the whole
   * delivery as failed: continuing with an unpersisted pair would strand
   * the pairing (the old refresh token is already invalidated).
   */
  async refresh(seedRefreshToken: string): Promise<TokenPair> {
    const current = await this.currentRefreshToken(seedRefreshToken);
    // Refresh tokens may already carry the hatch_refresh: prefix; never double it.
    const rawRefresh = current.slice(current.lastIndexOf(":") + 1);
    const body: Record<string, string> = { device_id: this.nodeId };
    if (this.sdkToken) body.sdk_token = this.sdkToken;

    let resp: Response;
    try {
      resp = await this.fetchFn(`${this.apiRoot}/device_token/refresh`, {
        method: "POST",
        headers: {
          Authorization: `Bearer hatch_refresh:${rawRefresh}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      });
    } catch {
      throw new DeviceApiError("token refresh: transport failure", null);
    }
    if (!resp.ok) {
      throw new DeviceApiError(`token refresh failed: HTTP ${resp.status}`, resp.status);
    }
    let data: unknown = await resp.json().catch(() => null);
    if (data && typeof data === "object" && "payload" in data) {
      data = (data as { payload: unknown }).payload;
    }
    const tokens = data as { access_token?: string; refresh_token?: string } | null;
    if (!tokens?.access_token || !tokens?.refresh_token) {
      throw new DeviceApiError("token refresh response missing tokens", resp.status);
    }
    const pair: TokenPair = {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      updatedAt: this.now().toISOString(),
    };
    if (this.store) await this.store.save(pair);
    return pair;
  }

  /** Leased VMs for the device token. A 401 means the token was rejected. */
  async fetchVms(accessToken: string): Promise<VmLease[]> {
    let resp: Response;
    try {
      resp = await this.fetchFn(`${this.apiRoot}/fetch_vms`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "X-API-Version": "1.0.0",
        },
      });
    } catch {
      throw new DeviceApiError("VM fetch: transport failure", null);
    }
    if (!resp.ok) {
      throw new DeviceApiError(`VM fetch failed: HTTP ${resp.status}`, resp.status);
    }
    const data = (await resp.json().catch(() => null)) as {
      vm_list?: unknown;
      error_title?: string;
      backend_error_code?: string;
    } | null;
    if (!data || !Array.isArray(data.vm_list)) {
      throw new DeviceApiError("VM fetch: missing vm_list", resp.status);
    }
    if (data.error_title || data.backend_error_code) {
      throw new DeviceApiError(
        `VM fetch error: ${data.error_title ?? ""} ${data.backend_error_code ?? ""}`.trim(),
        resp.status,
      );
    }
    const vms: VmLease[] = [];
    for (const entry of data.vm_list) {
      if (!entry || typeof entry !== "object") continue;
      const e = entry as Record<string, unknown>;
      const vmUrl = (e.vm_ws_url as string) || (e.vm_url as string) || "";
      const vmAuthToken = (e.vm_auth_token as string) || "";
      if (!vmUrl || !vmAuthToken) continue;
      vms.push({
        vmUrl,
        vmAuthToken,
        vmName: (e.vm_name as string) ?? "",
        vmId: (e.vm_id as string) ?? "",
        isDefault: Boolean(e.default),
      });
    }
    return vms;
  }
}
