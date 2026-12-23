// The real Deliverer: one bundled message, delivered over the Gadget
// link protocol.
//
// Flow per delivery (single attempt, never retried):
//   refresh (rotated pair persisted to encrypted KV before use)
//   → fetch_vms → selectVm (preferred VM id wins when configured)
//   → LinkSession (Noise XX + link.register)
//   → /chat/subscribe existence check → POST /chat/stream → stop.
//
// Outcome discipline (docs/DESIGN.md):
// - "delivered" only when /chat/stream answers 2xx.
// - "failed" for anything settled before the message could have been
//   sent: refresh/fetch_vms refusal, no VM lease, a refused WebSocket
//   upgrade, a failed handshake/registration, subscribe 404 (or any
//   other subscribe error), and a non-2xx /chat/stream response (the
//   server answered, so it definitively did not accept the message).
// - "unknown" when sendChat itself throws (disconnect, timeout, …):
//   the message may or may not have arrived. Recorded, never resent;
//   loss recovery is the caller's polling fallback.
//
// Detail strings are built from stage names and HTTP statuses only —
// never from token values, and never by echoing arbitrary error
// messages — so the delivery log cannot leak credentials.
//
// Deliveries are serialised inside the Deliverer: the refresh token
// rotates on every use, so two concurrent deliver() calls in the same
// isolate (e.g. two sources flushing at once) must not refresh at the
// same time or one of them strands the pairing. The queue also keeps
// each delivery's whole session from interleaving with another's.

import {
  DeviceApiClient,
  DeviceApiError,
  isPairingGone,
  selectVm,
  vmSessionId,
  type FetchFn,
} from "./credentials/client";
import type { CredentialStore } from "./credentials/store";
import type { Deliverer, DeliveryResult } from "./delivery";
import {
  HttpStreamError,
  LinkSession,
  UpgradeRejected,
  type ConnectFn,
  type LinkSessionOptions,
} from "./protocol/link";
import { createWorkersConnect } from "./ws-client";

export const BRIDGE_VERSION = "0.1.0";
export const DEFAULT_NOISE_HOST = "hatch.metaaivm.com";

/**
 * Noise ingress hosts the bridge will dial. Mirrors the official SDK's
 * server_hosts.py: pairing names the host, and only the exact host the
 * Muse app sends is accepted — other names under the same domain are
 * not Muse's Noise ingress, and the VM auth token must not be sent to
 * an arbitrary host a config typo (or a hostile pairing record) names.
 */
export const ALLOWED_NOISE_HOSTS: readonly string[] = [DEFAULT_NOISE_HOST];

/**
 * The Noise host to dial for a configured value. Missing/empty means
 * the default. A value outside the allowlist also falls back to the
 * default rather than failing the delivery — the same choice the
 * official reference makes (server_hosts.noise_host): the pairing
 * record is data the app supplied, and a stale or unexpected value
 * should not take delivery down when the canonical ingress is known.
 * The VM auth token is therefore only ever sent to an allowlisted host.
 */
export function resolveNoiseHost(configured?: string | null): string {
  if (configured && ALLOWED_NOISE_HOSTS.includes(configured)) return configured;
  return DEFAULT_NOISE_HOST;
}

/** The slice of LinkSession a delivery drives; injectable for tests. */
export interface DeliverySession {
  start(): Promise<void>;
  openSideChat(sessionId: string): Promise<{ sessionId: string; exists: boolean }>;
  sendChat(
    text: string,
    sessionId: string,
  ): Promise<{ ok: boolean; status: number; response: unknown }>;
  stop(): Promise<void>;
  /** True once link.register was acknowledged (LinkSession exposes it). */
  readonly registered?: boolean;
}

export type SessionFactory = (opts: LinkSessionOptions) => DeliverySession;

export interface LinkDelivererDeps {
  nodeId: string;
  sdkToken: string;
  /** Seed refresh token from Secrets; the rotated KV copy wins once present. */
  seedRefreshToken: string;
  store: CredentialStore;
  /** Optional preferred VM id (pairing record's preferred_vm_id). */
  preferredVmId?: string;
  /** Optional Noise host (pairing record's noise_host); allowlist-checked. */
  noiseHost?: string;
  /** Test injection: device-API fetch. */
  fetchFn?: FetchFn;
  /** Test injection: Noise socket connect. Defaults to the Workers client. */
  connect?: ConnectFn;
  /** Test injection: session construction. Defaults to LinkSession. */
  sessionFactory?: SessionFactory;
  /**
   * Bound on the session phase (connect → register → subscribe → send).
   * Without it a stalled handshake would jam the serialisation queue
   * for the isolate's lifetime. Refresh/fetch_vms are outside this
   * bound on purpose: releasing the queue while a refresh is still in
   * flight could let two refreshes race and strand the pairing. They
   * are instead bounded per fetch by the device API timeout below.
   */
  sessionTimeoutMs?: number;
  /**
   * Per-fetch bound for the credential phase (refresh, fetch_vms),
   * passed to DeviceApiClient. Sized for the waitUntil budget (see
   * DEFAULT_SESSION_TIMEOUT_MS): the measured healthy phase is ~2.5s
   * total, so 5s per fetch leaves headroom without letting one stalled
   * fetch silently eat the whole invocation budget.
   */
  fetchTimeoutMs?: number;
}

/**
 * Time budget for one delivery, sized against the platform's
 * waitUntil limit (~30s of wall time per invocation, measured):
 * bundle window 10s (route default) + credential phase ~2.5s
 * (measured; each fetch also capped by DEFAULT_API_FETCH_TIMEOUT_MS)
 * + session phase capped at 20s here. The caps are set so a stall at
 * any single stage settles through the bridge's own timeout — and is
 * written to the delivery log — before the platform cancels the
 * invocation; the bundler's started record covers the residual case
 * where cancellation still wins (see src/bundler.ts).
 */
export const DEFAULT_SESSION_TIMEOUT_MS = 20_000;
export const DEFAULT_API_FETCH_TIMEOUT_MS = 5_000;

function failed(detail: string): DeliveryResult {
  return { outcome: "failed", detail };
}

/** Stage + status only; never the error's message text. */
function describeFailure(stage: string, err: unknown): string {
  if (err instanceof DeviceApiError) {
    return err.status === null
      ? `${stage}: transport failure`
      : `${stage}: HTTP ${err.status}`;
  }
  if (err instanceof UpgradeRejected) return `${stage}: HTTP ${err.status}`;
  if (err instanceof HttpStreamError) return `${stage}: HTTP ${err.status}`;
  const name = err instanceof Error ? err.name : "Error";
  return `${stage} failed (${name})`;
}

export class LinkDeliverer implements Deliverer {
  private client: DeviceApiClient;
  private connect: ConnectFn;
  private sessionFactory: SessionFactory;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private deps: LinkDelivererDeps) {
    this.client = new DeviceApiClient(deps.nodeId, deps.sdkToken, deps.store, {
      fetchFn: deps.fetchFn,
      fetchTimeoutMs: deps.fetchTimeoutMs ?? DEFAULT_API_FETCH_TIMEOUT_MS,
    });
    this.connect = deps.connect ?? createWorkersConnect();
    this.sessionFactory = deps.sessionFactory ?? ((opts) => new LinkSession(opts));
  }

  deliver(sessionId: string, text: string): Promise<DeliveryResult> {
    // Serialise: refresh-token rotation makes concurrent deliveries in
    // one isolate unsafe (see file header). A settled delivery — even
    // an unexpected throw — must not jam the queue for the next one.
    const run = () => this.deliverOnce(sessionId, text);
    const result = this.queue.then(run, run);
    this.queue = result.catch(() => undefined);
    return result;
  }

  private async deliverOnce(sessionId: string, text: string): Promise<DeliveryResult> {
    let session: DeliverySession | null = null;
    try {
      let accessToken: string;
      try {
        accessToken = (await this.client.refresh(this.deps.seedRefreshToken)).accessToken;
      } catch (err) {
        const detail = describeFailure("token refresh", err);
        return failed(
          isPairingGone(err) ? `${detail} (pairing gone; re-pairing required)` : detail,
        );
      }

      let vm;
      try {
        vm = selectVm(await this.client.fetchVms(accessToken), this.deps.preferredVmId);
      } catch (err) {
        return failed(describeFailure("VM fetch", err));
      }
      if (!vm) return failed("no VM lease available");
      const vmId = vmSessionId(vm);
      if (!vmId) return failed("selected VM lease has no session id");

      // LinkSession.start() swallows a classified upgrade refusal
      // (401/403/502-504) into its outcome instead of throwing, so
      // capture the status here to report the delivery as failed with
      // the HTTP status attached.
      let upgradeStatus: number | null = null;
      const connect: ConnectFn = async (url, headers) => {
        try {
          return await this.connect(url, headers);
        } catch (err) {
          if (err instanceof UpgradeRejected) upgradeStatus = err.status;
          throw err;
        }
      };

      session = this.sessionFactory({
        noiseHost: resolveNoiseHost(this.deps.noiseHost),
        vmId,
        vmAuthToken: vm.vmAuthToken,
        device: {
          nodeId: this.deps.nodeId,
          displayName: "muse-hookbridge",
          version: BRIDGE_VERSION,
          commands: {},
          modelId: "muse-hookbridge",
          modelName: "muse-hookbridge",
        },
        connect,
      });

      return await this.runSession(session, sessionId, text, () => upgradeStatus);
    } catch (err) {
      // Anything unexpected outside the send step happened before the
      // message could have been sent.
      return failed(describeFailure("delivery setup", err));
    } finally {
      try {
        await session?.stop();
      } catch {
        // Stopping is best-effort; it must not change the outcome.
      }
    }
  }

  /**
   * Drive one session under the session-phase timeout. A timeout before
   * the send step is "failed" (and the timed-out flag stops the
   * background attempt from sending later); a timeout during sendChat
   * is "unknown".
   */
  private async runSession(
    session: DeliverySession,
    sessionId: string,
    text: string,
    upgradeStatus: () => number | null,
  ): Promise<DeliveryResult> {
    const state = { phase: "pre-send" as "pre-send" | "sending", timedOut: false };
    const timeoutMs = this.deps.sessionTimeoutMs ?? DEFAULT_SESSION_TIMEOUT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<DeliveryResult>((resolve) => {
      timer = setTimeout(() => {
        state.timedOut = true;
        void session.stop().catch(() => undefined);
        resolve(
          state.phase === "sending"
            ? { outcome: "unknown", detail: "sendChat outcome unknown (timeout)" }
            : failed("link session timed out before send"),
        );
      }, timeoutMs);
    });
    try {
      return await Promise.race([
        this.driveSession(session, sessionId, text, upgradeStatus, state),
        timeout,
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private async driveSession(
    session: DeliverySession,
    sessionId: string,
    text: string,
    upgradeStatus: () => number | null,
    state: { phase: "pre-send" | "sending"; timedOut: boolean },
  ): Promise<DeliveryResult> {
    try {
      await session.start();
    } catch (err) {
      return failed(describeFailure("link session start", err));
    }
    if (state.timedOut) return failed("link session timed out before send");
    const refused = upgradeStatus();
    if (refused !== null) {
      return failed(`VM refused connection: HTTP ${refused}`);
    }
    if (session.registered === false) {
      return failed("link session did not register");
    }

    let exists: boolean;
    try {
      exists = (await session.openSideChat(sessionId)).exists;
    } catch (err) {
      // Nothing has been sent yet, so any subscribe failure — even a
      // timeout — is definitively "not delivered".
      return failed(describeFailure("destination check (/chat/subscribe)", err));
    }
    if (state.timedOut) return failed("link session timed out before send");
    if (!exists) return failed("destination chat not found (/chat/subscribe HTTP 404)");

    state.phase = "sending";
    let result: { ok: boolean; status: number };
    try {
      result = await session.sendChat(text, sessionId);
    } catch (err) {
      // The request may have reached the chat before the failure:
      // unknown, never resent.
      const name = err instanceof Error ? err.name : "Error";
      return { outcome: "unknown", detail: `sendChat outcome unknown (${name})` };
    }
    if (result.status >= 200 && result.status < 300) {
      return { outcome: "delivered", detail: `chat stream HTTP ${result.status}` };
    }
    return failed(`chat stream refused: HTTP ${result.status}`);
  }
}
