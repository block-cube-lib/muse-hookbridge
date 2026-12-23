// Link session over a Noise connection, ported from the official Muse
// Gadget SDK (Apache-2.0) Linux reference implementation
// (linux/src/musegadget/link_client.py).
//
// Scope: the delivery path this bridge needs — connect, Noise XX
// handshake, the long-lived control stream with link.register, buffered
// requests (POST /chat/stream), and the /chat/subscribe existence check.
// The reference's voice/TTS streaming, device-guide and command-executor
// machinery are out of scope; link.invoke commands are answered through
// an injected handler (default: an error result, as a device with no
// commands would produce).
//
// WebSocket access is injected (NoiseSocket) so the session logic is
// testable against a fake VM without a network.

import { Header } from "./envelope";
import { NoiseProtocolError, NoiseXXInitiator } from "./noise";
import { NoiseTransport } from "./transport";

export const NOISE_PATH = "/v1/noise";
export const CONTROL_PATH = "/api/gadget/control";
export const CONTROL_SERVICE = "gadget" as const;
export const CHAT_PATH = "/chat/stream";
export const APP_ID = "musegadget";
// Per-wait timeouts, sized to fit inside the delivery session budget
// (DEFAULT_SESSION_TIMEOUT_MS in src/link-deliverer.ts, 20s): a single
// stalled wait must settle — and be recorded — before the session cap
// and the Worker's waitUntil limit cut the invocation off. Measured
// healthy values are far below these (registration ~0.1s, a buffered
// request ~1s), so the headroom is for degradation, not normal flow.
export const REQUEST_TIMEOUT_S = 15;
export const HANDSHAKE_TIMEOUT_S = 10;
export const MAX_RESPONSE_BYTES = 1024 * 1024;
export const MAX_INBOUND_MESSAGE = 4 * 1024 * 1024;
export const MAX_CONTROL_MESSAGE_BYTES = 256 * 1024;
export const MAX_INLINE_REQUEST_BYTES = 64 * 1024;
export const REQUEST_CHUNK_BYTES = 16 * 1024;
export const DEFAULT_MODEL_ID = "muse-gadget-linux";
export const DEFAULT_MODEL_NAME = "Linux gadget";
export const MAX_MODEL_NAME_BYTES = 128;

/**
 * Stage log for the link session phase. Stage names, phases and
 * elapsed times only — never tokens, payloads or response bodies —
 * so the log is safe to ship to Workers Logs. Mirrors the credential
 * phase's logger in src/credentials/client.ts.
 */
function stageLog(
  stage: string,
  phase: "start" | "done" | "error",
  startedAt?: number,
  err?: unknown,
): void {
  const parts = [`[hookbridge] stage=${stage} phase=${phase}`];
  if (startedAt !== undefined) {
    parts.push(`elapsed_ms=${Math.max(0, Date.now() - startedAt)}`);
  }
  if (phase === "error") {
    parts.push(`error_name=${err instanceof Error ? err.name : "unknown"}`);
  }
  console.log(parts.join(" "));
}

/** Run one stage with start/done/error stage logs; rethrows on error. */
async function runStage<T>(stage: string, fn: () => Promise<T>): Promise<T> {
  const startedAt = Date.now();
  stageLog(stage, "start");
  try {
    const out = await fn();
    stageLog(stage, "done", startedAt);
    return out;
  } catch (err) {
    stageLog(stage, "error", startedAt, err);
    throw err;
  }
}

const MODEL_ID_RE = /^[a-z0-9-]{1,64}$/;
// Printable ASCII without " or \, so link.register never escapes it.
const MODEL_NAME_RE = new RegExp(`^[ !#-\\[\\]-~]{1,${MAX_MODEL_NAME_BYTES}}$`);

export type Outcome =
  | "closed"
  | "auth_rejected"
  | "forbidden"
  | "unreachable"
  | "unpaired"
  | "stopped";

/** Map a refused WebSocket upgrade status to a session outcome. */
export function classifyUpgradeStatus(status: number): Outcome | null {
  if (status === 401) return "auth_rejected";
  if (status === 403) return "forbidden";
  if (status === 502 || status === 503 || status === 504) return "unreachable";
  return null;
}

export class UpgradeRejected extends Error {
  constructor(readonly status: number) {
    super(`VM refused connection: HTTP ${status}`);
    this.name = "UpgradeRejected";
  }
}

export class HttpStreamError extends Error {
  constructor(
    readonly status: number,
    readonly path: string,
  ) {
    super(`Muse request ${path} failed: HTTP ${status}`);
    this.name = "HttpStreamError";
  }
}

export interface DeviceDescription {
  nodeId: string;
  displayName: string;
  version: string;
  commands: Record<string, unknown>;
  modelId?: string;
  modelName?: string;
}

export function checkModel(modelId: string, modelName: string): void {
  if (!MODEL_ID_RE.test(modelId)) {
    throw new Error("model_id must be 1 to 64 lowercase letters, digits and hyphens");
  }
  if (!MODEL_NAME_RE.test(modelName)) {
    throw new Error(
      `model_name must be 1 to ${MAX_MODEL_NAME_BYTES} printable ASCII characters, without " or \\`,
    );
  }
}

export function registerParams(device: DeviceDescription): Record<string, unknown> {
  const modelId = device.modelId ?? DEFAULT_MODEL_ID;
  const modelName = device.modelName ?? DEFAULT_MODEL_NAME;
  checkModel(modelId, modelName);
  return {
    node_id: device.nodeId,
    display_name: device.displayName,
    platform: "linux",
    version: device.version,
    device_family: "gadget",
    model_id: modelId,
    metadata: { model_name: modelName },
    is_wakeup_supported: false,
    commands_v2: device.commands,
  };
}

export function registerMessage(
  device: DeviceDescription,
  requestId: string,
): Record<string, unknown> {
  return { type: "req", id: requestId, method: "link.register", params: registerParams(device) };
}

/** Length-prefixed (little-endian u32) JSON message, as on the control stream. */
export function encodeMessage(obj: unknown): Uint8Array {
  const data = new TextEncoder().encode(JSON.stringify(obj));
  const out = new Uint8Array(4 + data.length);
  new DataView(out.buffer).setUint32(0, data.length, true);
  out.set(data, 4);
  return out;
}

export class MessageDecoder {
  private buf = new Uint8Array(0);
  private error: Error | null = null;

  check(): void {
    if (this.error) throw this.error;
  }

  feed(data: Uint8Array): Record<string, unknown>[] {
    this.check();
    const merged = new Uint8Array(this.buf.length + data.length);
    merged.set(this.buf);
    merged.set(data, this.buf.length);
    this.buf = merged;
    const messages: Record<string, unknown>[] = [];
    while (this.buf.length >= 4) {
      const length = new DataView(this.buf.buffer, this.buf.byteOffset).getUint32(0, true);
      if (length > MAX_INBOUND_MESSAGE) {
        this.error = new Error(`inbound message too large: ${length}`);
        this.buf = new Uint8Array(0);
        if (messages.length === 0) this.check();
        break;
      }
      if (this.buf.length < 4 + length) break;
      const raw = this.buf.slice(4, 4 + length);
      this.buf = this.buf.slice(4 + length);
      if (raw.length === 0) continue; // keepalive
      try {
        const message = JSON.parse(new TextDecoder().decode(raw)) as unknown;
        if (message !== null && typeof message === "object" && !Array.isArray(message)) {
          messages.push(message as Record<string, unknown>);
        }
      } catch {
        continue; // malformed control messages are dropped, as in the reference
      }
    }
    return messages;
  }
}

const URI_COMPONENT_SAFE = "-_.!~*'()";

function encodeUriComponent(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*~]/g,
    (c) => (URI_COMPONENT_SAFE.includes(c) ? c : `%${c.charCodeAt(0).toString(16).toUpperCase()}`),
  );
  // encodeURIComponent already leaves -_.!~*'() unescaped, matching the reference.
}

export function validateAppId(appId: string): string {
  if (appId === "hatch-web") return appId;
  if (/^[0-9]+$/.test(appId) && appId.length <= 19) {
    const v = BigInt(appId);
    if (v > 0n && v <= (1n << 63n) - 1n) return v.toString();
  }
  throw new Error("app ID must be a positive int64 or hatch-web");
}

export function noiseUrl(noiseHost: string, vmId: string, appId?: string): string {
  let url = `wss://${noiseHost}${NOISE_PATH}?vm_id=${encodeUriComponent(vmId)}`;
  if (appId !== undefined) url += `&app_id=${encodeURIComponent(validateAppId(appId))}`;
  return url;
}

export interface NoiseSocket {
  send(data: Uint8Array): Promise<void>;
  /** Next inbound WebSocket message; rejects when the socket closes. */
  recv(): Promise<Uint8Array>;
  close(): Promise<void>;
}

export type ConnectFn = (
  url: string,
  headers: Record<string, string>,
) => Promise<NoiseSocket>;

export type RunCommandFn = (
  command: string,
  params: Record<string, unknown>,
  timeoutMs: number | null,
) => Promise<Record<string, unknown>>;

export interface LinkSessionOptions {
  noiseHost: string;
  vmId: string;
  vmAuthToken: string;
  device: DeviceDescription;
  connect: ConnectFn;
  runCommand?: RunCommandFn;
  appId?: string;
  registerDevice?: boolean;
  requestTimeoutS?: number;
  /** Test hook: handshake initiator factory. */
  newInitiator?: () => NoiseXXInitiator;
  newUuid?: () => string;
}

interface PendingRequest {
  status: number;
  body: Uint8Array[];
  bodyLen: number;
  resolve: (r: [number, Uint8Array, boolean]) => void;
  reject: (e: Error) => void;
  settled: boolean;
  /** Resolve on the response head instead of waiting for end-of-body. */
  resolveOnHead: boolean;
}

export interface ChatResult {
  ok: boolean;
  status: number;
  response: unknown;
}

export class LinkSession {
  readonly url: string;
  private vmAuthToken: string;
  private device: DeviceDescription;
  private connectFn: ConnectFn;
  private runCommand: RunCommandFn;
  private registerDevice: boolean;
  private requestTimeoutS: number;
  private newInitiator: () => NoiseXXInitiator;
  private newUuid: () => string;

  private ws: NoiseSocket | null = null;
  private transport: NoiseTransport | null = null;
  private controlStreamId = 0n;
  private registerId = "";
  private requests = new Map<bigint, PendingRequest>();
  private sendChain: Promise<unknown> = Promise.resolve();
  private running = false;
  private closedFlag = false;
  private used = false;
  private registeredAt: number | null = null;
  private registrationError: Error | null = null;
  private waiters: Array<{ resolve: () => void; reject: (e: Error) => void }> = [];
  /** Resolves with the session outcome when the read loop ends. */
  outcome: Promise<Outcome> | null = null;

  constructor(opts: LinkSessionOptions) {
    this.url = noiseUrl(opts.noiseHost, opts.vmId, opts.appId);
    this.vmAuthToken = opts.vmAuthToken;
    this.device = opts.device;
    this.connectFn = opts.connect;
    this.runCommand = opts.runCommand ?? (async () => ({ ok: false, error: "unsupported command" }));
    this.registerDevice = opts.registerDevice ?? true;
    this.requestTimeoutS = opts.requestTimeoutS ?? REQUEST_TIMEOUT_S;
    this.newInitiator = opts.newInitiator ?? (() => new NoiseXXInitiator());
    this.newUuid = opts.newUuid ?? (() => crypto.randomUUID());
  }

  /** Open the socket, run the handshake, open the control stream and register. */
  async start(): Promise<void> {
    if (this.used) throw new Error("a LinkSession can only run once");
    this.used = true;
    let ws: NoiseSocket;
    try {
      ws = await runStage("link.connect", () =>
        this.connectFn(this.url, { Authorization: `Bearer ${this.vmAuthToken}` }),
      );
    } catch (err) {
      if (err instanceof UpgradeRejected) {
        const outcome = classifyUpgradeStatus(err.status);
        if (outcome === "auth_rejected" || outcome === "forbidden" || outcome === "unreachable") {
          this.outcome = Promise.resolve(outcome);
          return;
        }
      }
      throw err;
    }
    this.ws = ws;
    this.transport = await runStage("link.handshake", () => this.handshake(ws));
    this.running = true;
    if (this.registerDevice) {
      await runStage("link.control_open", () => this.openControlStream());
    }
    this.outcome = this.readLoop();
    if (this.registerDevice) {
      await runStage("link.register_wait", () => this.waitRegistered());
    }
  }

  private async handshake(ws: NoiseSocket): Promise<NoiseTransport> {
    const initiator = this.newInitiator();
    await initiator.initialize();
    await runStage("link.handshake.msg1_send", async () => {
      await ws.send(await initiator.writeMessage1());
    });
    const msg2 = await runStage("link.handshake.msg2_recv", () => ws.recv());
    await runStage("link.handshake.msg3_send", async () => {
      await initiator.readMessage2(msg2);
      // The bearer authenticated us at the upgrade; message 3 carries an empty payload.
      await ws.send(await initiator.writeMessage3());
    });
    const [send, recv] = await initiator.split();
    return new NoiseTransport(send, recv);
  }

  private async openControlStream(): Promise<void> {
    const encrypted = await this.sendEncrypted(() =>
      this.transport!.startStreamRequest("POST", CONTROL_PATH, CONTROL_SERVICE),
    );
    this.controlStreamId = encrypted.streamId;
    this.registerId = this.newUuid();
    const message = registerMessage(this.device, this.registerId);
    if (encodeMessage(message).length > MAX_CONTROL_MESSAGE_BYTES) {
      throw new Error("link.register exceeds the VM's control message budget");
    }
    await this.sendControl(message);
  }

  async waitRegistered(timeoutS: number = HANDSHAKE_TIMEOUT_S): Promise<void> {
    if (!this.registerDevice) throw new Error("device registration is disabled on this session");
    if (this.registeredAt !== null) return;
    if (this.registrationError) throw this.registrationError;
    await new Promise<void>((resolve, reject) => {
      const waiter = { resolve, reject };
      this.waiters.push(waiter);
      setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        reject(new Error("timed out waiting for link registration"));
      }, timeoutS * 1000);
    });
  }

  get registered(): boolean {
    return this.registeredAt !== null;
  }

  async stop(): Promise<void> {
    this.closedFlag = true;
    this.running = false;
    for (const req of this.requests.values()) {
      if (!req.settled) {
        req.settled = true;
        req.reject(new Error("session ended"));
      }
    }
    this.requests.clear();
    try {
      await this.ws?.close();
    } catch {
      // closing is best-effort
    }
  }

  // -- Device-originated requests ------------------------------------------

  async sendChat(
    message: string,
    sessionId?: string,
    opts: { outputModality?: string; device?: string } = {},
  ): Promise<ChatResult> {
    const body: Record<string, unknown> = {
      message,
      output_modality: opts.outputModality ?? "text",
      device_id: this.device.nodeId,
    };
    if (sessionId) body.session_id = sessionId;
    if (opts.device !== undefined) body.device = opts.device;
    return this.postChat(body);
  }

  /**
   * Existence check for a side chat, via POST /chat/subscribe.
   *
   * The subscribe endpoint is a long-lived NDJSON stream, so existence
   * is decided from the response head alone — exactly as the reference
   * implementation's open_side_chat() does via stream_http(). Waiting
   * for end-of-body would wait for the stream to close, which a live
   * subscription never does. The stream is reset once the head is read.
   */
  async openSideChat(sessionId: string): Promise<{ sessionId: string; exists: boolean }> {
    const body = new TextEncoder().encode(JSON.stringify({ session_id: sessionId }));
    const result = await runStage("link.subscribe", () =>
      this.requestRaw(
        "POST",
        "/chat/subscribe",
        body,
        this.httpHeaders([
          { key: "Content-Type", value: "application/json" },
          { key: "Accept", value: "application/x-ndjson" },
        ]),
        { resolveOnHead: true },
      ),
    );
    if (!result.ended && result.streamId !== null) {
      await this.resetRequest(result.streamId);
    }
    if (result.status >= 200 && result.status < 300) return { sessionId, exists: true };
    if (result.status === 404) return { sessionId, exists: false };
    throw new HttpStreamError(result.status, "/chat/subscribe");
  }

  async request(
    method: string,
    path: string,
    body: Uint8Array = new Uint8Array(0),
    opts: { headers?: Header[]; service?: "daemon" | "gadget"; timeoutS?: number } = {},
  ): Promise<ChatResult> {
    const raw = await this.requestRaw(method, path, body, opts.headers ?? [], opts);
    let decoded: unknown;
    try {
      decoded = raw.body.length ? JSON.parse(new TextDecoder().decode(raw.body)) : null;
    } catch {
      decoded = new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(raw.body).slice(0, 2000);
    }
    return { ok: raw.status >= 200 && raw.status < 300, status: raw.status, response: decoded };
  }

  private async postChat(body: Record<string, unknown>): Promise<ChatResult> {
    if (!this.running) throw new Error("Muse session is not connected");
    return runStage("link.chat_send", () =>
      this.request(
        "POST",
        CHAT_PATH,
        new TextEncoder().encode(JSON.stringify(body)),
        {
          headers: [
            { key: "Content-Type", value: "application/json" },
            ...this.httpHeaders(),
          ],
        },
      ),
    );
  }

  private httpHeaders(headers: Header[] = []): Header[] {
    return [
      ...headers,
      { key: "x-request-id", value: this.newUuid() },
      { key: "x-app-id", value: APP_ID },
    ];
  }

  private async requestRaw(
    method: string,
    path: string,
    body: Uint8Array,
    headers: Header[],
    opts: {
      service?: "daemon" | "gadget";
      timeoutS?: number;
      /** Resolve as soon as the response head arrives (streaming endpoints). */
      resolveOnHead?: boolean;
    } = {},
  ): Promise<{ status: number; body: Uint8Array; ended: boolean; streamId: bigint | null }> {
    const service = opts.service ?? "daemon";
    const timeoutS = opts.timeoutS ?? this.requestTimeoutS;
    const uploadInParts = body.length > MAX_INLINE_REQUEST_BYTES;
    let streamId: bigint | null = null;
    let resolveDone!: (r: [number, Uint8Array, boolean]) => void;
    let rejectDone!: (e: Error) => void;
    const done = new Promise<[number, Uint8Array, boolean]>((resolve, reject) => {
      resolveDone = resolve;
      rejectDone = reject;
    });
    const pending: PendingRequest = {
      status: 0,
      body: [],
      bodyLen: 0,
      resolve: resolveDone,
      reject: rejectDone,
      settled: false,
      resolveOnHead: opts.resolveOnHead ?? false,
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`request to ${path} timed out`)), timeoutS * 1000);
    });

    try {
      // The pending request is registered inside the encrypt step (under
      // the send lock, before any frame is sent), mirroring the reference.
      await this.sendEncrypted(async () => {
        const enc = uploadInParts
          ? await this.transport!.startStreamRequest(method, path, service, headers)
          : await this.transport!.encryptHttpRequest(method, path, body, service, headers);
        streamId = enc.streamId;
        this.requests.set(enc.streamId, pending);
        return enc;
      });
      if (uploadInParts && streamId !== null) {
        for (let offset = 0; offset < body.length; offset += REQUEST_CHUNK_BYTES) {
          const part = body.slice(offset, offset + REQUEST_CHUNK_BYTES);
          const sid = streamId;
          await this.sendEncrypted(() =>
            this.transport!.encryptBodyChunk(sid, part, service, offset + part.length === body.length),
          );
        }
      }
      // The enclosing stage (link.subscribe / link.chat_send) names
      // which request this wait belongs to.
      const waitStartedAt = Date.now();
      stageLog("link.request_wait", "start");
      let raceResult: [number, Uint8Array, boolean];
      try {
        raceResult = await Promise.race([done, timeout]);
      } catch (err) {
        stageLog("link.request_wait", "error", waitStartedAt, err);
        throw err;
      }
      stageLog("link.request_wait", "done", waitStartedAt);
      const [status, respBody, ended] = raceResult;
      return { status, body: respBody, ended, streamId };
    } finally {
      if (timer) clearTimeout(timer);
      if (streamId !== null) this.requests.delete(streamId);
    }
  }

  /**
   * Best-effort reset of a request stream we no longer want (the
   * subscribe stream after its head was read). Mirrors the reference:
   * closing the stream cancels the request, and a failed reset is
   * logged there and ignored here — the answer is already known.
   */
  private async resetRequest(streamId: bigint): Promise<void> {
    if (this.closedFlag || !this.transport) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        this.sendEncrypted(() =>
          this.transport!.encryptReset(streamId, "daemon", "consumer closed"),
        ),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("reset timed out")), 1000);
        }),
      ]);
    } catch {
      // best-effort, as in the reference
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  // -- Sending ---------------------------------------------------------------

  async sendControl(message: Record<string, unknown>): Promise<void> {
    if (!this.registerDevice) throw new Error("no device control stream on this session");
    await this.sendEncrypted(() =>
      this.transport!.encryptBodyChunk(this.controlStreamId, encodeMessage(message), CONTROL_SERVICE, false),
    );
  }

  /** Serialize sends: encryption advances the Noise nonce, so encrypt under the lock. */
  private sendEncrypted<T extends { frames: Uint8Array[] } | Uint8Array[]>(
    encrypt: () => Promise<T>,
  ): Promise<T> {
    const run = async (): Promise<T> => {
      if (this.closedFlag) throw new Error("session closed");
      const result = await encrypt();
      const frames = Array.isArray(result) ? result : result.frames;
      for (const frame of frames) await this.ws!.send(frame);
      return result;
    };
    const result = this.sendChain.then(run, run);
    this.sendChain = result.catch(() => undefined);
    return result;
  }

  // -- Receiving ---------------------------------------------------------------

  private async readLoop(): Promise<Outcome> {
    const decoder = new MessageDecoder();
    try {
      for (;;) {
        const raw = await this.ws!.recv();
        const frame = await this.transport!.decryptFrame(raw);
        if (frame === null) continue;
        if (!this.registerDevice || frame.streamId !== this.controlStreamId) {
          const pending = this.requests.get(frame.streamId);
          if (pending) this.onRequestFrame(pending, frame);
          continue;
        }
        if (frame.kind === "reset") return "closed";
        let data: Uint8Array;
        let ended: boolean;
        if (frame.kind === "response") {
          const value = frame.value as { status: number; body: Uint8Array; endBody: boolean };
          if (!(value.status >= 200 && value.status < 300)) {
            return value.status === 403 ? "forbidden" : "closed";
          }
          data = value.body;
          ended = value.endBody;
        } else {
          const value = frame.value as { data: Uint8Array; endBody: boolean };
          data = value.data;
          ended = value.endBody;
        }
        for (const message of decoder.feed(data)) {
          const outcome = this.handleControlMessage(message);
          if (outcome !== null) return outcome;
        }
        decoder.check();
        if (ended) return "closed";
      }
    } catch {
      return "closed";
    } finally {
      this.running = false;
      this.closedFlag = true;
      for (const req of this.requests.values()) {
        if (!req.settled) {
          req.settled = true;
          req.reject(new Error("session ended"));
        }
      }
      this.requests.clear();
      this.notifyRegistration(new Error("session ended before registration"));
    }
  }

  private onRequestFrame(
    pending: PendingRequest,
    frame: { kind: string; value: unknown },
  ): void {
    if (pending.settled) return;
    if (frame.kind === "reset") {
      pending.settled = true;
      pending.reject(new Error(`stream reset: ${(frame.value as { reason: string }).reason}`));
      return;
    }
    let data: Uint8Array;
    let ended: boolean;
    if (frame.kind === "response") {
      const value = frame.value as { status: number; body: Uint8Array; endBody: boolean };
      if (pending.status !== 0 || !(value.status >= 100 && value.status <= 599)) {
        pending.settled = true;
        pending.reject(new Error("invalid or duplicate response head"));
        return;
      }
      pending.status = value.status;
      data = value.body;
      ended = value.endBody;
    } else if (frame.kind === "body_chunk" && pending.status !== 0) {
      const value = frame.value as { data: Uint8Array; endBody: boolean };
      data = value.data;
      ended = value.endBody;
    } else {
      pending.settled = true;
      pending.reject(new Error("response body before head"));
      return;
    }
    if (pending.bodyLen + data.length > MAX_RESPONSE_BYTES) {
      pending.settled = true;
      pending.reject(new Error("response too large"));
      return;
    }
    pending.body.push(data);
    pending.bodyLen += data.length;
    // A head-only waiter (the subscribe existence check) settles on the
    // response head; the caller resets the still-open stream.
    if (ended || (pending.resolveOnHead && frame.kind === "response")) {
      pending.settled = true;
      const total = pending.bodyLen;
      const merged = new Uint8Array(total);
      let at = 0;
      for (const part of pending.body) {
        merged.set(part, at);
        at += part.length;
      }
      pending.resolve([pending.status, merged, ended]);
    }
  }

  private handleControlMessage(message: Record<string, unknown>): Outcome | null {
    if (message.id === this.registerId && message.method === undefined) {
      if (message.error || message.ok === false) {
        this.registrationError = new Error("link registration rejected");
        this.notifyRegistration(this.registrationError);
        return "forbidden";
      }
      if (this.registeredAt === null) this.registeredAt = Date.now();
      this.notifyRegistration(null);
      return null;
    }
    const event = message.event;
    if (event === "link.unpaired" || event === "node.unpaired") return "unpaired";
    if (message.method === "link.invoke") {
      void this.invoke(message);
    }
    return null;
  }

  private notifyRegistration(error: Error | null): void {
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) {
      if (error && this.registeredAt === null) w.reject(error);
      else w.resolve();
    }
  }

  private async invoke(message: Record<string, unknown>): Promise<void> {
    const invokeId = message.id;
    if (!invokeId) return;
    const command = message.command;
    if (typeof command !== "string") {
      await this.sendControl({ method: "link.result", id: invokeId, ok: false, error: "command must be a string" });
      return;
    }
    const params =
      message.params !== null && typeof message.params === "object" && !Array.isArray(message.params)
        ? (message.params as Record<string, unknown>)
        : {};
    const timeoutMs = typeof message.timeout_ms === "number" ? message.timeout_ms : null;
    let result: Record<string, unknown>;
    try {
      result = await this.runCommand(command, params, timeoutMs);
      encodeMessage({ method: "link.result", id: invokeId, ...result }); // JSON-validity check
    } catch {
      result = { ok: false, error: "command failed" };
    }
    await this.sendControl({ method: "link.result", id: invokeId, ...result });
  }
}
