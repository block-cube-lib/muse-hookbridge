// Encrypted service transport over a split Noise session, ported from
// the official Muse Gadget SDK (Apache-2.0) Linux reference
// implementation (linux/src/musegadget/noise/transport.py).

import {
  ApplicationResponse,
  BodyChunk,
  Header,
  Reset,
  ResetCode,
  ServiceFrame,
  ServiceType,
  decodeServiceFrame,
  decodeServiceRequest,
  decodeServiceResponse,
  encodeServiceFrame,
  encodeServiceRequest,
  encodeServiceResponse,
  serviceFrame,
} from "./envelope";
import { NoiseFrameDecoder, encodeNoiseFrames } from "./framing";
import { CipherState, NoiseProtocolError } from "./noise";

const EMPTY_AD = new Uint8Array(0);

export const SERVICE_MAP: Record<string, ServiceType> = {
  daemon: ServiceType.SERVICE_DAEMON,
  sentinel: ServiceType.SERVICE_SENTINEL,
  vault: ServiceType.SERVICE_VAULT,
  authd: ServiceType.SERVICE_AUTHD,
  gadget: ServiceType.SERVICE_GADGET,
};

export type ServiceName = keyof typeof SERVICE_MAP;

export interface EncryptedFrames {
  streamId: bigint;
  frames: Uint8Array[];
}

export interface DecryptedFrame {
  kind: "response" | "body_chunk" | "reset";
  streamId: bigint;
  value: ApplicationResponse | BodyChunk | Reset;
}

function coerceService(service: ServiceName | ServiceType): ServiceType {
  if (typeof service === "string") {
    const found = SERVICE_MAP[service];
    if (found === undefined) throw new NoiseProtocolError(`unknown noise service: ${service}`);
    return found;
  }
  return service;
}

export class NoiseTransport {
  private decoder = new NoiseFrameDecoder();
  private nextStreamId = 1n;
  private dead = false;

  constructor(
    private sendCipher: CipherState,
    private recvCipher: CipherState,
    /** Test hook: fixed chunk id for encodeNoiseFrames (normally random). */
    private chunkIdForTest?: bigint,
  ) {}

  private assertAlive(): void {
    if (this.dead) throw new NoiseProtocolError("NoiseTransport: dead after prior failure");
  }

  async encryptHttpRequest(
    httpMethod: string,
    path: string,
    body: Uint8Array = new Uint8Array(0),
    service: ServiceName | ServiceType = "daemon",
    headers: Header[] = [],
  ): Promise<EncryptedFrames> {
    return this.sendApplicationRequest(httpMethod, path, body, service, headers, true);
  }

  async startStreamRequest(
    httpMethod: string,
    path: string,
    service: ServiceName | ServiceType = "daemon",
    headers: Header[] = [],
  ): Promise<EncryptedFrames> {
    return this.sendApplicationRequest(httpMethod, path, new Uint8Array(0), service, headers, false);
  }

  private async sendApplicationRequest(
    httpMethod: string,
    path: string,
    body: Uint8Array,
    service: ServiceName | ServiceType,
    headers: Header[],
    endBody: boolean,
  ): Promise<EncryptedFrames> {
    this.assertAlive();
    try {
      const streamId = this.nextStreamId;
      this.nextStreamId += 1n;
      const frame = serviceFrame.request(streamId, {
        verb: httpMethod,
        path,
        headers,
        body,
        endBody,
      });
      const frames = await this.encryptRequest(coerceService(service), frame);
      return { streamId, frames };
    } catch (err) {
      this.dead = true;
      throw err;
    }
  }

  async encryptBodyChunk(
    streamId: bigint,
    data: Uint8Array,
    service: ServiceName | ServiceType = "daemon",
    endBody = false,
  ): Promise<Uint8Array[]> {
    this.assertAlive();
    try {
      const frame = serviceFrame.bodyChunk(streamId, { data, endBody });
      return await this.encryptRequest(coerceService(service), frame);
    } catch (err) {
      this.dead = true;
      throw err;
    }
  }

  async encryptReset(
    streamId: bigint,
    service: ServiceName | ServiceType = "daemon",
    reason = "",
    code: ResetCode = ResetCode.CANCELLED,
  ): Promise<Uint8Array[]> {
    this.assertAlive();
    try {
      const frame = serviceFrame.reset(streamId, { code, reason });
      return await this.encryptRequest(coerceService(service), frame);
    } catch (err) {
      this.dead = true;
      throw err;
    }
  }

  /** Returns null while a multi-chunk frame is still incomplete. */
  async decryptFrame(ciphertext: Uint8Array): Promise<DecryptedFrame | null> {
    this.assertAlive();
    try {
      const plainFrame = await this.recvCipher.decryptWithAd(EMPTY_AD, ciphertext);
      const reassembled = this.decoder.decode(plainFrame);
      if (reassembled === null) return null;

      const response = decodeServiceResponse(reassembled);
      if (response.payload.length === 0) {
        throw new NoiseProtocolError("empty ServiceResponse payload");
      }
      const frame = decodeServiceFrame(response.payload);
      if (frame.kind === "response") {
        return { kind: "response", streamId: frame.streamId, value: frame.value as ApplicationResponse };
      }
      if (frame.kind === "body_chunk") {
        return { kind: "body_chunk", streamId: frame.streamId, value: frame.value as BodyChunk };
      }
      if (frame.kind === "reset") {
        return { kind: "reset", streamId: frame.streamId, value: frame.value as Reset };
      }
      if (frame.kind === "request") {
        throw new NoiseProtocolError("NoiseTransport: unexpected request frame from server");
      }
      return null;
    } catch (err) {
      this.dead = true;
      throw err;
    }
  }

  private async encryptRequest(service: ServiceType, frame: ServiceFrame): Promise<Uint8Array[]> {
    const frameBytes = encodeServiceFrame(frame);
    const requestBytes = encodeServiceRequest({ service, payload: frameBytes });
    const protoFrames = encodeNoiseFrames(requestBytes, this.chunkIdForTest);
    const out: Uint8Array[] = [];
    for (const f of protoFrames) out.push(await this.sendCipher.encryptWithAd(EMPTY_AD, f));
    return out;
  }
}

export function decodeRequestEnvelope(data: Uint8Array): ServiceFrame {
  const request = decodeServiceRequest(data);
  return decodeServiceFrame(request.payload);
}

export function encodeResponseEnvelope(frame: ServiceFrame): Uint8Array {
  return encodeServiceResponse({ payload: encodeServiceFrame(frame) });
}
