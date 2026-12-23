// Service envelopes carried inside Noise transport frames, ported from
// the official Muse Gadget SDK (Apache-2.0) Linux reference implementation
// (linux/src/musegadget/noise/envelope.py).

import {
  ProtoError,
  WIRE_DELIMITED,
  WIRE_VARINT,
  boolField,
  bytesField,
  decodeInt32,
  decodeInt64,
  delimitedField,
  int32Field,
  int64Field,
  readDelimited,
  readKey,
  readVarint,
  skipField,
  stringField,
  varintField,
} from "./proto";

export enum ServiceType {
  SERVICE_DAEMON = 0,
  SERVICE_SENTINEL = 1,
  SERVICE_VAULT = 2,
  SERVICE_AUTHD = 3,
  /** The VM's Gadget API, the surface meant for device credentials. */
  SERVICE_GADGET = 6,
}

export enum ResetCode {
  CODE_UNSPECIFIED = 0,
  CANCELLED = 1,
  TIMEOUT = 2,
  PROTOCOL_ERROR = 3,
  REFUSED_STREAM = 4,
  INTERNAL_ERROR = 5,
  SERVICE_UNAVAILABLE = 6,
}

export interface Header {
  key: string;
  value: string;
}

export interface ApplicationRequest {
  verb: string;
  path: string;
  headers: Header[];
  body: Uint8Array;
  endBody: boolean;
}

export interface ApplicationResponse {
  status: number;
  headers: Header[];
  body: Uint8Array;
  endBody: boolean;
}

export interface BodyChunk {
  data: Uint8Array;
  endBody: boolean;
}

export interface Reset {
  code: ResetCode;
  reason: string;
}

export type ServiceFrameKind = "request" | "response" | "body_chunk" | "reset";

export type ServiceFrameValue =
  | ApplicationRequest
  | ApplicationResponse
  | BodyChunk
  | Reset;

export interface ServiceFrame {
  streamId: bigint;
  kind: ServiceFrameKind | null;
  value: ServiceFrameValue | null;
}

export const serviceFrame = {
  request(streamId: bigint, request: ApplicationRequest): ServiceFrame {
    return { streamId, kind: "request", value: request };
  },
  response(streamId: bigint, response: ApplicationResponse): ServiceFrame {
    return { streamId, kind: "response", value: response };
  },
  bodyChunk(streamId: bigint, bodyChunk: BodyChunk): ServiceFrame {
    return { streamId, kind: "body_chunk", value: bodyChunk };
  },
  reset(streamId: bigint, reset: Reset): ServiceFrame {
    return { streamId, kind: "reset", value: reset };
  },
};

export interface ServiceRequest {
  service: ServiceType;
  payload: Uint8Array;
}

export interface ServiceResponse {
  payload: Uint8Array;
}

export const emptyApplicationRequest = (): ApplicationRequest => ({
  verb: "",
  path: "",
  headers: [],
  body: new Uint8Array(0),
  endBody: false,
});

export const emptyApplicationResponse = (): ApplicationResponse => ({
  status: 0,
  headers: [],
  body: new Uint8Array(0),
  endBody: false,
});

function decodeString(value: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(value);
  } catch {
    throw new ProtoError("invalid utf-8 string");
  }
}

function coerceServiceType(value: number): ServiceType {
  if ((Object.values(ServiceType) as number[]).includes(value)) return value as ServiceType;
  throw new ProtoError("unknown service type");
}

function coerceResetCode(value: number): ResetCode {
  if ((Object.values(ResetCode) as number[]).includes(value)) return value as ResetCode;
  throw new ProtoError("unknown reset code");
}

// -- Header ---------------------------------------------------------------

export function encodeHeader(header: Header): Uint8Array {
  const parts: Uint8Array[] = [];
  if (header.key) parts.push(stringField(1, header.key));
  if (header.value) parts.push(stringField(2, header.value));
  return concat(parts);
}

export function decodeHeader(data: Uint8Array): Header {
  let key = "";
  let value = "";
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("Header.key wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      key = decodeString(raw);
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("Header.value wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      value = decodeString(raw);
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return { key, value };
}

// -- ApplicationRequest / Response ----------------------------------------

export function encodeApplicationRequest(request: ApplicationRequest): Uint8Array {
  const parts: Uint8Array[] = [];
  if (request.verb) parts.push(stringField(1, request.verb));
  if (request.path) parts.push(stringField(2, request.path));
  for (const header of request.headers) parts.push(delimitedField(3, encodeHeader(header)));
  if (request.body.length) parts.push(bytesField(4, request.body));
  if (request.endBody) parts.push(boolField(5, true));
  return concat(parts);
}

export function decodeApplicationRequest(data: Uint8Array): ApplicationRequest {
  const out = emptyApplicationRequest();
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationRequest.verb wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.verb = decodeString(raw);
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationRequest.path wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.path = decodeString(raw);
      offset = after;
    } else if (field === 3) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationRequest.headers wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.headers.push(decodeHeader(raw));
      offset = after;
    } else if (field === 4) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationRequest.body wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.body = raw;
      offset = after;
    } else if (field === 5) {
      if (wire !== WIRE_VARINT) throw new ProtoError("ApplicationRequest.end_body wrong wire type");
      const [raw, after] = readVarint(data, offset);
      out.endBody = raw !== 0n;
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return out;
}

export function encodeApplicationResponse(response: ApplicationResponse): Uint8Array {
  const parts: Uint8Array[] = [];
  if (response.status !== 0) parts.push(int32Field(1, response.status));
  for (const header of response.headers) parts.push(delimitedField(2, encodeHeader(header)));
  if (response.body.length) parts.push(bytesField(3, response.body));
  if (response.endBody) parts.push(boolField(4, true));
  return concat(parts);
}

export function decodeApplicationResponse(data: Uint8Array): ApplicationResponse {
  const out = emptyApplicationResponse();
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_VARINT) throw new ProtoError("ApplicationResponse.status wrong wire type");
      const [raw, after] = readVarint(data, offset);
      out.status = decodeInt32(raw);
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationResponse.headers wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.headers.push(decodeHeader(raw));
      offset = after;
    } else if (field === 3) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ApplicationResponse.body wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.body = raw;
      offset = after;
    } else if (field === 4) {
      if (wire !== WIRE_VARINT) throw new ProtoError("ApplicationResponse.end_body wrong wire type");
      const [raw, after] = readVarint(data, offset);
      out.endBody = raw !== 0n;
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return out;
}

// -- BodyChunk / Reset ------------------------------------------------------

export function encodeBodyChunk(chunk: BodyChunk): Uint8Array {
  const parts: Uint8Array[] = [];
  if (chunk.data.length) parts.push(bytesField(1, chunk.data));
  if (chunk.endBody) parts.push(boolField(2, true));
  return concat(parts);
}

export function decodeBodyChunk(data: Uint8Array): BodyChunk {
  const out: BodyChunk = { data: new Uint8Array(0), endBody: false };
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("BodyChunk.data wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.data = raw;
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_VARINT) throw new ProtoError("BodyChunk.end_body wrong wire type");
      const [raw, after] = readVarint(data, offset);
      out.endBody = raw !== 0n;
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return out;
}

export function encodeReset(reset: Reset): Uint8Array {
  const parts: Uint8Array[] = [];
  const code = coerceResetCode(reset.code);
  if (code !== ResetCode.CODE_UNSPECIFIED) parts.push(int32Field(1, code));
  if (reset.reason) parts.push(stringField(2, reset.reason));
  return concat(parts);
}

export function decodeReset(data: Uint8Array): Reset {
  const out: Reset = { code: ResetCode.CODE_UNSPECIFIED, reason: "" };
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_VARINT) throw new ProtoError("Reset.code wrong wire type");
      const [raw, after] = readVarint(data, offset);
      out.code = coerceResetCode(decodeInt32(raw));
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("Reset.reason wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      out.reason = decodeString(raw);
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return out;
}

// -- ServiceFrame -----------------------------------------------------------

export function encodeServiceFrame(frame: ServiceFrame): Uint8Array {
  const parts: Uint8Array[] = [];
  if (frame.streamId !== 0n) parts.push(int64Field(1, frame.streamId));
  if (frame.kind === null) {
    if (frame.value !== null) throw new ProtoError("ServiceFrame value provided without kind");
    return concat(parts);
  }
  switch (frame.kind) {
    case "request":
      parts.push(delimitedField(2, encodeApplicationRequest(frame.value as ApplicationRequest)));
      break;
    case "response":
      parts.push(delimitedField(3, encodeApplicationResponse(frame.value as ApplicationResponse)));
      break;
    case "body_chunk":
      parts.push(delimitedField(4, encodeBodyChunk(frame.value as BodyChunk)));
      break;
    case "reset":
      parts.push(delimitedField(5, encodeReset(frame.value as Reset)));
      break;
    default:
      throw new ProtoError("unknown ServiceFrame kind");
  }
  return concat(parts);
}

export function decodeServiceFrame(data: Uint8Array): ServiceFrame {
  let streamId = 0n;
  let kind: ServiceFrameKind | null = null;
  let value: ServiceFrameValue | null = null;
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_VARINT) throw new ProtoError("ServiceFrame.stream_id wrong wire type");
      const [raw, after] = readVarint(data, offset);
      streamId = decodeInt64(raw);
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceFrame.request wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      kind = "request";
      value = decodeApplicationRequest(raw);
      offset = after;
    } else if (field === 3) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceFrame.response wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      kind = "response";
      value = decodeApplicationResponse(raw);
      offset = after;
    } else if (field === 4) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceFrame.body_chunk wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      kind = "body_chunk";
      value = decodeBodyChunk(raw);
      offset = after;
    } else if (field === 5) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceFrame.reset wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      kind = "reset";
      value = decodeReset(raw);
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return { streamId, kind, value };
}

// -- ServiceRequest / ServiceResponse ---------------------------------------

export function encodeServiceRequest(request: ServiceRequest): Uint8Array {
  const service = coerceServiceType(request.service);
  const parts: Uint8Array[] = [];
  if (service !== ServiceType.SERVICE_DAEMON) parts.push(varintField(1, BigInt(service)));
  if (request.payload.length) parts.push(bytesField(2, request.payload));
  return concat(parts);
}

export function decodeServiceRequest(data: Uint8Array): ServiceRequest {
  let service = ServiceType.SERVICE_DAEMON;
  let payload: Uint8Array = new Uint8Array(0);
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_VARINT) throw new ProtoError("ServiceRequest.service wrong wire type");
      const [raw, after] = readVarint(data, offset);
      service = coerceServiceType(Number(raw));
      offset = after;
    } else if (field === 2) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceRequest.payload wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      payload = raw;
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return { service, payload };
}

export function encodeServiceResponse(response: ServiceResponse): Uint8Array {
  if (!response.payload.length) return new Uint8Array(0);
  return bytesField(1, response.payload);
}

export function decodeServiceResponse(data: Uint8Array): ServiceResponse {
  let payload: Uint8Array = new Uint8Array(0);
  let offset = 0;
  while (offset < data.length) {
    const [field, wire, next] = readKey(data, offset);
    offset = next;
    if (field === 1) {
      if (wire !== WIRE_DELIMITED) throw new ProtoError("ServiceResponse.payload wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      payload = raw;
      offset = after;
    } else offset = skipField(data, offset, wire);
  }
  return { payload };
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of parts) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
