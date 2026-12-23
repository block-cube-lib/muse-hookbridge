// Minimal protobuf wire primitives, ported from the official Muse Gadget
// SDK (Apache-2.0) Linux reference implementation
// (linux/src/musegadget/noise/_proto.py). Behaviour — including error
// cases — mirrors the reference; varints and int64 values use bigint so
// the full uint64 range round-trips exactly.

export const WIRE_VARINT = 0;
export const WIRE_FIXED64 = 1;
export const WIRE_DELIMITED = 2;
export const WIRE_FIXED32 = 5;

const MAX_FIELD_NUMBER = (1 << 29) - 1;
const FIRST_RESERVED_FIELD_NUMBER = 19000;
const LAST_RESERVED_FIELD_NUMBER = 19999;

export class ProtoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProtoError";
  }
}

function validFieldNumber(fieldNumber: number): boolean {
  return (
    fieldNumber !== 0 &&
    fieldNumber <= MAX_FIELD_NUMBER &&
    !(FIRST_RESERVED_FIELD_NUMBER <= fieldNumber && fieldNumber <= LAST_RESERVED_FIELD_NUMBER)
  );
}

export function encodeVarint(value: bigint): Uint8Array {
  if (value < 0n) throw new ProtoError("varint value must be non-negative");
  if (value >= 1n << 64n) throw new ProtoError("varint value exceeds uint64 range");
  const out: number[] = [];
  let v = value;
  for (;;) {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) out.push(byte | 0x80);
    else {
      out.push(byte);
      return new Uint8Array(out);
    }
  }
}

export function signedInt64Value(value: bigint): bigint {
  if (value < -(1n << 63n) || value > (1n << 63n) - 1n) {
    throw new ProtoError("int64 value out of range");
  }
  return value & ((1n << 64n) - 1n);
}

export function signedInt32Value(value: number): bigint {
  // Note: -(1 << 31) is not -2**31 in JS (the shift itself overflows).
  if (value < -2147483648 || value > 2147483647) {
    throw new ProtoError("int32 value out of range");
  }
  return BigInt(value) & ((1n << 64n) - 1n);
}

export function decodeInt64(value: bigint): bigint {
  if (value >= 1n << 64n) throw new ProtoError("int64 wire value exceeds uint64 range");
  if (value >= 1n << 63n) return value - (1n << 64n);
  return value;
}

export function decodeInt32(value: bigint): number {
  if (value >= 1n << 64n) throw new ProtoError("int32 wire value exceeds uint64 range");
  const signed = value >= 1n << 63n ? value - (1n << 64n) : value;
  if (signed < -2147483648n || signed > 2147483647n) {
    throw new ProtoError("int32 value out of range");
  }
  return Number(signed);
}

export function decodeUint32(value: bigint): number {
  if (value > 0xffffffffn) throw new ProtoError("uint32 value out of range");
  return Number(value);
}

export function encodeKey(fieldNumber: number, wireType: number): Uint8Array {
  if (!validFieldNumber(fieldNumber)) throw new ProtoError("invalid field number");
  if (![WIRE_VARINT, WIRE_FIXED64, WIRE_DELIMITED, WIRE_FIXED32].includes(wireType)) {
    throw new ProtoError("invalid wire type");
  }
  return encodeVarint(BigInt((fieldNumber << 3) | wireType));
}

export function varintField(fieldNumber: number, value: bigint): Uint8Array {
  return concatBytes(encodeKey(fieldNumber, WIRE_VARINT), encodeVarint(value));
}

export function int64Field(fieldNumber: number, value: bigint): Uint8Array {
  return varintField(fieldNumber, signedInt64Value(value));
}

export function int32Field(fieldNumber: number, value: number): Uint8Array {
  return varintField(fieldNumber, signedInt32Value(value));
}

export function uint32Field(fieldNumber: number, value: number): Uint8Array {
  if (value < 0 || value > 0xffffffff) throw new ProtoError("uint32 value out of range");
  return varintField(fieldNumber, BigInt(value));
}

export function boolField(fieldNumber: number, value: boolean): Uint8Array {
  return varintField(fieldNumber, value ? 1n : 0n);
}

export function delimitedField(fieldNumber: number, payload: Uint8Array): Uint8Array {
  return concatBytes(
    encodeKey(fieldNumber, WIRE_DELIMITED),
    encodeVarint(BigInt(payload.length)),
    payload,
  );
}

export function stringField(fieldNumber: number, value: string): Uint8Array {
  return delimitedField(fieldNumber, new TextEncoder().encode(value));
}

export function bytesField(fieldNumber: number, value: Uint8Array): Uint8Array {
  return delimitedField(fieldNumber, value);
}

export function readVarint(data: Uint8Array, offset: number): [bigint, number] {
  let value = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (offset >= data.length) throw new ProtoError("truncated varint");
    const byte = data[offset];
    offset += 1;
    if (i === 9 && (byte & 0xfe) !== 0) throw new ProtoError("malformed varint");
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return [value, offset];
    shift += 7n;
  }
  throw new ProtoError("malformed varint");
}

export function readKey(
  data: Uint8Array,
  offset: number,
): [fieldNumber: number, wireType: number, nextOffset: number] {
  const [key, next] = readVarint(data, offset);
  const fieldNumber = Number(key >> 3n);
  const wireType = Number(key & 0x07n);
  if (!validFieldNumber(fieldNumber)) throw new ProtoError("invalid field number");
  if (![WIRE_VARINT, WIRE_FIXED64, WIRE_DELIMITED, WIRE_FIXED32].includes(wireType)) {
    throw new ProtoError("invalid wire type");
  }
  return [fieldNumber, wireType, next];
}

export function readDelimited(
  data: Uint8Array,
  offset: number,
): [payload: Uint8Array, nextOffset: number] {
  const [length, afterLen] = readVarint(data, offset);
  const end = afterLen + Number(length);
  if (end > data.length) throw new ProtoError("truncated delimited field");
  return [data.slice(afterLen, end), end];
}

export function skipField(data: Uint8Array, offset: number, wireType: number): number {
  if (wireType === WIRE_VARINT) {
    const [, next] = readVarint(data, offset);
    return next;
  }
  if (wireType === WIRE_FIXED64) {
    const end = offset + 8;
    if (end > data.length) throw new ProtoError("truncated fixed64 field");
    return end;
  }
  if (wireType === WIRE_DELIMITED) {
    const [, next] = readDelimited(data, offset);
    return next;
  }
  if (wireType === WIRE_FIXED32) {
    const end = offset + 4;
    if (end > data.length) throw new ProtoError("truncated fixed32 field");
    return end;
  }
  throw new ProtoError("invalid wire type");
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
