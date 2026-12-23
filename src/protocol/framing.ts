// Noise transport framing (chunking / reassembly), ported from the
// official Muse Gadget SDK (Apache-2.0) Linux reference implementation
// (linux/src/musegadget/noise/framing.py).

import {
  ProtoError,
  WIRE_DELIMITED,
  WIRE_VARINT,
  bytesField,
  concatBytes,
  decodeInt64,
  decodeUint32,
  int64Field,
  readDelimited,
  readKey,
  readVarint,
  skipField,
  uint32Field,
} from "./proto";

export const MAX_CHUNK_PAYLOAD = 65489;
export const MAX_PENDING_ASSEMBLIES = 16;
export const MAX_TOTAL_CHUNKS = 256;
export const MAX_ASSEMBLY_BYTES = 16 * 1024 * 1024;
export const ASSEMBLY_TTL_SECONDS = 60;

export interface NoiseTransportFrame {
  chunkId: bigint;
  chunkIndex: number;
  totalChunks: number;
  payload: Uint8Array;
}

export const emptyFrame = (): NoiseTransportFrame => ({
  chunkId: 0n,
  chunkIndex: 0,
  totalChunks: 1,
  payload: new Uint8Array(0),
});

function randomInt64(): bigint {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v >= 1n << 63n ? v - (1n << 64n) : v;
}

export function encodeNoiseFrame(frame: NoiseTransportFrame): Uint8Array {
  const parts: Uint8Array[] = [];
  if (frame.chunkId !== 0n) parts.push(int64Field(1, frame.chunkId));
  if (frame.chunkIndex !== 0) parts.push(uint32Field(2, frame.chunkIndex));
  if (frame.totalChunks !== 0) parts.push(uint32Field(3, frame.totalChunks));
  if (frame.payload.length > 0) parts.push(bytesField(4, frame.payload));
  return concatBytes(...parts);
}

export function decodeNoiseFrame(data: Uint8Array): NoiseTransportFrame {
  let chunkId = 0n;
  let chunkIndex = 0;
  let totalChunks = 1;
  let payload: Uint8Array = new Uint8Array(0);
  let offset = 0;
  while (offset < data.length) {
    const [fieldNumber, wireType, next] = readKey(data, offset);
    offset = next;
    if (fieldNumber === 1) {
      if (wireType !== WIRE_VARINT) throw new ProtoError("NoiseTransportFrame.chunk_id wrong wire type");
      const [raw, after] = readVarint(data, offset);
      chunkId = decodeInt64(raw);
      offset = after;
    } else if (fieldNumber === 2) {
      if (wireType !== WIRE_VARINT) throw new ProtoError("NoiseTransportFrame.chunk_index wrong wire type");
      const [raw, after] = readVarint(data, offset);
      chunkIndex = decodeUint32(raw);
      offset = after;
    } else if (fieldNumber === 3) {
      if (wireType !== WIRE_VARINT) throw new ProtoError("NoiseTransportFrame.total_chunks wrong wire type");
      const [raw, after] = readVarint(data, offset);
      totalChunks = decodeUint32(raw);
      offset = after;
    } else if (fieldNumber === 4) {
      if (wireType !== WIRE_DELIMITED) throw new ProtoError("NoiseTransportFrame.payload wrong wire type");
      const [raw, after] = readDelimited(data, offset);
      payload = raw;
      offset = after;
    } else {
      offset = skipField(data, offset, wireType);
    }
  }
  return { chunkId, chunkIndex, totalChunks, payload };
}

export function encodeNoiseFrames(data: Uint8Array, chunkId?: bigint): Uint8Array[] {
  const selectedChunkId = chunkId ?? randomInt64();
  const totalChunks = Math.max(1, Math.ceil(data.length / MAX_CHUNK_PAYLOAD));
  if (totalChunks > MAX_TOTAL_CHUNKS) {
    throw new Error(
      `payload too large for noise framing (${data.length} bytes, ${totalChunks} chunks > ${MAX_TOTAL_CHUNKS})`,
    );
  }
  if (data.length === 0) {
    return [
      encodeNoiseFrame({ chunkId: selectedChunkId, chunkIndex: 0, totalChunks: 1, payload: new Uint8Array(0) }),
    ];
  }
  const frames: Uint8Array[] = [];
  for (let index = 0; index < totalChunks; index++) {
    const start = index * MAX_CHUNK_PAYLOAD;
    frames.push(
      encodeNoiseFrame({
        chunkId: selectedChunkId,
        chunkIndex: index,
        totalChunks,
        payload: data.slice(start, start + MAX_CHUNK_PAYLOAD),
      }),
    );
  }
  return frames;
}

interface Assembly {
  chunks: Map<number, Uint8Array>;
  total: number;
  totalBytes: number;
  createdAt: number;
  lastUpdated: number;
}

export interface NoiseFrameDecoderOptions {
  /** Seconds clock, injectable for TTL tests. Defaults to Date.now()/1000. */
  now?: () => number;
}

export class NoiseFrameDecoder {
  private pending = new Map<bigint, Assembly>();
  private poisoned = false;
  private now: () => number;

  constructor(opts: NoiseFrameDecoderOptions = {}) {
    this.now = opts.now ?? (() => Date.now() / 1000);
  }

  /** Returns the reassembled payload, or null while chunks are missing. */
  decode(frameBytes: Uint8Array): Uint8Array | null {
    if (this.poisoned) throw new Error("NoiseFrameDecoder: poisoned after prior failure");
    try {
      const frame = decodeNoiseFrame(frameBytes);
      if (frame.totalChunks < 1 || frame.totalChunks > MAX_TOTAL_CHUNKS) {
        throw new Error(`invalid totalChunks: ${frame.totalChunks}`);
      }
      if (frame.chunkIndex < 0 || frame.chunkIndex >= frame.totalChunks) {
        throw new Error(`chunkIndex ${frame.chunkIndex} out of range [0, ${frame.totalChunks})`);
      }
      if (frame.payload.length > MAX_CHUNK_PAYLOAD) {
        throw new Error(`payload too large for noise frame (${frame.payload.length} bytes)`);
      }

      this.evictExpired();

      let assembly = this.pending.get(frame.chunkId);
      if (assembly === undefined) {
        if (this.pending.size >= MAX_PENDING_ASSEMBLIES) {
          throw new Error("too many pending noise frame assemblies");
        }
        const now = this.now();
        assembly = { chunks: new Map(), total: frame.totalChunks, totalBytes: 0, createdAt: now, lastUpdated: now };
        this.pending.set(frame.chunkId, assembly);
      }

      if (assembly.total !== frame.totalChunks) {
        this.pending.delete(frame.chunkId);
        throw new Error(
          `inconsistent totalChunks for chunkId: expected ${assembly.total}, got ${frame.totalChunks}`,
        );
      }
      if (assembly.chunks.has(frame.chunkIndex)) {
        this.pending.delete(frame.chunkId);
        throw new Error(`duplicate chunkIndex ${frame.chunkIndex}`);
      }

      assembly.lastUpdated = this.now();
      assembly.totalBytes += frame.payload.length;
      if (assembly.totalBytes > MAX_ASSEMBLY_BYTES) {
        this.pending.delete(frame.chunkId);
        throw new Error("assembly exceeded byte budget");
      }

      assembly.chunks.set(frame.chunkIndex, frame.payload);
      if (assembly.chunks.size < assembly.total) return null;

      this.pending.delete(frame.chunkId);
      if (assembly.total === 1) return assembly.chunks.get(0)!;
      const parts: Uint8Array[] = [];
      for (let i = 0; i < assembly.total; i++) parts.push(assembly.chunks.get(i)!);
      return concatBytes(...parts);
    } catch (err) {
      this.poisoned = true;
      throw err;
    }
  }

  private evictExpired(): void {
    const now = this.now();
    for (const [chunkId, assembly] of this.pending) {
      if (now - assembly.createdAt > ASSEMBLY_TTL_SECONDS) this.pending.delete(chunkId);
    }
  }
}
