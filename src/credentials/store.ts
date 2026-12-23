// Encrypted credential store on KV.
//
// The refresh token rotates on every use, so the rotated pair returned by
// the refresh endpoint must be persisted reliably: after the first
// rotation this store is the canonical copy, and losing it means the
// pairing is gone and the gadget must be paired again.
//
// Values are encrypted with AES-GCM. The key comes from the
// CREDENTIAL_ENCRYPTION_KEY secret (64 hex chars = 32 bytes).

export interface KvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  updatedAt: string; // ISO 8601
}

const STORE_KEY = "credentials/v1";

function bytesToB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64ToBytes(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function parseEncryptionKey(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error("CREDENTIAL_ENCRYPTION_KEY must be 64 hex characters");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function importKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", keyBytes as BufferSource, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

interface StoredRecord {
  v: 1;
  iv: string;
  data: string;
}

export class CredentialStore {
  constructor(
    private kv: KvLike,
    private keyBytes: Uint8Array,
  ) {}

  async save(pair: TokenPair): Promise<void> {
    const key = await importKey(this.keyBytes);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = new TextEncoder().encode(JSON.stringify(pair));
    const cipher = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource },
      key,
      plain as BufferSource,
    );
    const record: StoredRecord = {
      v: 1,
      iv: bytesToB64(iv),
      data: bytesToB64(new Uint8Array(cipher)),
    };
    await this.kv.put(STORE_KEY, JSON.stringify(record));
  }

  async load(): Promise<TokenPair | null> {
    const raw = await this.kv.get(STORE_KEY);
    if (!raw) return null;
    const record = JSON.parse(raw) as StoredRecord;
    if (record.v !== 1) throw new Error(`unknown credential record version: ${record.v}`);
    const key = await importKey(this.keyBytes);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(record.iv) as BufferSource },
      key,
      b64ToBytes(record.data) as BufferSource,
    );
    const pair = JSON.parse(new TextDecoder().decode(plain)) as TokenPair;
    if (!pair.accessToken || !pair.refreshToken) {
      throw new Error("stored credential record is missing tokens");
    }
    return pair;
  }
}
