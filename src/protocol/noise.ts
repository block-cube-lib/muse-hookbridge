// Noise XX handshake (Noise_XX_25519_AESGCM_SHA256) on WebCrypto,
// ported from the official Muse Gadget SDK (Apache-2.0) Linux reference
// implementation (linux/src/musegadget/noise/noise_xx.py).
//
// WebCrypto operations are asynchronous, so — unlike the reference —
// every state operation returns a Promise. The wire behaviour, hash /
// key schedule, nonce construction, low-order point rejection and the
// poison-on-failure semantics are identical.

import { concatBytes } from "./proto";

export const PROTOCOL_NAME = new TextEncoder().encode("Noise_XX_25519_AESGCM_SHA256");
export const DH_KEY_LEN = 32;
export const AEAD_TAG_LEN = 16;
export const MIN_MSG2_LEN = DH_KEY_LEN + (DH_KEY_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN;
export const MIN_MSG3_LEN = DH_KEY_LEN + AEAD_TAG_LEN + AEAD_TAG_LEN;
const MAX_SAFE_NONCE = (1n << 53n) - 1n;

const ALL_ZEROS_32 = new Uint8Array(32);

const X25519_LOW_ORDER_POINTS: Uint8Array[] = [
  new Uint8Array(32),
  new Uint8Array([1, ...new Array(31).fill(0)]),
  hexToBytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098d" + "eb9c32b1fd866205165f49b800"),
  hexToBytes("5f9c95bca3508c24b1d0b1559c83ef5b04445c" + "c4581c8e86d8224eddd09f1157"),
  hexToBytes("ec" + "ff".repeat(30) + "7f"),
  hexToBytes("ed" + "ff".repeat(30) + "7f"),
  hexToBytes("ee" + "ff".repeat(30) + "7f"),
];

export class NoiseProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NoiseProtocolError";
  }
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data as BufferSource));
}

async function hkdf(
  chainingKey: Uint8Array,
  inputKeyMaterial: Uint8Array,
  numOutputs: 2 | 3,
): Promise<Uint8Array[]> {
  const tempKey = await hmacSha256(chainingKey, inputKeyMaterial);
  const output1 = await hmacSha256(tempKey, new Uint8Array([0x01]));
  const output2 = await hmacSha256(tempKey, concatBytes(output1, new Uint8Array([0x02])));
  if (numOutputs === 2) return [output1, output2];
  const output3 = await hmacSha256(tempKey, concatBytes(output2, new Uint8Array([0x03])));
  return [output1, output2, output3];
}

export function buildNonceIv(nonce: bigint): Uint8Array {
  if (nonce < 0n || nonce > 0xffffffffffffffffn) {
    throw new NoiseProtocolError("nonce outside uint64 range");
  }
  const iv = new Uint8Array(12);
  let v = nonce;
  for (let i = 11; i >= 4; i--) {
    iv[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return iv;
}

// -- X25519 -----------------------------------------------------------------

export interface X25519KeyPair {
  privateKey: CryptoKey;
  publicKeyBytes: Uint8Array;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function generateX25519KeyPair(): Promise<X25519KeyPair> {
  const pair = (await (crypto.subtle as any).generateKey({ name: "X25519" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKeyBytes = new Uint8Array(await (crypto.subtle as any).exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicKeyBytes };
}

/**
 * Build a key pair from raw private/public bytes (the form test vectors
 * and the reference implementation's fixed keys take). WebCrypto cannot
 * import a raw X25519 private key, so this goes through JWK.
 */
export async function x25519KeyPairFromBytes(
  privateKeyBytes: Uint8Array,
  publicKeyBytes: Uint8Array,
): Promise<X25519KeyPair> {
  if (privateKeyBytes.length !== DH_KEY_LEN || publicKeyBytes.length !== DH_KEY_LEN) {
    throw new NoiseProtocolError("x25519: invalid key length");
  }
  // The Workers type definitions lag the X25519 WebCrypto surface; the
  // call itself is the standard JWK import.
  const privateKey = (await (crypto.subtle as any).importKey(
    "jwk",
    { kty: "OKP", crv: "X25519", d: b64url(privateKeyBytes), x: b64url(publicKeyBytes) },
    { name: "X25519" },
    false,
    ["deriveBits"],
  )) as CryptoKey;
  return { privateKey, publicKeyBytes: new Uint8Array(publicKeyBytes) };
}

export async function x25519Dh(
  privateKey: CryptoKey,
  publicKeyBytes: Uint8Array,
): Promise<Uint8Array> {
  if (publicKeyBytes.length !== DH_KEY_LEN) {
    throw new NoiseProtocolError("x25519: invalid public key length");
  }
  for (const lowOrder of X25519_LOW_ORDER_POINTS) {
    if (bytesEqual(publicKeyBytes, lowOrder)) {
      throw new NoiseProtocolError("x25519: rejected low-order public key");
    }
  }
  const publicKey = await crypto.subtle.importKey(
    "raw",
    publicKeyBytes as BufferSource,
    { name: "X25519" },
    false,
    [],
  );
  let shared: Uint8Array;
  try {
    shared = new Uint8Array(
      await (crypto.subtle as any).deriveBits(
        { name: "X25519", public: publicKey },
        privateKey,
        256,
      ),
    );
  } catch {
    throw new NoiseProtocolError("x25519: DH failed");
  }
  if (bytesEqual(shared, ALL_ZEROS_32)) {
    throw new NoiseProtocolError("x25519: DH produced all-zeros output");
  }
  return shared;
}

// -- CipherState --------------------------------------------------------------

export class CipherState {
  private key: CryptoKey | null = null;
  private keyed = false;
  private nonce = 0n;
  private poisoned = false;

  private assertAlive(): void {
    if (this.poisoned) throw new NoiseProtocolError("CipherState: poisoned after prior failure");
  }

  async initializeKey(key: Uint8Array): Promise<void> {
    this.assertAlive();
    if (key.length !== 32) throw new NoiseProtocolError("CipherState: AES-GCM key must be 32 bytes");
    this.key = await crypto.subtle.importKey("raw", key as BufferSource, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
    this.keyed = true;
    this.nonce = 0n;
  }

  hasKey(): boolean {
    return this.keyed;
  }

  private nextNonce(): bigint {
    if (this.nonce >= MAX_SAFE_NONCE) {
      this.poisoned = true;
      throw new NoiseProtocolError("CipherState: nonce exhausted");
    }
    const current = this.nonce;
    this.nonce += 1n;
    return current;
  }

  async encryptWithAd(ad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    this.assertAlive();
    if (!this.keyed) return plaintext;
    const nonce = this.nextNonce();
    try {
      const out = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: buildNonceIv(nonce) as BufferSource, additionalData: ad as BufferSource },
        this.key!,
        plaintext as BufferSource,
      );
      return new Uint8Array(out);
    } catch (err) {
      this.poisoned = true;
      throw err;
    }
  }

  async decryptWithAd(ad: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
    this.assertAlive();
    if (!this.keyed) return ciphertext;
    const nonce = this.nextNonce();
    try {
      const out = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: buildNonceIv(nonce) as BufferSource, additionalData: ad as BufferSource },
        this.key!,
        ciphertext as BufferSource,
      );
      return new Uint8Array(out);
    } catch {
      this.poisoned = true;
      throw new NoiseProtocolError("CipherState: decrypt failed");
    }
  }
}

// -- SymmetricState -----------------------------------------------------------

class SymmetricState {
  private ck: Uint8Array = new Uint8Array(32);
  private h: Uint8Array = new Uint8Array(32);
  private cipher = new CipherState();

  async initialize(): Promise<void> {
    const padded = new Uint8Array(32);
    padded.set(PROTOCOL_NAME);
    this.h = padded;
    this.ck = new Uint8Array(padded);
    await this.mixHash(new Uint8Array(0));
  }

  async mixHash(data: Uint8Array): Promise<void> {
    this.h = await sha256(concatBytes(this.h, data));
  }

  async mixKey(inputKeyMaterial: Uint8Array): Promise<void> {
    const [ck, tempK] = await hkdf(this.ck, inputKeyMaterial, 2);
    this.ck = ck;
    this.cipher = new CipherState();
    await this.cipher.initializeKey(tempK);
  }

  async encryptAndHash(plaintext: Uint8Array): Promise<Uint8Array> {
    const ciphertext = await this.cipher.encryptWithAd(this.h, plaintext);
    await this.mixHash(ciphertext);
    return ciphertext;
  }

  async decryptAndHash(ciphertext: Uint8Array): Promise<Uint8Array> {
    const plaintext = await this.cipher.decryptWithAd(this.h, ciphertext);
    await this.mixHash(ciphertext);
    return plaintext;
  }

  async split(): Promise<[CipherState, CipherState]> {
    const [tempK1, tempK2] = await hkdf(this.ck, new Uint8Array(0), 2);
    this.ck = new Uint8Array(32);
    this.h = new Uint8Array(32);
    const c1 = new CipherState();
    await c1.initializeKey(tempK1);
    const c2 = new CipherState();
    await c2.initializeKey(tempK2);
    return [c1, c2];
  }

  handshakeHash(): Uint8Array {
    return new Uint8Array(this.h);
  }
}

// -- Handshake state machines ---------------------------------------------------

enum Phase {
  CREATED = 0,
  INITIALIZED = 1,
  MSG1_SENT = 2,
  MSG2_READ = 3,
  MSG3_SENT = 4,
  SPLIT = 5,
  DEAD = 6,
}

function requirePhase(actual: Phase, expected: Phase, method: string): void {
  if (actual === Phase.DEAD) throw new NoiseProtocolError(`NoiseXX: ${method} called on dead handshake`);
  if (actual !== expected) {
    throw new NoiseProtocolError(
      `NoiseXX: ${method} called in wrong phase (expected ${expected}, got ${actual})`,
    );
  }
}

export interface NoiseXXOptions {
  /** Test hook: key-pair source. Defaults to fresh WebCrypto keys. */
  generateKeyPair?: () => Promise<X25519KeyPair>;
}

export class NoiseXXInitiator {
  private ss = new SymmetricState();
  private e: X25519KeyPair | null = null;
  private s: X25519KeyPair | null = null;
  private re: Uint8Array | null = null;
  private rs: Uint8Array | null = null;
  private phase = Phase.CREATED;
  private generateKeyPair: () => Promise<X25519KeyPair>;

  constructor(opts: NoiseXXOptions = {}) {
    this.generateKeyPair = opts.generateKeyPair ?? generateX25519KeyPair;
  }

  async initialize(): Promise<void> {
    requirePhase(this.phase, Phase.CREATED, "initialize");
    await this.ss.initialize();
    this.phase = Phase.INITIALIZED;
  }

  async writeMessage1(): Promise<Uint8Array> {
    requirePhase(this.phase, Phase.INITIALIZED, "write_message1");
    try {
      this.e = await this.generateKeyPair();
      await this.ss.mixHash(this.e.publicKeyBytes);
      await this.ss.encryptAndHash(new Uint8Array(0));
      this.phase = Phase.MSG1_SENT;
      return this.e.publicKeyBytes;
    } catch (err) {
      this.phase = Phase.DEAD;
      throw err;
    }
  }

  async readMessage2(msg: Uint8Array): Promise<Uint8Array> {
    requirePhase(this.phase, Phase.MSG1_SENT, "read_message2");
    if (msg.length < MIN_MSG2_LEN) {
      this.phase = Phase.DEAD;
      throw new NoiseProtocolError(`NoiseXX: message 2 too short (${msg.length} < ${MIN_MSG2_LEN})`);
    }
    try {
      let offset = 0;
      this.re = msg.slice(offset, offset + DH_KEY_LEN);
      await this.ss.mixHash(this.re);
      offset += DH_KEY_LEN;

      if (!this.e) throw new NoiseProtocolError("NoiseXX: missing initiator ephemeral key");
      const ee = await x25519Dh(this.e.privateKey, this.re);
      await this.ss.mixKey(ee);

      this.rs = await this.ss.decryptAndHash(msg.slice(offset, offset + DH_KEY_LEN + AEAD_TAG_LEN));
      offset += DH_KEY_LEN + AEAD_TAG_LEN;

      const es = await x25519Dh(this.e.privateKey, this.rs);
      await this.ss.mixKey(es);

      const payload = await this.ss.decryptAndHash(msg.slice(offset));
      this.phase = Phase.MSG2_READ;
      return payload;
    } catch (err) {
      this.phase = Phase.DEAD;
      throw err;
    }
  }

  async writeMessage3(): Promise<Uint8Array> {
    requirePhase(this.phase, Phase.MSG2_READ, "write_message3");
    try {
      this.s = await this.generateKeyPair();
      const encS = await this.ss.encryptAndHash(this.s.publicKeyBytes);

      if (!this.re) throw new NoiseProtocolError("NoiseXX: missing responder ephemeral key");
      const se = await x25519Dh(this.s.privateKey, this.re);
      await this.ss.mixKey(se);

      const encPayload = await this.ss.encryptAndHash(new Uint8Array(0));
      this.phase = Phase.MSG3_SENT;
      return concatBytes(encS, encPayload);
    } catch (err) {
      this.phase = Phase.DEAD;
      throw err;
    }
  }

  async split(): Promise<[CipherState, CipherState]> {
    requirePhase(this.phase, Phase.MSG3_SENT, "split");
    this.phase = Phase.SPLIT;
    const result = await this.ss.split();
    this.e = this.s = null;
    this.re = this.rs = null;
    return result;
  }

  destroy(): void {
    this.e = this.s = null;
    this.re = this.rs = null;
    this.phase = Phase.DEAD;
  }

  remoteStaticPublicKey(): Uint8Array | null {
    return this.rs === null ? null : new Uint8Array(this.rs);
  }

  handshakeHash(): Uint8Array {
    return this.ss.handshakeHash();
  }
}

/** Test responder for protocol verification (mirrors the reference). */
export class NoiseXXResponder {
  private ss = new SymmetricState();
  private e: X25519KeyPair | null = null;
  private s: X25519KeyPair | null = null;
  private re: Uint8Array | null = null;
  private phase = Phase.CREATED;
  private generateKeyPair: () => Promise<X25519KeyPair>;

  constructor(
    private payload: Uint8Array = new Uint8Array(0),
    opts: NoiseXXOptions = {},
  ) {
    this.generateKeyPair = opts.generateKeyPair ?? generateX25519KeyPair;
  }

  async initialize(): Promise<void> {
    requirePhase(this.phase, Phase.CREATED, "initialize");
    await this.ss.initialize();
    this.phase = Phase.INITIALIZED;
  }

  async readMessage1AndWriteMessage2(msg1: Uint8Array): Promise<Uint8Array> {
    requirePhase(this.phase, Phase.INITIALIZED, "read_message1_and_write_message2");
    if (msg1.length < DH_KEY_LEN) {
      this.phase = Phase.DEAD;
      throw new NoiseProtocolError(`NoiseXX: message 1 too short (${msg1.length} < ${DH_KEY_LEN})`);
    }
    try {
      this.re = msg1.slice(0, DH_KEY_LEN);
      await this.ss.mixHash(this.re);
      await this.ss.decryptAndHash(msg1.slice(DH_KEY_LEN));

      this.e = await this.generateKeyPair();
      await this.ss.mixHash(this.e.publicKeyBytes);

      const ee = await x25519Dh(this.e.privateKey, this.re);
      await this.ss.mixKey(ee);

      this.s = await this.generateKeyPair();
      const encS = await this.ss.encryptAndHash(this.s.publicKeyBytes);

      const es = await x25519Dh(this.s.privateKey, this.re);
      await this.ss.mixKey(es);

      const encPayload = await this.ss.encryptAndHash(this.payload);
      this.phase = Phase.MSG2_READ;
      return concatBytes(this.e.publicKeyBytes, encS, encPayload);
    } catch (err) {
      this.phase = Phase.DEAD;
      throw err;
    }
  }

  async readMessage3(msg3: Uint8Array): Promise<void> {
    requirePhase(this.phase, Phase.MSG2_READ, "read_message3");
    if (msg3.length < MIN_MSG3_LEN) {
      this.phase = Phase.DEAD;
      throw new NoiseProtocolError(`NoiseXX: message 3 too short (${msg3.length} < ${MIN_MSG3_LEN})`);
    }
    try {
      let offset = 0;
      const rs = await this.ss.decryptAndHash(msg3.slice(offset, offset + DH_KEY_LEN + AEAD_TAG_LEN));
      offset += DH_KEY_LEN + AEAD_TAG_LEN;

      if (!this.e) throw new NoiseProtocolError("NoiseXX: missing responder ephemeral key");
      const se = await x25519Dh(this.e.privateKey, rs);
      await this.ss.mixKey(se);

      await this.ss.decryptAndHash(msg3.slice(offset));
      this.phase = Phase.MSG3_SENT;
    } catch (err) {
      this.phase = Phase.DEAD;
      throw err;
    }
  }

  /** The reference responder's split returns (recv, send) — i.e. swapped. */
  async split(): Promise<[CipherState, CipherState]> {
    requirePhase(this.phase, Phase.MSG3_SENT, "split");
    this.phase = Phase.SPLIT;
    const [c1, c2] = await this.ss.split();
    this.e = this.s = null;
    this.re = null;
    return [c2, c1];
  }

  handshakeHash(): Uint8Array {
    return this.ss.handshakeHash();
  }
}
