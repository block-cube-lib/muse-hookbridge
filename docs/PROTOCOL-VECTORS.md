# Protocol verification

The TypeScript protocol port in `src/protocol/` is verified byte-for-byte
against the official Muse Gadget SDK (Apache-2.0) Python reference
implementation (`linux/src/musegadget/noise/` and `link_client.py`).

## How the golden vectors were made

`tools/gen_noise_golden.py` runs the reference implementation itself —
with fixed X25519 keys injected for the handshake — and writes
`test/vectors/noise-golden-v1.json`. `test/protocol.test.ts` replays
every entry against the port:

- protobuf primitives (varint, int32/int64/uint32/string/bytes fields)
- Noise transport framing, including a 2-chunk 76,800-byte payload and
  the empty-payload case
- service envelopes (headers, application request/response, body chunk,
  reset, service frames, service request/response)
- `CipherState` known answers (key `00..1f`, two encryptions, nonce
  sequence included) in both directions
- a full Noise XX handshake with fixed keys: msg1/msg2/msg3 bytes,
  handshake hashes, the responder static key seen by the initiator, and
  the split-cipher transport frames for a `POST /chat/stream` request
  (the framing chunk id, random in production, was fixed for the run)
- the responder side decrypting the reference's transport frames

`test/vectors/vm-select-v1.json` is the SDK's own official vector file
(`protocols/test-vectors/vm-select-v1.json`, copied verbatim), replayed
against `selectVm` / `vmSessionId` in `test/vm-select.test.ts`. One
representation difference: the vector writes "no id" as `null`, where
the reference function returns `""`; the test maps between the two.

`test/link.test.ts` mirrors the reference test-suite's FakeVm
(Noise responder + control stream): link.register params, the control
stream living on the Gadget service (6) while chat goes on the daemon
service (0), `send_chat` body shape, `/chat/subscribe` 404 handling,
link.invoke dispatch, and link.unpaired ending the session.

Regenerate the golden file with:

```sh
python3 -m venv /tmp/sdkvenv && /tmp/sdkvenv/bin/pip install cryptography
MUSE_GADGET_SDK=/path/to/muse-gadget-sdk /tmp/sdkvenv/bin/python \
  tools/gen_noise_golden.py > test/vectors/noise-golden-v1.json
```

## Scope notes

- The SDK's `protocols/test-vectors/mg-*.json` files cover the separate
  BLE mgcommands protocol, not the Noise/link protocol — out of scope
  here. `reply-text-v1.json` covers chat-UI reply rendering, also out
  of scope.
- The link port covers the delivery path (handshake, control stream,
  register, buffered requests, subscribe check). The reference's
  voice/TTS streaming, device-guide and command-executor machinery are
  not ported; link.invoke is answered through an injected handler.
- WebCrypto notes: a raw X25519 private key cannot be imported as
  `raw`; `x25519KeyPairFromBytes` goes through JWK. The type
  definitions in `@cloudflare/workers-types` lag the X25519 surface, so
  a few calls in `src/protocol/noise.ts` cast through `any` — the calls
  themselves are standard.

## X25519 in Workers WebCrypto

- Node (v24.22.1, local): `generateKey` / JWK import / `deriveBits` for
  X25519 all work — the whole test suite runs on it.
- workerd (local `wrangler dev`, 2026-12-23): a scratch Worker using
  this port returned `{"generateKey":true,"deriveBits":true,
  "cipherMatchesGolden":true}` — X25519 works and the ported
  CipherState reproduces the reference known answer in the Workers
  runtime.
- Not yet verified on a deployed production Worker; that check belongs
  to the deployment steps (plan steps 5–6).
