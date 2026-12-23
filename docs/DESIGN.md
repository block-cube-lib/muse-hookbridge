# muse-hookbridge — Design

## Purpose

External events (e.g. a "request audio" action in a web app, a GitHub
webhook) should reach a specific Muse side chat immediately, instead of
being discovered by a polling hook minutes later. This bridge performs
that delivery from a Cloudflare Worker over the Muse Gadget SDK device
protocol.

The gain is latency. Token savings are negligible by design: the polling
fallback it replaces only wakes an agent when there is new work.

## Non-goals

- No general provider framework, settings UI, or MCP control surface.
- No password-relaying browser auth flow. If obtaining a pairing ever
  requires reimplementing a private authentication API, the project stops
  and polling stays in place.
- No at-least-once delivery. Delivery is single-attempt; unknown outcomes
  are recorded, never retried. Loss recovery is the caller's polling
  fallback, kept running until the event path is proven.

## Architecture

```
source ──POST──▶ Worker hook endpoint ──▶ routing table (config)
                                              │ source → session_id
                                              ▼
                                     bundling window (per source)
                                              │
                                              ▼
                        credential client ── refresh token (rotating,
                        │                    encrypted KV store)
                        ├─ GET /fetch_vms (VM lease)
                        ▼
                 protocol client ── wss Noise_XX_25519_AESGCM_SHA256
                                     link.register → /chat/subscribe
                                     → POST /chat/stream
                                              │
                                              ▼
                                     Muse side chat (destination)
```

### Credentials

The Worker holds exactly three gadget credentials: `nodeId`, `sdkToken`
(`mgst_…`), and `refreshToken` — the same forms as the official Linux SDK
(verified against the SDK source during the 2026-12 spike).

- Initial values: Worker Secrets.
- After each refresh the token pair rotates; the new pair is stored in KV
  encrypted with AES-GCM (key = `CREDENTIAL_ENCRYPTION_KEY` Secret).
  After the first rotation the KV copy is canonical — losing it means
  re-pairing. Store reliability is therefore a design priority.
- One pairing belongs to this Worker alone.

### Routing

A configuration-supplied table maps `source` → destination `session_id`.
One Worker and one pairing can serve many sources because the delivery
protocol names the destination per message. Real session IDs live only in
operator configuration, never in this repository.

### Bundling

Events from the same source inside a short window (e.g. 10 s) are
coalesced into one delivery. A burst of N events costs one chat message;
the receiving chat is expected to drain all pending work for that source
when woken, and repeat until empty — so nothing is lost if more events
arrive during processing.

### Hook endpoints

- Generic: `POST /v1/hooks/custom` — Bearer auth (timing-safe compare),
  JSON body `{source, event, message}`, 32 KiB cap, `Idempotency-Key`
  deduplication (KV, 7 days), per-source rate limit with `429 +
  Retry-After` on excess.
- Source-specific forwarders (e.g. a relay Worker that already verifies a
  GitHub webhook signature) POST to the same internal delivery path.

### Delivery semantics

Synchronous single attempt: success → `202` + receipt; failure → `502`;
unknown outcome → recorded as `unknown`, no resend. Server-side rate
limits (HTTP 429) are unpublished; the bridge stays conservative
(bundling + modest send spacing) and honours `Retry-After` by recording
only.

## Implementation order

1. Repository scaffold, license, config externalisation (this document).
2. Credential client: refresh, `fetch_vms`, encrypted KV store — testable
   against mocks with no real credentials.
3. Protocol port: Noise framing + link client in TypeScript (WebCrypto:
   X25519 / AES-GCM / SHA-256), verified against the official SDK test
   vectors. Includes confirming X25519 is available in Workers WebCrypto.
4. Hook endpoints, routing, bundling — against a mock delivery target.
5. Operator pairing + Secrets, refresh smoke test.
6. End-to-end test notification to a real destination chat.
7. Connect the first real source; keep the polling hook as fallback.
8. Later sources; publish the repository.
