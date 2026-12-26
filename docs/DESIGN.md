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

The hook endpoint answers `202` + receipt on acceptance; the delivery
itself happens when the bundle window closes and its outcome is written
to the delivery log. Each bundle gets exactly one delivery attempt:

- `delivered` — only when `POST /chat/stream` answers 2xx.
- `failed` — settled before the message could have been sent (refresh or
  `fetch_vms` refusal, no VM lease, refused WebSocket upgrade, failed
  handshake/registration, `/chat/subscribe` 404 or other error), or the
  chat stream answered non-2xx (the server responded, so it definitively
  did not accept the message).
- `unknown` — the send itself threw (disconnect, timeout): the message
  may or may not have arrived. Recorded, never resent.

Detail strings in the log carry stage names and HTTP statuses only, never
token values. Server-side rate limits (HTTP 429) are unpublished; the
bridge stays conservative (bundling + modest send spacing) and records a
429 as `failed` without resending.

Deliveries are serialised within an isolate: the refresh token rotates
on every use, so concurrent bundle flushes (e.g. two sources at once)
must not refresh simultaneously or one of them strands the pairing. The
session phase (connect → register → subscribe → send) is time-bounded so
a stalled handshake cannot jam that queue; a timeout before the send step
is `failed`, during the send it is `unknown`.

All of a delivery's time bounds are sized against the platform's
waitUntil limit (~30s of wall time per invocation): the bundle window
(10s by default) plus the credential phase (~2.5s measured, each fetch
capped at 5s) plus the session phase (capped at 20s), with the per-wait
timeouts inside the session (15s per request, 10s for registration)
below the session cap — so a stall at any single stage settles through
the bridge's own timeout and is written to the delivery log before the
platform cancels the invocation. As a backstop, each flush writes a
"started" record to the delivery log before the attempt runs and
updates it with the final outcome; a record left at "started" (outcome
`unknown`) is the trace of an invocation that was cut off mid-delivery.

The Noise host comes from the optional `MUSE_NOISE_HOST` variable
(pairing record's `noise_host`), defaulting to `hatch.metaaivm.com`. It
is checked against the official SDK's allowlist (`server_hosts.py`,
which lists exactly that host): a configured value outside the list
falls back to the default rather than failing delivery, mirroring the
reference implementation. The VM auth token is therefore only ever sent
to the canonical ingress. Likewise the optional `MUSE_PREFERRED_VM_ID`
(pairing record's `preferred_vm_id`) is preferred over the account's
default VM when it matches a lease.

## Implementation order

1. ✅ Repository scaffold, license, config externalisation (this document).
2. ✅ Credential client: refresh, `fetch_vms`, encrypted KV store — testable
   against mocks with no real credentials.
3. ✅ Protocol port: Noise framing + link client in TypeScript (WebCrypto:
   X25519 / AES-GCM / SHA-256), verified against the official SDK test
   vectors.
4. ✅ Hook endpoints, routing, bundling — against a mock delivery target.
5. ✅ Operator pairing + Secrets, refresh smoke test (real pairing,
   rotated pair stored encrypted in KV and read back).
6. ✅ Real delivery wiring (credential store → refresh → `fetch_vms` →
   link session → subscribe → chat stream, plus the Workers outbound
   WebSocket client), verified end to end against a real deployment and
   a real destination chat.
7. ✅ First real source connected in production; the polling fallback
   was retired after the event path was proven with real requests.
8. ✅ Repository published. Later sources connect through the same
   routing table.
