# muse-hookbridge

Deliver external events (webhooks, API calls) to a Muse side chat in near
real time, from a Cloudflare Worker, via the official Muse Gadget SDK
device protocol.

`muse-hookbridge` is an independent, clean-room implementation based on the
protocol specification and Python reference implementation of the official
[Muse Gadget SDK](https://github.com/facebookincubator/muse-gadget-sdk)
(Apache-2.0). It does not contain code from any other third-party bridge.

## Status

Working end to end: the full delivery path (hook endpoint → bundling →
credential refresh → VM lease → Noise link session → destination chat) has
been verified against a real pairing, a real Worker deployment, and real
destination chats, and is in production use. See
[docs/DESIGN.md](docs/DESIGN.md) for the design, delivery semantics, and
the time-bound design.

## How it works

1. A source system POSTs an event to the Worker's hook endpoint
   (Bearer-authenticated, idempotency-key aware, rate limited).
2. The Worker routes the event by `source` through a routing table that the
   operator supplies as configuration — source → destination chat
   `session_id`. No destination IDs are baked into the code.
3. Events from the same source arriving inside a short bundling window are
   coalesced into a single delivery.
4. The Worker delivers the message to the destination Muse chat over the
   Gadget SDK device protocol (Noise XX handshake + link protocol),
   using a dedicated gadget pairing whose credentials live only in
   Worker Secrets / encrypted KV.

Delivery is attempted once. If the outcome is unknown, it is recorded as
`unknown` and **not** retried, so a delivery never duplicates. Pair this
bridge with a low-frequency polling fallback if you need loss-recovery.

## Prerequisites

- A Cloudflare account with Workers and KV.
- A Muse Gadget SDK token and a completed gadget pairing (see Setup
  step 1–2). The pairing must be **dedicated to this Worker**: the
  refresh token rotates on every use, so sharing a pairing with another
  gadget or SDK process invalidates the other copy.
- Node.js + [wrangler](https://developers.cloudflare.com/workers/wrangler/)
  for deployment.

## Configuration

Copy the examples and fill in your own values. Nothing secret or personal
belongs in this repository.

| Item | Where | Example |
|---|---|---|
| Routing table (source → session_id) | Worker variable `ROUTES_JSON` | `config/routes.example.json` |
| Gadget credentials | Worker Secrets | see below |
| Hook auth token | Worker Secret `HOOK_TOKEN` | — |
| Credential encryption key | Worker Secret `CREDENTIAL_ENCRYPTION_KEY` (64 hex chars) | — |
| Preferred VM id (optional) | Worker variable `MUSE_PREFERRED_VM_ID` | pairing record's `preferred_vm_id`, when it names one |
| Noise host (optional) | Worker variable `MUSE_NOISE_HOST` | pairing record's `noise_host`; allowlist-checked (see below) |

Required Worker Secrets:

- `MUSE_NODE_ID` — `node_id` from the pairing record (`pairing.json`)
- `MUSE_SDK_TOKEN` — the SDK token file's full contents (`mgst_…`)
- `MUSE_REFRESH_TOKEN` — `refresh_token` from the pairing record
- `HOOK_TOKEN` — a random token you generate; callers present it as
  `Authorization: Bearer <token>`
- `CREDENTIAL_ENCRYPTION_KEY` — 64 hex characters (32 bytes), e.g.
  `openssl rand -hex 32`

The two optional variables are only needed when the pairing record
(`pairing.json`) carries `preferred_vm_id` / `noise_host`. The Noise host
is checked against the same allowlist the official SDK uses
(`server_hosts.py`): only the canonical ingress
(`hatch.metaaivm.com`) is dialled, and any other configured value falls
back to that default instead of failing delivery — so the VM auth token
is never sent to an arbitrary host.

See `wrangler.toml.example` for the Worker/KV bindings template.

## Setup (operator steps)

1. **Get an SDK token.** Issue a Gadget SDK token at gadgets.muse.ai.
2. **Pair a dedicated gadget.** Run the official SDK pairing flow on a
   Linux machine with Bluetooth LE (the SDK is Linux-only), and approve
   the gadget in the Muse app (Settings > Devices > Developer mode →
   Allow community devices → Add Device). A community Android port of
   the gadget (e.g. Muse Gadget Everywhere) also works if it stores the
   pairing in the SDK's on-disk format. When pairing completes, **stop
   the gadget service/app first** — a running gadget keeps refreshing
   and rotating the token — then read the three values:
   `pairing.json` (`node_id`, `refresh_token`) and the `sdk_token` file.
   Never paste credential values into chat or commit them anywhere.
3. **Create the KV namespace** and copy the template:

   ```sh
   wrangler kv namespace create STORE
   cp wrangler.toml.example wrangler.toml   # fill in the KV id; gitignored
   ```

4. **Set the routing table.** Edit `ROUTES_JSON` in `wrangler.toml`
   (format: `config/routes.example.json`). Keys are source names you
   choose; `sessionId` is the destination Muse chat's session id;
   `bundleWindowMs` is the coalescing window (default 10000).
5. **Put the secrets** (values are read from stdin, never from the
   command line):

   ```sh
   wrangler secret put MUSE_NODE_ID
   wrangler secret put MUSE_SDK_TOKEN
   wrangler secret put MUSE_REFRESH_TOKEN
   wrangler secret put HOOK_TOKEN
   wrangler secret put CREDENTIAL_ENCRYPTION_KEY
   ```

   After the first successful refresh, the rotated credential pair is
   stored encrypted in KV and the KV copy becomes canonical; the Secret
   values are only the initial seed.
6. **Deploy:**

   ```sh
   wrangler deploy
   curl https://<your-worker-host>/health
   ```

7. **(Important) If another Worker will call this bridge, give it a
   custom domain.** A Worker fetching another Worker in the same
   `*.workers.dev` zone fails at the edge with 404 before reaching it.
   Attach a custom domain to muse-hookbridge (e.g.
   `hookbridge.example.com`) and have callers use that URL. Direct
   external callers can use the `workers.dev` URL as-is.

## Calling the hook endpoint

```sh
curl -X POST https://<your-worker-host>/v1/hooks/custom \
  -H "Authorization: Bearer $HOOK_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: <unique-per-event>" \
  -d '{"source":"my-source","event":"something.happened","message":"short summary"}'
```

- `202` + a receipt means the event was accepted. Delivery happens when
  the source's bundle window closes.
- Body limit 32 KiB; unknown `source` → `404`; rate limit (10 events
  per source per minute) → `429` with `Retry-After`.
- `Idempotency-Key` is optional but recommended: a repeat POST with the
  same key within 7 days returns the original receipt without
  re-delivering.
- Delivered message shape: a single event arrives as
  `{source, event, message}` JSON; a bundle of several arrives with a
  `count` and the full event list.

## Delivery log

Every flush writes one record per attempt to the `STORE` KV namespace
under `delivery/<timestamp>/<id>` (JSON). Fields include `source`,
`count`, `state` (`started` → `final`), and `outcome`:

- `delivered` — the chat stream answered 2xx.
- `failed` — settled before the message could have been sent (or the
  server definitively refused it).
- `unknown` — the send itself may or may not have arrived; never resent.
  A record stuck at `state: "started"` means the invocation was cut off
  mid-delivery.

Inspect with `wrangler kv key list --binding STORE --prefix delivery/`
and `wrangler kv key get`.

## Development

```sh
npm install
npm test        # unit tests incl. protocol golden vectors
npx tsc --noEmit
```

The protocol port is verified byte-for-byte against golden vectors
generated from the official SDK's Python reference implementation
(`tools/gen_noise_golden.py`, `docs/PROTOCOL-VECTORS.md`).

## License

Apache-2.0. See [LICENSE](LICENSE).
