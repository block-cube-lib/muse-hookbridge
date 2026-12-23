# muse-hookbridge

Deliver external events (webhooks, API calls) to a Muse side chat in near
real time, from a Cloudflare Worker, via the official Muse Gadget SDK
device protocol.

`muse-hookbridge` is an independent, clean-room implementation based on the
protocol specification and Python reference implementation of the official
[Muse Gadget SDK](https://github.com/facebookincubator/muse-gadget-sdk)
(Apache-2.0). It does not contain code from any other third-party bridge.

## Status

Under development. The full delivery path is implemented and unit-tested
against mocks (hook endpoint → bundling → credential refresh → VM lease →
Noise link session → chat), but it has **not yet been verified end to end
against a real pairing, a real Worker deployment, or a real destination
chat**. See [docs/DESIGN.md](docs/DESIGN.md) for the design and the
implementation plan.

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

Delivery is attempted once, synchronously. If the outcome is unknown, it is
recorded as `unknown` and **not** retried, so a delivery never duplicates.
Pair this bridge with a low-frequency polling fallback if you need
loss-recovery.

## Configuration

Copy the examples and fill in your own values. Nothing secret or personal
belongs in this repository.

| Item | Where | Example |
|---|---|---|
| Routing table (source → session_id) | Worker variable / KV, JSON | `config/routes.example.json` |
| Gadget credentials | Worker Secrets | see below |
| Hook auth token | Worker Secret `HOOK_TOKEN` | — |
| Credential encryption key | Worker Secret `CREDENTIAL_ENCRYPTION_KEY` (64 hex chars) | — |
| Preferred VM id (optional) | Worker variable `MUSE_PREFERRED_VM_ID` | pairing record's `preferred_vm_id`, when it names one |
| Noise host (optional) | Worker variable `MUSE_NOISE_HOST` | pairing record's `noise_host`; allowlist-checked (see below) |

Required Worker Secrets:

- `MUSE_NODE_ID`
- `MUSE_SDK_TOKEN` (`mgst_…`)
- `MUSE_REFRESH_TOKEN`
- `HOOK_TOKEN`
- `CREDENTIAL_ENCRYPTION_KEY`

The two optional variables are only needed when the pairing record
(`pairing.json`) carries `preferred_vm_id` / `noise_host`. The Noise host
is checked against the same allowlist the official SDK uses
(`server_hosts.py`): only the canonical ingress
(`hatch.metaaivm.com`) is dialled, and any other configured value falls
back to that default instead of failing delivery — so the VM auth token
is never sent to an arbitrary host.

See `wrangler.toml.example` for the Worker/KV bindings template.

## Setup (operator steps)

1. Issue a Gadget SDK token at gadgets.muse.ai.
2. Pair a gadget dedicated to this Worker using the official SDK pairing
   flow, and approve it in the Muse app. **Do not share this pairing with
   any other gadget** — the refresh token rotates on every use, so sharing
   invalidates the other copy.
3. Put the three credential values into the Worker Secrets above
   (never paste them into chat or commit them). If the pairing record
   also names `preferred_vm_id` / `noise_host`, copy those into the
   optional `MUSE_PREFERRED_VM_ID` / `MUSE_NOISE_HOST` variables.
4. Deploy with `wrangler deploy` (or your usual Cloudflare flow).

A verified, step-by-step pairing guide will be added once the pairing
route has been validated end to end.

## License

Apache-2.0. See [LICENSE](LICENSE).
