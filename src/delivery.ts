// Delivery target abstraction.
//
// The hook pipeline (endpoint, routing, bundling) never talks to the
// Gadget link protocol directly: it hands one bundled message to a
// Deliverer. The real Deliverer (backed by the step-3 LinkSession) is
// wired in at integration time; tests substitute a recording mock.
//
// Delivery semantics (docs/DESIGN.md): a delivery is attempted exactly
// once and never retried. The outcome is one of:
// - "delivered": the target accepted the message.
// - "failed":    the target definitively refused it (nothing was sent).
// - "unknown":   the attempt's result could not be determined (e.g. the
//                deliverer threw mid-flight). Recorded, never resent —
//                loss recovery is the caller's polling fallback.

export type DeliveryOutcome = "delivered" | "failed" | "unknown";

export interface DeliveryResult {
  outcome: DeliveryOutcome;
  detail?: string;
}

export interface Deliverer {
  deliver(sessionId: string, text: string): Promise<DeliveryResult>;
}

/** Placeholder used until the real link-backed deliverer is wired in. */
export class NotConfiguredDeliverer implements Deliverer {
  async deliver(): Promise<DeliveryResult> {
    return { outcome: "failed", detail: "real delivery is not wired in yet" };
  }
}

export interface DeliveryRecord {
  source: string;
  sessionId: string;
  /** Number of hook events coalesced into this delivery. */
  count: number;
  outcome: DeliveryOutcome;
  detail?: string;
  /** ISO 8601 time the delivery was attempted. */
  at: string;
}

export interface DeliveryLog {
  record(entry: DeliveryRecord): Promise<void>;
}

/** KV-backed delivery log: one key per attempt, kept for later audit. */
export class KvDeliveryLog implements DeliveryLog {
  constructor(
    private kv: { put(key: string, value: string): Promise<void> },
    private newId: () => string = () => crypto.randomUUID(),
  ) {}

  async record(entry: DeliveryRecord): Promise<void> {
    const key = `delivery/${entry.at}/${this.newId()}`;
    await this.kv.put(key, JSON.stringify(entry));
  }
}

/** In-memory delivery log, for tests and local development. */
export class InMemoryDeliveryLog implements DeliveryLog {
  readonly entries: DeliveryRecord[] = [];

  async record(entry: DeliveryRecord): Promise<void> {
    this.entries.push(entry);
  }
}
