// Delivery target abstraction.
//
// The hook pipeline (endpoint, routing, bundling) never talks to the
// Gadget link protocol directly: it hands one bundled message to a
// Deliverer. The production Deliverer is LinkDeliverer
// (src/link-deliverer.ts); tests substitute recording mocks.
//
// Delivery semantics (docs/DESIGN.md): a delivery is attempted exactly
// once and never retried. The outcome is one of:
// - "delivered": the target accepted the message.
// - "failed":    the target definitively refused it (nothing was sent).
// - "unknown":   the attempt's result could not be determined (e.g. the
//                connection dropped mid-send). Recorded, never resent —
//                loss recovery is the caller's polling fallback. The
//                bundler also records a deliverer that throws as
//                "unknown", as a safety net.

export type DeliveryOutcome = "delivered" | "failed" | "unknown";

export interface DeliveryResult {
  outcome: DeliveryOutcome;
  detail?: string;
}

export interface Deliverer {
  deliver(sessionId: string, text: string): Promise<DeliveryResult>;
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
  /**
   * Stable id of this attempt, assigned by DeliveryLog.begin. The
   * final record() carries the same id and overwrites the started
   * record, so one attempt is one log entry once it settles.
   */
  id?: string;
  /**
   * "started" for the record written before the attempt runs; absent
   * (a final record) once the attempt's outcome is known. A record
   * left at "started" means the invocation was cut off mid-delivery —
   * its outcome is genuinely unknown, which is what its outcome field
   * says from the outset.
   */
  state?: "started" | "final";
}

export interface DeliveryLog {
  /**
   * Write the started record for an attempt and return its id. This
   * happens before the delivery runs, so a trace exists in the log
   * even when the platform cancels the invocation mid-delivery.
   */
  begin(entry: DeliveryRecord): Promise<string>;
  /** Write an attempt's final record (same key when entry.id is set). */
  record(entry: DeliveryRecord): Promise<void>;
}

/** KV-backed delivery log: one key per attempt, kept for later audit. */
export class KvDeliveryLog implements DeliveryLog {
  constructor(
    private kv: { put(key: string, value: string): Promise<void> },
    private newId: () => string = () => crypto.randomUUID(),
  ) {}

  async begin(entry: DeliveryRecord): Promise<string> {
    const id = this.newId();
    await this.kv.put(
      `delivery/${entry.at}/${id}`,
      JSON.stringify({ ...entry, id, state: "started" }),
    );
    return id;
  }

  async record(entry: DeliveryRecord): Promise<void> {
    const id = entry.id ?? this.newId();
    await this.kv.put(
      `delivery/${entry.at}/${id}`,
      JSON.stringify({ ...entry, id, state: "final" }),
    );
  }
}

/** In-memory delivery log, for tests and local development. */
export class InMemoryDeliveryLog implements DeliveryLog {
  readonly entries: DeliveryRecord[] = [];

  async begin(entry: DeliveryRecord): Promise<string> {
    const id = entry.id ?? `attempt-${this.entries.length + 1}`;
    this.entries.push({ ...entry, id, state: "started" });
    return id;
  }

  async record(entry: DeliveryRecord): Promise<void> {
    if (entry.id) {
      const idx = this.entries.findIndex((e) => e.id === entry.id);
      if (idx >= 0) {
        this.entries[idx] = { ...entry, state: "final" };
        return;
      }
    }
    this.entries.push({ ...entry, state: "final" });
  }
}
