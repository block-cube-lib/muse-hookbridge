// Per-source bundling.
//
// Events from the same source that arrive inside a short window are
// coalesced into a single delivery, so a burst of N events costs one
// chat message. The receiving chat is expected to drain all pending
// work for that source when woken, so nothing is lost if more events
// arrive while it processes (they form the next bundle).
//
// Bundles live in memory, per isolate. If the platform runs several
// isolates, each may flush its own bundle for a source: still correct
// (every event is delivered exactly once), just less coalesced.
//
// The flush is a single delivery attempt. A deliverer that throws is
// recorded as outcome "unknown" (the message may or may not have
// arrived) and is never retried — see src/delivery.ts. The flush first
// writes a "started" record to the delivery log and updates it with
// the outcome when the attempt settles, so an invocation cancelled
// mid-delivery still leaves a trace.

import type { Deliverer, DeliveryLog } from "./delivery";

export interface HookEvent {
  source: string;
  event: string;
  message: string;
  /** ISO 8601 time the hook endpoint accepted the event. */
  receivedAt: string;
}

export interface Scheduler {
  schedule(fn: () => Promise<void>, ms: number): unknown;
  cancel(handle: unknown): void;
}

/** Production scheduler backed by setTimeout. */
export const systemScheduler: Scheduler = {
  schedule(fn, ms) {
    return setTimeout(() => {
      void fn();
    }, ms);
  },
  cancel(handle) {
    clearTimeout(handle as ReturnType<typeof setTimeout>);
  },
};

export interface BundlerDeps {
  deliverer: Deliverer;
  log: DeliveryLog;
  scheduler?: Scheduler;
  now?: () => Date;
}

interface OpenBundle {
  sessionId: string;
  events: HookEvent[];
  timer: unknown;
  /** Resolves once this bundle's flush has finished (either way). */
  done: Promise<void>;
  finishDone: () => void;
}

/**
 * The single chat message for a bundle. A lone event keeps the plain
 * {source, event, message} shape the destination chats are seeded to
 * recognise; a multi-event bundle keeps the same top-level fields (the
 * shared event name, or "bundled" when they differ) and adds the full
 * event list.
 */
export function buildBundleText(events: HookEvent[]): string {
  const first = events[0];
  if (events.length === 1) {
    return JSON.stringify({ source: first.source, event: first.event, message: first.message });
  }
  const sharedEvent = events.every((e) => e.event === first.event) ? first.event : "bundled";
  return JSON.stringify({
    source: first.source,
    event: sharedEvent,
    count: events.length,
    events: events.map((e) => ({ event: e.event, message: e.message, receivedAt: e.receivedAt })),
  });
}

export class Bundler {
  private bundles = new Map<string, OpenBundle>();
  private scheduler: Scheduler;
  private now: () => Date;

  constructor(private deps: BundlerDeps) {
    this.scheduler = deps.scheduler ?? systemScheduler;
    this.now = deps.now ?? (() => new Date());
  }

  /**
   * Add an event to the source's open bundle, opening (and timing) a
   * new bundle when none is open. `track` — when given — is called with
   * the new bundle's completion promise, so a Worker can hand it to
   * ExecutionContext.waitUntil and keep the isolate alive for the flush.
   */
  enqueue(
    route: { sessionId: string; windowMs: number },
    event: HookEvent,
    track?: (done: Promise<void>) => void,
  ): void {
    const open = this.bundles.get(event.source);
    if (open) {
      open.events.push(event);
      return;
    }
    let finishDone!: () => void;
    const done = new Promise<void>((resolve) => {
      finishDone = resolve;
    });
    const bundle: OpenBundle = {
      sessionId: route.sessionId,
      events: [event],
      timer: undefined,
      done,
      finishDone,
    };
    bundle.timer = this.scheduler.schedule(() => this.flush(event.source), route.windowMs);
    this.bundles.set(event.source, bundle);
    track?.(done);
  }

  /** Number of events waiting in the source's open bundle (0 when none). */
  pending(source: string): number {
    return this.bundles.get(source)?.events.length ?? 0;
  }

  /** Flush the source's open bundle now, if any. */
  async flush(source: string): Promise<void> {
    const bundle = this.bundles.get(source);
    if (!bundle) return;
    this.bundles.delete(source);
    this.scheduler.cancel(bundle.timer);
    const at = this.now().toISOString();
    try {
      // Started record first: if the platform cancels this invocation
      // mid-delivery (waitUntil limit), the final record below never
      // runs — the started record is the trace that the attempt
      // happened, already carrying outcome "unknown". Best-effort: a
      // log failure here must not block the delivery itself.
      let recordId: string | undefined;
      try {
        recordId = await this.deps.log.begin({
          source,
          sessionId: bundle.sessionId,
          count: bundle.events.length,
          outcome: "unknown",
          detail: "delivery started",
          at,
        });
      } catch {
        recordId = undefined;
      }
      const text = buildBundleText(bundle.events);
      let outcome: "delivered" | "failed" | "unknown";
      let detail: string | undefined;
      try {
        const result = await this.deps.deliverer.deliver(bundle.sessionId, text);
        outcome = result.outcome;
        detail = result.detail;
      } catch (err) {
        // The attempt's result is unknowable: record unknown, never resend.
        outcome = "unknown";
        detail = err instanceof Error ? err.message : String(err);
      }
      await this.deps.log.record({
        source,
        sessionId: bundle.sessionId,
        count: bundle.events.length,
        outcome,
        detail,
        at,
        id: recordId,
      });
    } finally {
      bundle.finishDone();
    }
  }
}
