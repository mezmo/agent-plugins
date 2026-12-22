// Sends Ledger events in the background, in order, and sends again those that did not get through.
//
// A tool call never waits for it. Events are kept in memory, with the limits of the other plugins.

export type Reply = { status: number; body: string; retryAfter: string | null };

const MAX_KEPT_EVENTS = 200;
const BATCH = 10;
// The wait before the first retry, doubled after each failure up to the longest one.
const FIRST_DELAY_MS = 1000;
const MAX_DELAY_MS = 60_000;

// The events to send again and the ones refused for good, by Mezmo's reply to them.
export function sortReply(reply: Reply, events: unknown[]): { again: unknown[]; refused: unknown[] } {
  const { status } = reply;
  if (status === 207) {
    const statuses = new Map<unknown, unknown>();
    try {
      for (const entry of JSON.parse(reply.body).events) {
        statuses.set(entry.index, entry.status);
      }
    } catch {
      // Not the reply Mezmo gives: none of the events is known to be taken.
    }
    // Mezmo calls an event rejected when it could not queue it, and then keeps nothing of it.
    return {
      again: events.filter((_, index) => statuses.get(index) === "rejected"),
      refused: events.filter((_, index) => !["accepted", "duplicate", "rejected"].includes(String(statuses.get(index)))),
    };
  }
  if (status >= 200 && status < 300) {
    return { again: [], refused: [] };
  }
  return status === 408 || status === 429 || status >= 500 ? { again: events, refused: [] } : { again: [], refused: events };
}

// How long to wait after a try that failed, when `failures` tries before it did too.
export function retryDelay(reply: Reply | null, failures: number, firstDelayMs = FIRST_DELAY_MS): number {
  const asked = /^\d{1,6}$/.test(reply?.retryAfter ?? "") ? Number(reply!.retryAfter) * 1000 : 0;
  return Math.min(Math.max(asked, firstDelayMs * 2 ** Math.min(failures, 10)), MAX_DELAY_MS);
}

export class Outbox {
  private events: unknown[] = [];
  private sending: Promise<void> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private failures = 0;
  private losing = false;
  // `post` sends a batch and gives the reply, or null when there was no answer. It must not reject.
  private readonly post: (events: unknown[]) => Promise<Reply | null>;
  private readonly firstDelayMs: number;
  private readonly warn: (message: string) => void;

  constructor(
    post: (events: unknown[]) => Promise<Reply | null>,
    options: { firstDelayMs?: number; warn?: (message: string) => void } = {},
  ) {
    this.post = post;
    this.firstDelayMs = options.firstDelayMs ?? FIRST_DELAY_MS;
    this.warn = options.warn ?? ((message) => console.error(message));
  }

  add(event: unknown) {
    this.events.push(event);
    this.dropOldest();
    if (!this.timer) {
      this.sending ??= this.send();
    }
  }

  // Try now, and wait until nothing is left or the time is over. Returns whether nothing is left.
  async flush(timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    while (this.events.length || this.sending) {
      if (!this.timer) {
        this.sending ??= this.send();
      }
      const left = deadline - Date.now();
      if (left <= 0) {
        return false;
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      const wait = new Promise<void>((resolve) => {
        timer = setTimeout(resolve, this.sending ? left : Math.min(left, this.firstDelayMs));
      });
      await Promise.race([this.sending ?? wait, wait]);
      clearTimeout(timer);
    }
    return true;
  }

  private async send() {
    while (this.events.length) {
      const batch = this.events.splice(0, BATCH);
      const reply = await this.post(batch);
      const { again, refused } = reply ? sortReply(reply, batch) : { again: batch, refused: [] };
      if (refused.length) {
        this.warn(`Mezmo Ledger refused ${refused.length} event(s) (HTTP ${reply!.status}). They are lost.`);
      }
      if (again.length) {
        if (!this.failures) {
          const why = reply ? `HTTP ${reply.status}` : "no answer";
          this.warn(`Mezmo Ledger did not take ${again.length} event(s) (${why}). They will be sent again.`);
        }
        this.events.unshift(...again);
        this.dropOldest();
        this.timer = setTimeout(() => {
          this.timer = null;
          this.sending ??= this.send();
        }, retryDelay(reply, this.failures, this.firstDelayMs));
        // An outage of Mezmo's never holds OpenCode open.
        this.timer.unref?.();
        this.failures += 1;
        break;
      }
      this.failures = 0;
      this.losing = false;
    }
    this.sending = null;
  }

  private dropOldest() {
    const lost = this.events.splice(0, this.events.length - MAX_KEPT_EVENTS);
    if (lost.length && !this.losing) {
      this.losing = true;
      this.warn("Mezmo Ledger has not taken events for a while. The oldest ones are being lost.");
    }
  }
}
