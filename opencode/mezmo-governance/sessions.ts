// What the plugin keeps about each session: the investigation it holds, the Mezmo records it has
// read, and a copy of each numbered call, which a finding can cite.
//
// It is on disk, so a session goes on with it after OpenCode restarts. Every change is synchronous and
// made under a lock, so calls that run side by side, in one OpenCode or two, never share a number.
import {
  appendFileSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { join } from "node:path";

import { isRecord, mergeReferences, type Reference } from "./references.ts";

// As long as the Claude Code plugin keeps its own.
const RETENTION_MS = 7 * 86_400_000;
// A change takes about a millisecond, so a lock this old was left by an OpenCode that was killed.
const STALE_LOCK_MS = 5000;
const MAX_LOCK_WAIT_MS = 200;
const MAX_LISTED_CALLS = 40;
const MAX_LISTED_ARGUMENT_CHARACTERS = 120;

// What a finding gets for a call it cites: what the Ledger has of it.
export type Copy = {
  call_id: string;
  tool: string;
  title?: string;
  arguments: string;
  output: string | null;
  time: string;
};
type Numbered = { n: number; session: string; copy: Copy };
type Listed = { n: number; session: string; line: string };
type State = { investigation_id?: string; next_call_number?: number; references?: Reference[] };

// A finding cites a number this session did not give.
export class UnknownCall extends Error {
  constructor(number: unknown) {
    super(
      `Ledger call ${String(JSON.stringify(number)).slice(0, 20)} is not one of this session's numbered calls, or is ` +
        "cited twice. Cite only numbers the ledger gave you after a call, or leave them out.",
    );
    this.name = "UnknownCall";
  }
}

export function oneLine(text: string): string {
  return text.split(/\s+/).filter(Boolean).join(" ");
}

// How a list names a numbered call.
export function described(copy: Copy): string {
  return `${copy.tool} ${copy.title || oneLine(copy.arguments.slice(0, MAX_LISTED_ARGUMENT_CHARACTERS))}`;
}

export class Sessions {
  private readonly directory: string;
  // Each session's numbered calls as a list shows them, with the size of the file they are from. Every
  // request to the model looks at them, so the file is read again only when another OpenCode added to it.
  private readonly lines = new Map<string, { size: number; calls: Listed[] }>();

  constructor(directory: string) {
    this.directory = directory;
  }

  held(root: string): string | null {
    return this.read(root).investigation_id ?? null;
  }

  hold(root: string, investigation: string) {
    this.change(root, (state) => ({ ...state, investigation_id: investigation }));
  }

  release(root: string, investigation: string) {
    this.change(root, ({ investigation_id: held, ...state }) => (held === investigation ? state : null));
  }

  references(root: string): Reference[] {
    return mergeReferences(this.read(root).references, []);
  }

  addReferences(root: string, read: Reference[]) {
    if (read.length) {
      this.change(root, (state) => ({ ...state, references: mergeReferences(state.references, read) }));
    }
  }

  // Keep a copy of a call that ended, and give the number a finding cites it by. `shown` is the
  // highest number the conversation already has: a forked session's can come from another session, and
  // a finding must not cite the wrong call.
  number(root: string, session: string, copy: Copy, shown = 0): number {
    let n = 0;
    this.change(root, (state) => {
      const known = this.listed(root);
      n = Math.max(state.next_call_number ?? 1, shown + 1, (known.calls.at(-1)?.n ?? 0) + 1);
      const line = `${JSON.stringify({ n, session, copy })}\n`;
      appendFileSync(this.path(root, ".calls.jsonl"), line, { mode: 0o600 });
      known.size += Buffer.byteLength(line);
      known.calls.push({ n, session, line: `${n}: ${described(copy)}` });
      return { ...state, next_call_number: n + 1 };
    });
    return n;
  }

  // Copies of the calls a finding cites, in its order.
  cited(root: string, cites: unknown): Copy[] {
    const numbers = Array.isArray(cites) ? cites : cites ? [cites] : [];
    const known = numbers.length ? new Map(this.calls(root).map((call) => [call.n, call.copy])) : new Map<unknown, Copy>();
    return numbers.map((number, index) => {
      const copy = known.get(number);
      if (!copy || numbers.indexOf(number) !== index) {
        throw new UnknownCall(number);
      }
      return copy;
    });
  }

  // The session's own numbered calls that its conversation no longer shows, for the model, or null.
  // OpenCode drops them when it compacts a conversation or clears old tool results.
  list(root: string, session: string, shown: Set<number>): string | null {
    const missing = this.listed(root).calls.filter((call) => call.session === session && !shown.has(call.n));
    return missing.length
      ? [
          "Ledger calls recorded so far in this session (number: tool, what it did):",
          ...missing.slice(-MAX_LISTED_CALLS).map((call) => call.line),
        ].join("\n")
      : null;
  }

  private listed(root: string): { size: number; calls: Listed[] } {
    const size = statSync(this.path(root, ".calls.jsonl"), { throwIfNoEntry: false })?.size ?? 0;
    let known = this.lines.get(root);
    if (known?.size !== size) {
      const calls = this.calls(root).map(({ n, session, copy }) => ({ n, session, line: `${n}: ${described(copy)}` }));
      known = { size, calls };
      this.lines.set(root, known);
    }
    return known;
  }

  private calls(root: string): Numbered[] {
    let text: string;
    try {
      text = readFileSync(this.path(root, ".calls.jsonl"), "utf8");
    } catch {
      return [];
    }
    return text.split("\n").flatMap((line) => {
      try {
        const call = JSON.parse(line);
        return Number.isInteger(call.n) && isRecord(call.copy) ? [call as Numbered] : [];
      } catch {
        // The end of the file, or a line cut short.
        return [];
      }
    });
  }

  private path(root: string, suffix: string): string {
    return join(this.directory, root.replace(/[^A-Za-z0-9_.-]/g, "_").slice(0, 128) + suffix);
  }

  private read(root: string): State {
    try {
      const state = JSON.parse(readFileSync(this.path(root, ".json"), "utf8"));
      return isRecord(state) ? state : {};
    } catch {
      return {};
    }
  }

  // Put the state `next` gives in place of the session's, or leave it when it gives null.
  private change(root: string, next: (state: State) => State | null) {
    const path = this.path(root, ".json");
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    if (statSync(path, { throwIfNoEntry: false }) === undefined) {
      this.prune();
    }
    const lock = this.path(root, ".lock");
    this.lock(lock);
    try {
      const state = next(this.read(root));
      if (state) {
        writeFileSync(`${path}.tmp`, JSON.stringify(state), { mode: 0o600 });
        renameSync(`${path}.tmp`, path);
      }
    } finally {
      rmdirSync(lock);
    }
  }

  private lock(path: string) {
    const deadline = Date.now() + MAX_LOCK_WAIT_MS;
    while (true) {
      try {
        mkdirSync(path);
        return;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          throw error;
        }
      }
      const held = statSync(path, { throwIfNoEntry: false });
      if (held && Date.now() - held.mtimeMs > STALE_LOCK_MS) {
        try {
          rmdirSync(path);
        } catch {
          // Another OpenCode removed it first.
        }
      } else if (Date.now() > deadline) {
        throw new Error("the session's file is in use by another OpenCode");
      }
    }
  }

  // A session's files go together, a week after the last change to any of them.
  private prune() {
    const sessions = new Map<string, { changed: number; paths: string[] }>();
    for (const name of readdirSync(this.directory)) {
      const [, id] = /^(ses_.+?)\.(?:json|json\.tmp|calls\.jsonl)$/.exec(name) ?? [];
      const path = join(this.directory, name);
      const changed = id && statSync(path, { throwIfNoEntry: false })?.mtimeMs;
      if (id && changed) {
        const known = sessions.get(id);
        sessions.set(id, { changed: Math.max(changed, known?.changed ?? 0), paths: [...(known?.paths ?? []), path] });
      }
    }
    for (const { changed, paths } of sessions.values()) {
      for (const path of Date.now() - changed > RETENTION_MS ? paths : []) {
        try {
          unlinkSync(path);
        } catch {
          // Another OpenCode removed it first.
        }
      }
    }
  }
}
