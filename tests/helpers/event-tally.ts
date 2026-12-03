/**
 * The lane's RLS event tally.
 *
 * Strict mode (`RLS_STRICT_TEST=1`) makes an unscoped op THROW at its call site. A throw is not
 * enough on its own: code that does `.catch(() => null)` swallows it, and the test can still
 * pass on a degraded result. The LOG line is emitted before the throw and cannot be swallowed,
 * so the lane taps the log and fails any test during which an unexpected event fired:
 *
 *   rls.unscoped_query       an op ran with no scope;
 *   rls.global_client_in_tx  the global client used inside a scopedTransaction: the
 *                            pool-deadlock shape.
 *
 * A test whose SUBJECT is one of these wraps the triggering code in `expectRlsEvents(fn)`,
 * which returns what fired instead of failing. The tally lives on a `Symbol.for` slot so the
 * setup file and every suite share one instance.
 */

export interface RlsEventRecord {
  event: string;
  model?: string;
  operation?: string;
  reason?: string;
  /** The first application frames of the op that fired it (not db-scope / Prisma / this lane). */
  site?: string;
}

/** The warn events that fail a test in this lane. */
export const TALLIED_RLS_EVENTS: ReadonlySet<string> = new Set([
  "rls.unscoped_query",
  "rls.global_client_in_tx",
]);

interface TallyState {
  unexpected: RlsEventRecord[];
  expectingDepth: number;
  expected: RlsEventRecord[];
}

const SLOT = Symbol.for("household-rls.test.eventTally");
const slots = globalThis as unknown as Record<symbol, TallyState | undefined>;

function state(): TallyState {
  let s = slots[SLOT];
  if (!s) {
    s = { unexpected: [], expectingDepth: 0, expected: [] };
    slots[SLOT] = s;
  }
  return s;
}

/** Called by the log sink for every warning in the lane. */
export function recordRlsWarn(obj: unknown): void {
  if (!obj || typeof obj !== "object") return;
  const rec = obj as Record<string, unknown>;
  const event = rec.event;
  if (typeof event !== "string" || !TALLIED_RLS_EVENTS.has(event)) return;
  const entry: RlsEventRecord = {
    event,
    model: typeof rec.model === "string" ? rec.model : undefined,
    operation: typeof rec.operation === "string" ? rec.operation : undefined,
    reason: typeof rec.reason === "string" ? rec.reason : undefined,
    site: callSite(),
  };
  const s = state();
  if (s.expectingDepth > 0) s.expected.push(entry);
  else s.unexpected.push(entry);
}

function callSite(): string | undefined {
  const frames = (new Error().stack ?? "")
    .split("\n")
    .map((l) => l.trim())
    .filter(
      (l) =>
        /\/(src|tests)\//.test(l) && !/node_modules|\/src\/(db-scope|logger)\.ts|\/tests\/helpers\//.test(l),
    )
    .slice(0, 3)
    .map((l) => l.replace(/^at /, "").replace(/\(?(file:\/\/)?\/\S*?\/(src|tests)\//, "($2/"));
  return frames.length > 0 ? frames.join(" ← ") : undefined;
}

/** Drain the unexpected events recorded since the last drain. */
export function drainUnexpectedRlsEvents(): RlsEventRecord[] {
  const s = state();
  const out = s.unexpected;
  s.unexpected = [];
  return out;
}

/**
 * Run `fn` whose subject IS an unscoped / global-client-in-tx op; return the
 * events it produced (and its result) instead of failing the test on them.
 */
export async function expectRlsEvents<T>(
  fn: () => Promise<T>,
): Promise<{ result: T; events: RlsEventRecord[] }> {
  const s = state();
  const start = s.expected.length;
  s.expectingDepth++;
  try {
    const result = await fn();
    return { result, events: s.expected.slice(start) };
  } finally {
    s.expectingDepth--;
    if (s.expectingDepth === 0) s.expected = [];
  }
}

export function formatRlsEvents(events: readonly RlsEventRecord[]): string {
  const counts = new Map<string, number>();
  for (const e of events) {
    const k =
      `${e.event} ${e.model ?? "$raw"}.${e.operation ?? "?"}${e.reason ? ` (${e.reason})` : ""}` +
      (e.site ? `\n      at ${e.site}` : "");
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return [...counts.entries()].map(([k, n]) => `  ${n}× ${k}`).join("\n");
}
