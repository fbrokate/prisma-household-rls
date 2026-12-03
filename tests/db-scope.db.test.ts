/**
 * The proof suite for the scope spine (`src/db-scope.ts`): what the extension sends on the wire,
 * which paths it sanctions, and what it does when the pool runs out. It runs as the restricted
 * role, on its own client with a two-connection pool, so "which connection" is observable.
 */
import { randomBytes } from "node:crypto";

import pg, { Pool } from "pg";
import { PrismaPg } from "@prisma/adapter-pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { PrismaClient } from "../src/generated/prisma/client";
import {
  bindScopedTransaction,
  callDefinerOn,
  captureScope,
  clearRequestScopeResolverForTests,
  createScopedClient,
  currentScope,
  prismaOpTransaction,
  registerRequestScopeResolver,
  RlsArrayTransactionError,
  RlsScopeConflictError,
  RlsUnscopedQueryError,
  RlsUnknownDefinerError,
  RlsUnscopedTargetError,
  runAsHousehold,
  runHealthProbeOn,
  runUnscoped,
  scopedBatch,
  scopedTransaction,
  bindScopedAfter,
  type NoHouseholdSession,
  withCapturedScope,
  type DbScope,
  type ScopeDecision,
} from "../src/db-scope";
import { withHouseholdScope } from "../src/household-scope";
import { runtimePoolConfig } from "../src/prisma";
import { logger } from "../src/logger";

import { expectRlsEvents, type RlsEventRecord } from "./helpers/event-tally";
import { withRlsStrict, withRlsStrictDisabled } from "./helpers/test-scope";

/** `event model.operation (reason)`: a compact, order-free view of what fired. */
const eventKeys = (events: readonly RlsEventRecord[]) =>
  events.map(
    (e) =>
      `${e.event} ${e.model ?? "$raw"}.${e.operation ?? "?"}${e.reason ? ` (${e.reason})` : ""}`,
  );

const SUFFIX = randomBytes(4).toString("hex");
const HH_A = `scope-hh-a-${SUFFIX}`;
const HH_B = `scope-hh-b-${SUFFIX}`;
const A: DbScope = { householdId: HH_A, userId: null, source: "explicit" };
const B: DbScope = { householdId: HH_B, userId: null, source: "explicit" };
const COUNT_A = 3;
const COUNT_B = 2;

// ── SQL wire log: every statement pg sends, tagged with its connection ─────
type WireEntry = { conn: number; sql: string };
const wire: WireEntry[] = [];
let recording = false;
const connIds = new WeakMap<object, number>();
let nextConn = 1;
const origQuery = pg.Client.prototype.query;
function installWireTap(): void {
  (pg.Client.prototype as any).query = function (this: object, ...a: any[]) {
    if (!connIds.has(this)) connIds.set(this, nextConn++);
    const cfg = a[0];
    const sql = typeof cfg === "string" ? cfg : (cfg?.text ?? String(cfg));
    if (recording) wire.push({ conn: connIds.get(this)!, sql: sql.trim() });
    return (origQuery as any).apply(this, a);
  };
}
async function record<T>(fn: () => Promise<T>): Promise<{ result: T; log: WireEntry[] }> {
  wire.length = 0;
  recording = true;
  try {
    const result = await fn();
    return { result, log: [...wire] };
  } finally {
    recording = false;
  }
}
function splitTx(log: WireEntry[]): WireEntry[][] {
  const out: WireEntry[][] = [];
  let cur: WireEntry[] | null = null;
  for (const e of log) {
    if (/^BEGIN/i.test(e.sql)) cur = [e];
    else if (cur) {
      cur.push(e);
      if (/^(COMMIT|ROLLBACK)/i.test(e.sql)) {
        out.push(cur);
        cur = null;
      }
    }
  }
  return out;
}

let pool: Pool;
let base: PrismaClient;
let owner: Pool;
let db: ReturnType<typeof createScopedClient>;
let scopedTx: ReturnType<typeof bindScopedTransaction>;
const decisions: { model?: string; operation: string; decision: ScopeDecision }[] = [];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

beforeAll(async () => {
  installWireTap();
  clearRequestScopeResolverForTests();
  const appUrl = process.env.APP_DATABASE_URL;
  if (!appUrl) throw new Error("APP_DATABASE_URL required (the lane runs as the restricted role)");
  pool = new Pool({ connectionString: appUrl, max: 2 });
  base = new PrismaClient({ adapter: new PrismaPg(pool) });
  db = createScopedClient(base, { onDecision: (d) => decisions.push(d) });
  scopedTx = bindScopedTransaction(() => db as never);

  owner = new Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const who = await pool.query(
    "select current_user, (select rolbypassrls from pg_roles where rolname = current_user) as bypass",
  );
  expect(who.rows[0]).toEqual({ current_user: "app_user", bypass: false });

  // Stage two households as the owner.
  await owner.query(`INSERT INTO "Household" (id, name) VALUES ($1, 'A'), ($2, 'B')`, [
    HH_A,
    HH_B,
  ]);
  for (let i = 0; i < COUNT_A; i++) {
    await owner.query(`INSERT INTO "Category" (id, name, "householdId") VALUES ($1, $2, $3)`, [
      `scope-cat-a${i}-${SUFFIX}`,
      `scope a${i}`,
      HH_A,
    ]);
  }
  for (let i = 0; i < COUNT_B; i++) {
    await owner.query(`INSERT INTO "Category" (id, name, "householdId") VALUES ($1, $2, $3)`, [
      `scope-cat-b${i}-${SUFFIX}`,
      `scope b${i}`,
      HH_B,
    ]);
  }
});

afterAll(async () => {
  pg.Client.prototype.query = origQuery;
  clearRequestScopeResolverForTests();
  try {
    await owner.query(`DELETE FROM "Household" WHERE id = ANY($1)`, [[HH_A, HH_B]]);
  } finally {
    await base?.$disconnect();
    await pool?.end().catch(() => {});
    await owner?.end();
  }
});

// ── pinned: Prisma's undocumented per-op transaction flag ──────────────
describe("PINNED: Prisma's per-op transaction flag (fails on an upgrade that moves it)", () => {
  it("interactive: every op carries { kind: 'itx', id }, one id per transaction; array-form is 'batch'; a bare op has none", async () => {
    const seen: ({ kind?: string; id?: unknown } | undefined)[] = [];
    const probe = base.$extends({
      query: {
        async $allOperations(p) {
          seen.push(prismaOpTransaction(p));
          return p.query(p.args);
        },
      },
    });
    const ids: unknown[] = [];
    for (let i = 0; i < 2; i++) {
      seen.length = 0;
      await probe.$transaction(async (tx) => {
        await tx.currency.count();
        await tx.$queryRaw`SELECT 1`;
      });
      expect(seen.map((x) => x?.kind)).toEqual(["itx", "itx"]);
      expect(typeof seen[0]?.id).toBe("string");
      expect(seen[1]?.id).toBe(seen[0]?.id);
      ids.push(seen[0]?.id);
    }
    expect(ids[0]).not.toBe(ids[1]);

    seen.length = 0;
    await probe.$transaction([probe.currency.count()]);
    expect(seen[0]?.kind).toBe("batch");

    seen.length = 0;
    await probe.currency.count();
    expect(seen).toEqual([undefined]);
  });
});

// ── interception of model AND raw ops ────────────────────────────────
describe("$allOperations intercepts model and raw ops; the setting is set in the SAME tx", () => {
  it("model op, $queryRaw, $queryRawUnsafe, $executeRaw, $executeRawUnsafe are each scoped: BEGIN, set_config, op, COMMIT on one connection", async () => {
    decisions.length = 0;
    const { result, log } = await record(() =>
      runAsHousehold(A, async () => {
        const cats = await db.category.findMany({ select: { householdId: true } });
        const raw = await db.$queryRaw<
          { hh: string; n: number }[]
        >`SELECT current_setting('app.current_household_id', true) AS hh, (SELECT count(*)::int FROM "Category") AS n`;
        const rawU = await db.$queryRawUnsafe<{ hh: string }[]>(
          `SELECT current_setting('app.current_household_id', true) AS hh`,
        );
        const exec =
          await db.$executeRaw`UPDATE "Category" SET name = name WHERE "householdId" = ${HH_B}`;
        const execU = await db.$executeRawUnsafe(
          `UPDATE "Category" SET name = name WHERE "householdId" = $1`,
          HH_A,
        );
        return { cats, raw, rawU, exec, execU };
      }),
    );
    expect(result.cats).toHaveLength(COUNT_A);
    expect(result.cats.every((c) => c.householdId === HH_A)).toBe(true);
    expect(result.raw[0]).toEqual({ hh: HH_A, n: COUNT_A });
    expect(result.rawU[0].hh).toBe(HH_A);
    expect(result.exec).toBe(0); // B's rows are invisible to an UPDATE under A
    expect(result.execU).toBe(COUNT_A);
    expect(decisions.map((d) => `${d.model ?? "$raw"}:${d.operation}:${d.decision}`)).toEqual([
      "Category:findMany:scoped",
      "$raw:$queryRaw:scoped",
      "$raw:$queryRawUnsafe:scoped",
      "$raw:$executeRaw:scoped",
      "$raw:$executeRawUnsafe:scoped",
    ]);
    const groups = splitTx(log);
    expect(groups).toHaveLength(5);
    for (const g of groups) {
      expect(new Set(g.map((e) => e.conn)).size).toBe(1);
      expect(g[1].sql).toMatch(/set_config\('app\.current_household_id'/);
      expect(g[g.length - 1].sql).toMatch(/^COMMIT/i);
      expect(g).toHaveLength(4);
    }
  });

  it("the setting does not survive COMMIT: bare statements on the same pool see ''", async () => {
    await runAsHousehold(A, () => db.category.count());
    for (let i = 0; i < 4; i++) {
      const r = await pool.query(`select current_setting('app.current_household_id', true) as hh`);
      expect(r.rows[0].hh ?? "").toBe("");
    }
  });

  it("a LAZY Prisma promise returned straight from runAsHousehold still executes inside the frame", async () => {
    // `() => db.category.count()` hands back an un-started PrismaPromise; the
    // frame must be entered AND awaited, or the query runs unscoped.
    await expect(runAsHousehold(A, () => db.category.count())).resolves.toBe(COUNT_A);
  });
});

// ── no request ────────────────────────────────────────────────────────
describe("outside a request the resolver yields no scope", () => {
  it("no frame, no resolver → currentScope() is null, the op runs unscoped (0 rows) and is reported", async () => {
    decisions.length = 0;
    const warn = vi.spyOn(logger, "warn");
    expect(await currentScope()).toBeNull();
    // The subject is the LAX path (runs bare), so strict is off for this op only.
    const { result: n, events } = await withRlsStrictDisabled(() =>
      expectRlsEvents(() => db.category.count()),
    );
    expect(n).toBe(0);
    expect(eventKeys(events)).toEqual(["rls.unscoped_query Category.count (no-scope)"]);
    expect(decisions).toEqual([{ model: "Category", operation: "count", decision: "unscoped" }]);
    expect(warn).toHaveBeenCalledWith(
      expect.objectContaining({
        event: "rls.unscoped_query",
        model: "Category",
        reason: "no-scope",
      }),
      expect.any(String),
    );
    warn.mockRestore();
  });

  it("a resolver that throws is no scope: logged, and the op fails closed", async () => {
    const error = vi.spyOn(logger, "error");
    registerRequestScopeResolver(async () => {
      throw new Error("cookies() outside a request");
    });
    try {
      const { result } = await withRlsStrictDisabled(() => expectRlsEvents(() => db.category.count()));
      expect(result).toBe(0);
      expect(error).toHaveBeenCalledWith(expect.objectContaining({ event: "rls.resolver_error" }), expect.any(String));
    } finally {
      clearRequestScopeResolverForTests();
      error.mockRestore();
    }
  });

  it("a signed-in session with no household is its own event, never an unscoped-query bug", async () => {
    const warn = vi.spyOn(logger, "warn");
    registerRequestScopeResolver(async (): Promise<NoHouseholdSession> => ({ kind: "no-household", userId: "u-erased" }));
    try {
      expect(await db.category.count()).toBe(0); // strict, and it does not throw
      expect(warn.mock.calls.map(([o]) => o.event)).toEqual(["rls.no_household_session"]);
    } finally {
      clearRequestScopeResolverForTests();
      warn.mockRestore();
    }
  });

  it("RLS_STRICT_TEST=1 turns an unscoped op into a throw", async () => {
    const { events } = await withRlsStrict(() =>
      expectRlsEvents(() =>
        expect(db.category.count()).rejects.toBeInstanceOf(RlsUnscopedQueryError),
      ),
    );
    // The log line precedes the throw, so a caller that swallows the throw is still caught.
    expect(eventKeys(events)).toEqual(["rls.unscoped_query Category.count (no-scope)"]);
  });
});

// ── scopedTransaction ─────────────────────────────────────────────────
describe("scopedTransaction: one BEGIN, nested re-use, scope holds", () => {
  it("nested scopedTransaction + model and raw ops on tx issue exactly one BEGIN and one set_config on one connection", async () => {
    const { result, log } = await record(() =>
      runAsHousehold(A, () =>
        scopedTx(async (tx0) => {
          const a = await tx0.category.count();
          const inner = await scopedTx(async (tx1) => {
            const b = await tx1.category.findMany({ select: { householdId: true } });
            const r = await tx1.$queryRaw<
              { hh: string }[]
            >`SELECT current_setting('app.current_household_id', true) AS hh`;
            const deeper = await scopedTx(async (tx2) => tx2.category.count());
            return { b, r, deeper, same: tx1 === tx0 };
          });
          return { a, inner };
        }),
      ),
    );
    expect(result.a).toBe(COUNT_A);
    expect(result.inner.same).toBe(true);
    expect(result.inner.deeper).toBe(COUNT_A);
    expect(result.inner.b.every((c) => c.householdId === HH_A)).toBe(true);
    expect(result.inner.r[0].hh).toBe(HH_A);
    expect(log.filter((e) => /^BEGIN/i.test(e.sql))).toHaveLength(1);
    expect(log.filter((e) => /SAVEPOINT/i.test(e.sql))).toHaveLength(0);
    expect(new Set(log.map((e) => e.conn)).size).toBe(1);
    expect(log.filter((e) => /set_config/.test(e.sql))).toHaveLength(1);
  });

  it("a GLOBAL-client op inside the callback is still scoped (its own tx, second connection) and is flagged", async () => {
    decisions.length = 0;
    // This case is about the DETECTOR: it stages the very shape the detector
    // exists to catch, so it has to run with the strict THROW off.
    const {
      result: { result, log },
      events,
    } = await withRlsStrictDisabled(() =>
      expectRlsEvents(() =>
        record(() =>
          runAsHousehold(A, () =>
            scopedTx(async (tx) => {
              const onTx = await tx.category.count();
              const onGlobal = await db.category.count();
              return { onTx, onGlobal };
            }),
          ),
        ),
      ),
    );
    expect(result).toEqual({ onTx: COUNT_A, onGlobal: COUNT_A });
    expect(decisions.map((d) => d.decision)).toContain("global-client-in-scoped-tx");
    expect(eventKeys(events)).toEqual(["rls.global_client_in_tx Category.count"]);
    // Pool max is 2: the outer tx holds one connection, the global op takes the
    // other: and completes (no deadlock).
    expect(new Set(log.map((e) => e.conn)).size).toBe(2);
  });

  it("detached work started inside the tx and finishing after COMMIT falls back to per-op scope (no 'transaction closed')", async () => {
    decisions.length = 0;
    let late: Promise<number> | undefined;
    await runAsHousehold(A, () =>
      scopedTx(async (tx) => {
        late = sleep(50).then(() => db.category.count());
        return tx.category.count();
      }),
    );
    await expect(late).resolves.toBe(COUNT_A);
    expect(decisions.at(-1)?.decision).toBe("scoped");
  });
});

// ── transaction identity and array-form ───────────────────────────
describe("only THE scopedTransaction's tx is sanctioned; array-form is refused", () => {
  it("array-form $transaction on the scoped client throws RlsArrayTransactionError", async () => {
    await expect(
      runAsHousehold(A, () => db.$transaction([db.category.count()])),
    ).rejects.toBeInstanceOf(RlsArrayTransactionError);
  });

  it("a raw interactive $transaction (outside scopedTransaction) is unscoped: 0 rows, reported", async () => {
    decisions.length = 0;
    // The subject is the LAX path (runs bare, 0 rows), so strict is off here.
    const { result: n, events } = await withRlsStrictDisabled(() =>
      expectRlsEvents(() =>
        runAsHousehold(A, () => db.$transaction(async (tx) => tx.category.count())),
      ),
    );
    expect(n).toBe(0);
    expect(decisions).toEqual([
      { model: "Category", operation: "count", decision: "raw-transaction-unscoped" },
    ]);
    expect(events.map((e) => e.event)).toEqual(["rls.unscoped_query"]);
  });

  it("a DIFFERENT interactive tx opened INSIDE a scopedTransaction callback is not sanctioned by the frame", async () => {
    decisions.length = 0;
    const lax = await withRlsStrictDisabled(() =>
      expectRlsEvents(() =>
        runAsHousehold(A, () =>
          scopedTx(async () => db.$transaction(async (tx) => tx.category.count())),
        ),
      ),
    );
    expect(lax.result).toBe(0);
    expect(decisions.at(-1)?.decision).toBe("raw-transaction-unscoped");
    expect(lax.events.map((e) => e.event)).toContain("rls.unscoped_query");
    const strict = await withRlsStrict(() =>
      expectRlsEvents(() =>
        expect(
          runAsHousehold(A, () =>
            scopedTx(async () => db.$transaction(async (tx) => tx.category.count())),
          ),
        ).rejects.toBeInstanceOf(RlsUnscopedQueryError),
      ),
    );
    expect(strict.events.map((e) => e.event)).toContain("rls.unscoped_query");
  });
});

// ── a no-scope transaction runs (logged), throws only in strict ─
describe("scopedTransaction with no scope", () => {
  it("runs, logs rls.unscoped_query with reason no-scope-tx, and throws only under RLS_STRICT_TEST=1", async () => {
    const warn = vi.spyOn(logger, "warn");
    const lax = await withRlsStrictDisabled(() =>
      expectRlsEvents(() =>
        expect(scopedTx(async (tx) => tx.currency.count())).resolves.toEqual(expect.any(Number)),
      ),
    );
    expect(warn).toHaveBeenCalledWith(
      expect.objectContaining({
        event: "rls.unscoped_query",
        operation: "$transaction",
        reason: "no-scope-tx",
      }),
      expect.any(String),
    );
    expect(eventKeys(lax.events)).toContain("rls.unscoped_query $raw.$transaction (no-scope-tx)");
    warn.mockRestore();
    const strict = await withRlsStrict(() =>
      expectRlsEvents(() =>
        expect(scopedTx(async (tx) => tx.currency.count())).rejects.toBeInstanceOf(
          RlsUnscopedQueryError,
        ),
      ),
    );
    expect(eventKeys(strict.events)).toContain(
      "rls.unscoped_query $raw.$transaction (no-scope-tx)",
    );
  });
});

// ── runUnscoped ────────────────────────────────────────────────
describe("runUnscoped(reason, fn) is the one sanctioned unscoped path", () => {
  it("global / deny-all / custom tables run, logged at debug with the reason: never as rls.unscoped_query", async () => {
    const warn = vi.spyOn(logger, "warn");
    const debug = vi.spyOn(logger, "debug");
    await runUnscoped("currency-sync", () => db.currency.findMany());
    await runUnscoped("currency-sync", () => scopedTx(async (tx) => tx.currency.count()));
    expect(warn).not.toHaveBeenCalledWith(
      expect.objectContaining({ event: "rls.unscoped_query" }),
      expect.anything(),
    );
    expect(debug).toHaveBeenCalledWith(
      expect.objectContaining({
        event: "rls.unscoped_sanctioned",
        reason: "currency-sync",
        model: "Currency",
      }),
      expect.any(String),
    );
    warn.mockRestore();
    debug.mockRestore();
  });

  it("a household-classed model THROWS, and so does raw SQL (its tables cannot be checked)", async () => {
    await expect(runUnscoped("job-sweep", () => db.category.count())).rejects.toBeInstanceOf(
      RlsUnscopedTargetError,
    );
    await expect(runUnscoped("job-sweep", () => db.$queryRaw`SELECT 1`)).rejects.toBeInstanceOf(
      RlsUnscopedTargetError,
    );
  });

  it("each reason reaches ONLY its own models, even where another is a class runUnscoped accepts", async () => {
    await expect(runUnscoped("currency-sync", () => db.currency.count())).resolves.toEqual(expect.any(Number));
    // User, AuditLog (custom) and PasswordResetToken (deny-all) are accepted classes, but not this reason's tables.
    const refused: (() => Promise<unknown>)[] = [
      () => runUnscoped("currency-sync", () => db.user.count()),
      () => runUnscoped("currency-sync", () => scopedTx(async (tx) => tx.user.count())),
      () => runUnscoped("currency-sync", () => db.passwordResetToken.count()),
      // These two reach nothing directly: every table their paths touch is behind a definer.
      () => runUnscoped("auth-pre-household", () => db.user.count()),
      () => runUnscoped("job-sweep", () => db.currency.count()),
    ];
    for (const op of refused) await expect(op()).rejects.toBeInstanceOf(RlsUnscopedTargetError);
  });
});

// ── sanctioned raw statements: definers and the health probe ──
describe("callDefiner and the health probe are sanctioned, never rls.unscoped_query", () => {
  const PROBE_FN = "households_for_sweep";
  it("callDefiner with no household runs bare, logged at debug with its name: not unscoped, even under RLS_STRICT_TEST", async () => {
    const warn = vi.spyOn(logger, "warn");
    const debug = vi.spyOn(logger, "debug");
    const prior = process.env.RLS_STRICT_TEST;
    process.env.RLS_STRICT_TEST = "1";
    try {
      decisions.length = 0;
      const rows = await callDefinerOn<{ household_id: string }>(() => db as never, PROBE_FN);
      expect(rows.map((r) => r.household_id)).toEqual(expect.arrayContaining([HH_A, HH_B]));
      expect(decisions.map((d) => d.decision)).toEqual(["unscoped-sanctioned"]);
      expect(debug).toHaveBeenCalledWith(
        expect.objectContaining({ event: "rls.definer_call", name: PROBE_FN }),
        expect.any(String),
      );
      expect(warn).not.toHaveBeenCalledWith(
        expect.objectContaining({ event: "rls.unscoped_query" }),
        expect.anything(),
      );
    } finally {
      if (prior === undefined) delete process.env.RLS_STRICT_TEST;
      else process.env.RLS_STRICT_TEST = prior;
      warn.mockRestore();
      debug.mockRestore();
    }
  });

  it("callDefiner under a household runs scoped (the definer sees the setting), and joins an open scopedTransaction", async () => {
    // A definer that asserts its scope is the proof: it refuses any household but the one it sees.
    decisions.length = 0;
    await expect(
      runAsHousehold(A, () => callDefinerOn(() => db as never, "anonymize_household_users", HH_A)),
    ).resolves.toEqual([]); // A has no members
    expect(decisions.map((d) => d.decision)).toEqual(["scoped"]);
    await expect(
      runAsHousehold(A, () => callDefinerOn(() => db as never, "anonymize_household_users", HH_B)),
    ).rejects.toThrow(/not the scoped household/);

    decisions.length = 0;
    const { result, log } = await record(() =>
      runAsHousehold(B, () =>
        scopedTx(async () => callDefinerOn(() => db as never, "anonymize_household_users", HH_B)),
      ),
    );
    expect(result).toEqual([]);
    // [set_config on tx, the definer call on tx]: both inside THE transaction.
    expect(decisions.map((d) => d.decision)).toEqual(["in-scoped-tx", "in-scoped-tx"]);
    expect(splitTx(log)).toHaveLength(1);
  });

  it("names off the allowlist, and a wrong arity, are refused before any SQL is sent", async () => {
    await expect(
      callDefinerOn(() => db as never, "pg_sleep" as unknown as "households_for_sweep"),
    ).rejects.toBeInstanceOf(RlsUnknownDefinerError);
    await expect(
      callDefinerOn(() => db as never, "session_scope", ...([] as unknown as [string])),
    ).rejects.toBeInstanceOf(RlsUnknownDefinerError);
  });

  it("the health probe's SELECT 1 is sanctioned: no unscoped report, even under RLS_STRICT_TEST", async () => {
    const warn = vi.spyOn(logger, "warn");
    const prior = process.env.RLS_STRICT_TEST;
    process.env.RLS_STRICT_TEST = "1";
    try {
      decisions.length = 0;
      await expect(runHealthProbeOn(() => db as never)).resolves.toBeUndefined();
      expect(decisions.map((d) => d.decision)).toEqual(["unscoped-sanctioned"]);
      expect(warn).not.toHaveBeenCalledWith(
        expect.objectContaining({ event: "rls.unscoped_query" }),
        expect.anything(),
      );
      // Control: the same statement WITHOUT the sanction is reported (and thrown).
      const control = await expectRlsEvents(() =>
        expect(db.$queryRawUnsafe("SELECT 1")).rejects.toBeInstanceOf(RlsUnscopedQueryError),
      );
      expect(eventKeys(control.events)).toEqual([
        "rls.unscoped_query $raw.$queryRawUnsafe (no-scope)",
      ]);
    } finally {
      if (prior === undefined) delete process.env.RLS_STRICT_TEST;
      else process.env.RLS_STRICT_TEST = prior;
      warn.mockRestore();
    }
  });
});

// ── captured scope for detached work ───────────────────────────
describe("captureScope/withCapturedScope keep detached work in its household", () => {
  it("a query 1 s after the 'request' has ended still sees the captured household, with no resolver in play", async () => {
    let requestLive = true;
    registerRequestScopeResolver(async () => (requestLive ? A : null));
    try {
      const captured = await captureScope();
      requestLive = false; // the response has returned; the resolver now yields nothing
      await sleep(1000);
      // Uncaptured: unscoped: the lax path is the subject, so strict is off for this op.
      const uncaptured = await withRlsStrictDisabled(() =>
        expectRlsEvents(() => db.category.count()),
      );
      expect(uncaptured.result).toBe(0);
      expect(eventKeys(uncaptured.events)).toEqual([
        "rls.unscoped_query Category.count (no-scope)",
      ]);
      await expect(withCapturedScope(captured, () => db.category.count())).resolves.toBe(COUNT_A);
    } finally {
      clearRequestScopeResolverForTests();
    }
  });
});

describe("bindScopedAfter and scopedBatch", () => {
  it("an after-response callback keeps the household of the request that scheduled it", async () => {
    const scheduled: (() => Promise<void>)[] = [];
    const scopedAfter = bindScopedAfter((fn) => void scheduled.push(fn));
    let seen = -1;
    let live = true;
    registerRequestScopeResolver(async () => (live ? A : null));
    try {
      scopedAfter(async () => {
        seen = await db.category.count();
      });
      await sleep(5);
      live = false;
      await scheduled[0]();
      expect(seen).toBe(COUNT_A);
    } finally {
      clearRequestScopeResolverForTests();
    }
  });

  it("scopedBatch runs its ops in order, on one transaction, and returns them positionally", async () => {
    const [n, hh] = await runAsHousehold(A, () =>
      scopedBatch([
        (tx) => tx.category.count(),
        (tx) => tx.$queryRaw<{ hh: string }[]>`SELECT current_setting('app.current_household_id', true) AS hh`,
      ]),
    );
    expect(n).toBe(COUNT_A);
    expect(hh[0].hh).toBe(HH_A);
  });

  it("a scoped create that omits householdId is stamped with the scope's, by the column default", async () => {
    await runAsHousehold(A, () =>
      scopedTx(async (tx) => {
        const row = await tx.category.create({ data: { name: "defaulted" } as never });
        expect(row.householdId).toBe(HH_A);
        throw new Error("roll back");
      }),
    ).catch((e: Error) => expect(e.message).toBe("roll back"));
  });
});

// ── nested transaction for a DIFFERENT household throws ────────
describe("nesting across households is refused", () => {
  it("scopedTransaction(B) inside an open scopedTransaction(A) throws; the same household joins", async () => {
    await expect(
      runAsHousehold(A, () =>
        scopedTx(async () => runAsHousehold(B, () => scopedTx(async (tx) => tx.category.count()))),
      ),
    ).rejects.toBeInstanceOf(RlsScopeConflictError);
    const joined = await runAsHousehold(A, () =>
      scopedTx(async (outer) =>
        runAsHousehold(A, () => scopedTx(async (inner) => inner === outer)),
      ),
    );
    expect(joined).toBe(true);
  });

  it("withHouseholdScope(B) inside a runtime scopedTransaction(A) throws", async () => {
    await expect(
      runAsHousehold(A, () =>
        scopedTransaction(async () =>
          withHouseholdScope(HH_B, async (tx) => tx.currency.count()),
        ),
      ),
    ).rejects.toBeInstanceOf(RlsScopeConflictError);
  });
});

// ── pooling safety ────────────────────────────────────────────────────
describe("pooling safety (pool max 2, interleaved households)", () => {
  it("400 interleaved concurrent ops (A / B / unscoped): no op ever sees another household's setting or rows", async () => {
    const N = 400;
    const jobs = Array.from({ length: N }, (_, i) => {
      const kind = i % 5 === 4 ? "none" : i % 2 === 0 ? "A" : "B";
      const run = async () => {
        await sleep(Math.random() * 3);
        if (i % 3 === 0) {
          const r = await db.$queryRaw<
            { hh: string | null; n: number }[]
          >`SELECT nullif(current_setting('app.current_household_id', true), '') AS hh, (SELECT count(*)::int FROM "Category") AS n`;
          return { kind, hh: r[0].hh, n: r[0].n, rowsHh: [] as string[] };
        }
        const rows = await db.category.findMany({ select: { householdId: true } });
        return { kind, hh: null, n: rows.length, rowsHh: rows.map((x) => x.householdId) };
      };
      if (kind === "A") return runAsHousehold(A, run);
      if (kind === "B") return runAsHousehold(B, run);
      return run();
    });
    // The "none" jobs are the subject: under the LAX path they must run bare and
    // see nothing, so strict is off and their reports are collected, not failed.
    const {
      result: { result, log },
      events,
    } = await withRlsStrictDisabled(() => expectRlsEvents(() => record(() => Promise.all(jobs))));
    // Exactly the unscoped jobs are reported: no scoped op ever is.
    expect(events.map((e) => e.event)).toEqual(Array(N / 5).fill("rls.unscoped_query"));
    let bad = 0;
    for (const r of result) {
      const want = r.kind === "A" ? HH_A : r.kind === "B" ? HH_B : null;
      const wantN = r.kind === "A" ? COUNT_A : r.kind === "B" ? COUNT_B : 0;
      if (r.n !== wantN) bad++;
      if (r.rowsHh.some((h) => h !== want)) bad++;
      if (r.hh !== null && r.hh !== want) bad++;
    }
    expect(bad).toBe(0);
    const open = new Map<number, boolean>();
    let stray = 0;
    for (const e of log) {
      if (/^BEGIN/i.test(e.sql)) open.set(e.conn, true);
      else if (/^(COMMIT|ROLLBACK)/i.test(e.sql)) open.set(e.conn, false);
      else if (/set_config/.test(e.sql) && !open.get(e.conn)) stray++;
    }
    expect(stray).toBe(0);
  });

  it("an unscoped write fails WITH CHECK; a scoped write to the OTHER household is rejected", async () => {
    // The subject is the DATABASE's refusal, so the op must reach it: strict
    // (which would refuse it in-process first) is off for this op only.
    const unscoped = await withRlsStrictDisabled(() =>
      expectRlsEvents(() =>
        expect(
          db.category.create({ data: { householdId: HH_A, name: `scope probe ${SUFFIX}` } }),
        ).rejects.toThrow(/row-level security|violates/i),
      ),
    );
    expect(eventKeys(unscoped.events)).toEqual(["rls.unscoped_query Category.create (no-scope)"]);
    await expect(
      runAsHousehold(A, () =>
        db.category.create({ data: { householdId: HH_B, name: `scope probe ${SUFFIX}` } }),
      ),
    ).rejects.toThrow(/row-level security|violates/i);
  });
});

// ── pool exhaustion on the second-connection path () ───────
describe("pool exhaustion: a global-client op inside scopedTransaction never hangs silently", () => {
  it("runtime pool config at max 2: one tx completes; two or more concurrent txs deadlock on the pool and ALL fail with P2028 at Prisma's 2 s start wait: the pool then recovers", async () => {
    const cfg = runtimePoolConfig();
    expect(cfg.connectionTimeoutMillis).toBeGreaterThan(0); // the pool's own backstop is armed
    const tightPool = new Pool({ ...cfg, max: 2 });
    const tightBase = new PrismaClient({ adapter: new PrismaPg(tightPool) });
    const tight = createScopedClient(tightBase);
    const tightTx = bindScopedTransaction(() => tight as never);
    // Every tx's second-connection op IS the subject (, the deadlock shape):
    // its `rls.global_client_in_tx` report is collected, not failed.
    // …and the strict THROW is off for the same reason: the throw is what
    // PREVENTS the deadlock in the lane, so proving the deadlock's shape
    // requires letting the op through.
    //
    // The deadlock only forms if every tx holds its connection BEFORE any tx
    // asks for its second one. A sleep cannot promise that ordering: on a fast
    // runner one tx finished its second-connection op before the next tx had
    // started, and the burst settled `fulfilled` (twice, in CI). So the
    // burst is ordered by a BARRIER, in memory: it needs no connection: no tx
    // issues its second-connection op until all n have checked in. A tx checks
    // in when its first op has run on its own connection, or when it settles
    // without getting that far: with n above the pool size the extra txs
    // never get a connection to start on (they fail at the start wait, P2028),
    // and waiting for them to "hold" one would wait forever.
    const burst = async (n: number) => {
      let pending = n;
      let release!: () => void;
      const everyTxCheckedIn = new Promise<void>((resolve) => (release = resolve));
      const checkIn = () => {
        pending -= 1;
        if (pending === 0) release();
      };
      const { result } = await withRlsStrictDisabled(() =>
        expectRlsEvents(() =>
          Promise.allSettled(
            Array.from({ length: n }, () => {
              let checkedIn = false;
              const checkInOnce = () => {
                if (checkedIn) return;
                checkedIn = true;
                checkIn();
              };
              return runAsHousehold(A, () =>
                tightTx(async (tx) => {
                  await tx.category.count(); // holds this tx's connection
                  checkInOnce();
                  await everyTxCheckedIn;
                  return tight.category.count(); // needs a SECOND connection
                }),
              ).finally(checkInOnce); // settled without holding one
            }),
          ),
        ),
      );
      return result;
    };
    const watchdog = <T>(p: Promise<T>) =>
      Promise.race([p, sleep(20_000).then(() => "DEADLOCK: no settle within 20 s" as const)]);
    try {
      // Headroom: 1 tx + its second connection fits in 2.
      const one = await watchdog(burst(1));
      expect(one).toEqual([{ status: "fulfilled", value: COUNT_A }]);

      // Every connection held by a tx that waits for another: a genuine
      // deadlock. It is broken by Prisma's transaction-start wait (maxWait,
      // default 2 s → P2028), not by luck: and it takes EVERY tx down with it.
      // n = 2: both txs hold a connection; both second-connection ops wait
      // out one start window. n = 4: the two txs that never got a connection
      // fail at their own start wait first, then the two holders' ops wait
      // out theirs: two windows (measured ~1.6 s and ~3.2 s locally).
      for (const n of [2, 4]) {
        const t0 = Date.now();
        const settled = await watchdog(burst(n));
        expect(settled).not.toBe("DEADLOCK: no settle within 20 s");
        const results = settled as PromiseSettledResult<number>[];
        expect(Date.now() - t0).toBeLessThan(10_000);
        for (const r of results) {
          expect(r.status).toBe("rejected");
          const err = (r as PromiseRejectedResult).reason as { code?: string; message?: string };
          expect(err.code).toBe("P2028");
          expect(err.message).toMatch(/Unable to start a transaction in the given time/);
        }
      }

      // Nothing is wedged: the pool serves normally afterwards.
      await expect(watchdog(burst(1))).resolves.toEqual([{ status: "fulfilled", value: COUNT_A }]);
    } finally {
      await tightBase.$disconnect().catch(() => {});
      await tightPool.end().catch(() => {});
    }
  }, 60_000);
});
