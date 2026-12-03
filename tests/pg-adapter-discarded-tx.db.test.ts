/**
 * A DISCARDED TRANSACTION NEVER GOES BACK TO THE POOL OPEN.
 *
 * Per-op scope means per-op transactions, so a busy pool meets Prisma's 2 s start wait
 * (`maxWait`, P2028) sooner. When a start is given up on and its connection arrives late, Prisma
 * discards it by calling the adapter's `rollback()`. In adapter-pg 7.3, where this was found,
 * that only RELEASED the connection, still inside the transaction its BEGIN had opened: the next
 * bare statement on it ran uncommitted, invisible to every other connection, and was lost. We
 * carried a wrapper that sent the ROLLBACK. Adapter-pg 7.10 passes this test bare, so the
 * wrapper is gone and the test stays: it is what says a future version is safe to move to.
 *
 * Builds the client exactly as `prisma.ts` does, with the pool's `max` overridden to 1 so its
 * one connection can be held.
 */
import { randomBytes } from "node:crypto";

import { PrismaPg } from "@prisma/adapter-pg";
import pg, { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PrismaClient } from "../src/generated/prisma/client";
import { runtimePoolConfig } from "../src/prisma";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("runtime adapter: a transaction Prisma discards (P2028) is rolled back before its connection is pooled again", () => {
  const cfg = runtimePoolConfig();
  const pool = new Pool({ ...cfg, max: 1 });
  const client = new PrismaClient({ adapter: new PrismaPg(pool) });
  const probe = new pg.Client({ connectionString: cfg.connectionString });
  // A scratch table the runtime role may write bare, staged through the owner
  // connection and dropped after (the app's own tables all sit behind RLS).
  const owner = new pg.Client({ connectionString: process.env.DATABASE_URL });
  const table = `pg_adapter_probe_${randomBytes(4).toString("hex")}`;

  beforeAll(async () => {
    await probe.connect();
    await owner.connect();
    const role = new URL(cfg.connectionString!).username;
    await owner.query(`CREATE TABLE public.${table} (marker text)`);
    await owner.query(`GRANT SELECT, INSERT ON public.${table} TO ${role}`);
  });
  afterAll(async () => {
    await owner.query(`DROP TABLE IF EXISTS public.${table}`).catch(() => {});
    await owner.end().catch(() => {});
    await probe.end().catch(() => {});
    await client.$disconnect().catch(() => {});
    await pool.end().catch(() => {});
  });

  it("the start waits past maxWait → P2028; the connection then returns idle, and the next bare write on it is visible to another connection", async () => {
    // The pool's only connection, busy: the next transaction start must wait for it.
    const held = await pool.connect();
    const pid = (await held.query<{ pid: number }>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid;

    // The scoped op's own shape (`db-scope.ts`): a two-statement batch transaction.
    const started = client
      .$transaction([
        client.$executeRaw`SELECT set_config('app.current_household_id', 'pg-adapter-probe', true)`,
        client.$queryRaw`SELECT 1`,
      ])
      .then(
        () => ({ code: "committed" }),
        (e: { code?: string }) => ({ code: e.code }),
      );
    expect(await started).toEqual({ code: "P2028" }); // waited out Prisma's 2 s start window

    // Now the discarded start gets the connection, runs BEGIN, and is "rolled back".
    held.release();
    for (let i = 0; i < 100 && !(pool.idleCount === 1 && pool.waitingCount === 0); i++) await sleep(50);
    expect(pool.idleCount, "the discarded start never handed its connection back").toBe(1);

    const state = await probe.query<{ state: string }>("SELECT state FROM pg_stat_activity WHERE pid = $1", [pid]);
    expect(state.rows[0]?.state, "the pooled connection is still inside the discarded transaction").toBe("idle");

    // The next bare statement on that connection is committed, so every other one sees it.
    await client.$executeRawUnsafe(`INSERT INTO public.${table} (marker) VALUES ('after-the-discarded-start')`);
    const seen = await probe.query(`SELECT 1 FROM public.${table}`);
    expect(seen.rowCount, "a bare write after the discarded start is invisible to other connections").toBe(1);
  }, 30_000);
});
