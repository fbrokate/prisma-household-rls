/**
 * The runtime Prisma clients.
 *
 *  - `prisma`: THE client for application code. It is the base client wrapped in the scope
 *    extension (`db-scope.ts`): every model and raw op runs with the household settings
 *    applied transaction-locally on its own connection.
 *  - `unscopedBasePrisma`: the same pool with NO extension. Only the scope machinery itself
 *    may use it. ESLint bans importing it anywhere else.
 *
 * Both share one pool, in a process-global slot: one pool per process even when a bundler
 * builds two module graphs or a dev server hot-reloads this file.
 */
import { PrismaPg } from "@prisma/adapter-pg";
import { Pool, type PoolConfig } from "pg";

import { createScopedClient } from "./db-scope";
import { PrismaClient } from "./generated/prisma/client";
import { logger } from "./logger";
import { USER_SECRET_COLUMNS } from "./rls-registry";

const BASE_KEY = Symbol.for("household-rls.prisma.base");
const SCOPED_KEY = Symbol.for("household-rls.prisma.scoped");
const POOL_KEY = Symbol.for("household-rls.prisma.pool");
type ClientSlots = { [BASE_KEY]?: PrismaClient; [SCOPED_KEY]?: PrismaClient; [POOL_KEY]?: Pool };
const clientSlots = globalThis as unknown as ClientSlots;

/**
 * Per-op scope holds a connection for BEGIN / set_config / op / COMMIT, so an app needs a
 * larger pool than it did before. 20 replaced 10 where this ran.
 */
export const DEFAULT_DB_POOL_MAX = 20;

/** `DB_POOL_MAX`, validated. A typo must not silently size the pool. */
export function resolveDbPoolMax(raw: string | undefined = process.env.DB_POOL_MAX): number {
  if (raw === undefined || raw.trim() === "") return DEFAULT_DB_POOL_MAX;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) throw new Error(`DB_POOL_MAX must be a positive integer (got "${raw}")`);
  return n;
}

/**
 * The runtime pool's configuration. Exported so the pool-exhaustion proof runs against the
 * SAME timeouts the app ships with (only `max` overridden).
 *
 * `APP_DATABASE_URL` (the restricted role) ONLY. There is deliberately no fallback to
 * `DATABASE_URL`: that is the owner, it bypasses RLS, and a missing variable must never
 * silently run requests as the one role no policy applies to. Check it at boot; it does not
 * throw here because a build step may load this module with no database in its environment.
 */
export function runtimePoolConfig(env: NodeJS.ProcessEnv = process.env): PoolConfig {
  return {
    connectionString: env.APP_DATABASE_URL,
    max: resolveDbPoolMax(env.DB_POOL_MAX),
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  };
}

/** Call once at server boot. */
export function assertRuntimeDatabaseConfigured(env: NodeJS.ProcessEnv = process.env): void {
  if (!env.APP_DATABASE_URL) {
    throw new Error("APP_DATABASE_URL is not set: the app must connect as the restricted role, never as the owner.");
  }
}

/**
 * The client-level `omit` that makes the User column revoke safe.
 *
 * Postgres column privileges only bite once the TABLE-level SELECT is revoked, and a default
 * Prisma read selects EVERY column, so without this the revoke would fail every request that
 * touches a user. `omit` removes the secret columns from every default selection and every
 * nested include. It does not restrict writes. The single reader is
 * `app_private.auth_user_by_email`.
 */
export const USER_SECRET_OMIT = Object.freeze(
  Object.fromEntries(USER_SECRET_COLUMNS.map((c) => [c, true])),
) as { readonly [K in (typeof USER_SECRET_COLUMNS)[number]]: true };

function createBaseClient(): PrismaClient {
  const pool = new Pool(runtimePoolConfig());
  clientSlots[POOL_KEY] = pool;
  pool.on("error", (err) => logger.error({ event: "db.pool_error", err: err.message }, "pool connection error"));
  return new PrismaClient({
    adapter: new PrismaPg(pool),
    omit: { user: USER_SECRET_OMIT },
  }) as unknown as PrismaClient;
}

/** The un-extended client. Scope machinery only. */
export const unscopedBasePrisma: PrismaClient =
  clientSlots[BASE_KEY] ?? (clientSlots[BASE_KEY] = createBaseClient());

/** The runtime client: every op is household-scoped. Query-only extension, so the type is unchanged. */
export const prisma: PrismaClient =
  clientSlots[SCOPED_KEY] ??
  (clientSlots[SCOPED_KEY] = createScopedClient(unscopedBasePrisma) as unknown as PrismaClient);

/** Close the client AND its pool, for a script or a test lane that is finished. Never from a server. */
export async function closeRuntimePrisma(): Promise<void> {
  await unscopedBasePrisma.$disconnect();
  const pool = clientSlots[POOL_KEY];
  if (pool && !pool.ended) await pool.end();
}
