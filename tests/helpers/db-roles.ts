/**
 * Raw role connections. `withAppConnection` is a bare `pg` connection as the runtime role,
 * with NO household setting and none of the Prisma extension in the way: the purest form of
 * "what can the restricted role see with no scope?". Every statement runs inside a transaction
 * that is ROLLED BACK, so a probe that unexpectedly succeeds leaves nothing behind.
 */
import { Client } from "pg";

export class AppRoleUnavailableError extends Error {}

function appUrl(): string {
  const url = process.env.APP_DATABASE_URL;
  if (!url) {
    throw new AppRoleUnavailableError(
      "[db-roles] APP_DATABASE_URL is not set: these suites must run as the restricted role.",
    );
  }
  return url;
}

/** The runtime role's name, from `APP_DATABASE_URL`. */
export function appRoleName(): string {
  return decodeURIComponent(new URL(appUrl()).username);
}

export interface AppTx {
  /** Run one statement. Returns rows, or the Postgres error (never throws for SQL errors). */
  q<R = Record<string, unknown>>(
    sql: string,
    params?: unknown[],
  ): Promise<{ rows: R[]; error?: PgError }>;
}

export interface PgError {
  code?: string;
  message: string;
}

/**
 * Run `fn` on a fresh runtime-role connection inside BEGIN … ROLLBACK. Each `q`
 * runs under a SAVEPOINT so one refused statement does not abort the rest.
 * `gucs` (optional) sets transaction-local settings first, exactly as the
 * scope extension does (`set_config(…, true)`).
 */
export async function withAppConnection<T>(
  fn: (tx: AppTx) => Promise<T>,
  gucs: Record<string, string> = {},
): Promise<T> {
  const client = new Client({ connectionString: appUrl() });
  await client.connect();
  try {
    await client.query("BEGIN");
    for (const [k, v] of Object.entries(gucs)) {
      await client.query("SELECT set_config($1, $2, true)", [k, v]);
    }
    let n = 0;
    const tx: AppTx = {
      async q(sql, params = []) {
        const sp = `rls_probe_${++n}`;
        await client.query(`SAVEPOINT ${sp}`);
        try {
          const res = await client.query(sql, params as unknown[]);
          await client.query(`RELEASE SAVEPOINT ${sp}`);
          return { rows: res.rows };
        } catch (err) {
          await client.query(`ROLLBACK TO SAVEPOINT ${sp}`);
          const e = err as { code?: string; message?: string };
          return { rows: [], error: { code: e.code, message: e.message ?? String(err) } };
        }
      },
    };
    return await fn(tx);
  } finally {
    await client.query("ROLLBACK").catch(() => undefined);
    await client.end();
  }
}

/** A bare owner (`DATABASE_URL`) connection inside BEGIN … ROLLBACK for catalog scratch work. */
export async function withOwnerConnection<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("[db-roles] DATABASE_URL is not set");
  const client = new Client({ connectionString: url });
  await client.connect();
  try {
    await client.query("BEGIN");
    return await fn(client);
  } finally {
    await client.query("ROLLBACK").catch(() => undefined);
    await client.end();
  }
}

/** Quote a SQL identifier. */
export function ident(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}
