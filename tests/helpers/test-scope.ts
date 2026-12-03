/** Scope plumbing for the lane, which runs with `RLS_STRICT_TEST=1`. */
import { runAsHousehold } from "../../src/db-scope";

/** Run `fn` scoped to `householdId`: the explicit frame a worker would use. */
export function asHousehold<T>(
  householdId: string,
  fn: () => Promise<T>,
  opts: { userId?: string | null } = {},
): Promise<T> {
  return runAsHousehold({ householdId, userId: opts.userId ?? null, source: "explicit" }, fn);
}

async function withStrict<T>(value: string, fn: () => Promise<T>): Promise<T> {
  const prior = process.env.RLS_STRICT_TEST;
  process.env.RLS_STRICT_TEST = value;
  try {
    return await fn();
  } finally {
    if (prior === undefined) delete process.env.RLS_STRICT_TEST;
    else process.env.RLS_STRICT_TEST = prior;
  }
}

/** Strict OFF: ONLY for a test whose subject is the unscoped path itself. */
export const withRlsStrictDisabled = <T>(fn: () => Promise<T>): Promise<T> => withStrict("0", fn);
export const withRlsStrict = <T>(fn: () => Promise<T>): Promise<T> => withStrict("1", fn);
