/**
 * `withHouseholdScope`: the one-call form. Run `fn` inside an interactive transaction whose
 * connection carries the transaction-local household setting, so every query issued through
 * `tx` is RLS-scoped to `householdId`.
 *
 * Why transaction-local (`set_config(..., true)`): the setting is reset when the transaction
 * commits or rolls back, so it NEVER leaks across pooled connections. A session-level `SET`
 * on a pooled connection would bleed one household's scope into the next checkout, which is
 * the bug this design forbids.
 *
 * ON `FORCE ROW LEVEL SECURITY`, because it is easy to over-read: a role with `rolbypassrls`
 * or `rolsuper` bypasses RLS even under FORCE. FORCE only removes the implicit exemption of a
 * NON-bypassing table owner. The enforcement that counts is "the app connects as a role that
 * cannot bypass", and that is what the tests prove.
 */
import { currentScope, runAsHousehold, scopedTransaction, type ScopedTransactionOptions } from "./db-scope";
import type { Prisma } from "./generated/prisma/client";

export async function withHouseholdScope<T>(
  householdId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
  options?: ScopedTransactionOptions,
): Promise<T> {
  const ambient = await currentScope();
  const userId = ambient?.householdId === householdId ? ambient.userId : null;
  return runAsHousehold({ householdId, userId, source: "explicit" }, () => scopedTransaction(fn, options));
}
