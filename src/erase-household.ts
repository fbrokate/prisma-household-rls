/**
 * Right-to-erasure. The order is load-bearing:
 *
 *   1. destroy the household's keys and write the attestation naming them, in one transaction
 *      and BEFORE the delete: after it there is nothing left to attest;
 *   2. anonymise the household's users (a definer: the User policy reaches only the caller's
 *      own row), keeping the rows as audit stubs;
 *   3. DELETE Household. Every other row goes with it, by cascade.
 *
 * Step 3 is one statement BECAUSE every model with a household cascades from it, which lint
 * rule R8 enforces the day a model is created rather than the day somebody asks to be erased.
 */
import { anonymizeHouseholdUsers } from "./app-private";
import { invalidateRequestScopeForUsers, runAsHousehold, scopedTransaction } from "./db-scope";

export interface ErasureResult {
  keysDestroyed: string[];
  usersAnonymized: string[];
}

export async function eraseHousehold(householdId: string): Promise<ErasureResult> {
  const result = await runAsHousehold({ householdId, userId: null, source: "job" }, () =>
    scopedTransaction(async (tx) => {
      const keys = await tx.householdKey.findMany({ select: { id: true }, orderBy: { version: "asc" } });
      const keysDestroyed = keys.map((k) => k.id);
      await tx.householdKey.deleteMany({});
      await tx.auditLog.create({
        data: { householdId, action: "HOUSEHOLD_ERASED", metadata: { keysDestroyed } },
      });
      const usersAnonymized = await anonymizeHouseholdUsers(householdId);
      await tx.household.delete({ where: { id: householdId } });
      return { keysDestroyed, usersAnonymized };
    }),
  );
  invalidateRequestScopeForUsers(result.usersAnonymized);
  return result;
}
