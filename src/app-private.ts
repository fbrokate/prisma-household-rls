/**
 * Typed callers for the `app_private` SECURITY DEFINER functions: the only privileged paths
 * from the runtime role to rows its policies hide. Each is on the closed allowlist
 * `DEFINER_FUNCTIONS` (db-scope.ts), which the catalog test pins against `pg_proc`.
 */
import { callDefiner, callDefinerUnscoped } from "./db-scope";

/** The household of a signed-in user. Scope-free: the request resolver itself calls it. */
export async function sessionScope(userId: string): Promise<string | null> {
  const rows = await callDefinerUnscoped<{ household_id: string }>("session_scope", userId);
  return rows[0]?.household_id ?? null;
}

export interface Credential {
  id: string;
  email: string;
  hashed_password: string;
  household_id: string | null;
  failed_login_attempts: number;
  locked_until: Date | null;
}

/** The credential row, for login. The only reader of the secret columns. */
export async function authUserByEmail(email: string): Promise<Credential | null> {
  return (await callDefinerUnscoped<Credential>("auth_user_by_email", email))[0] ?? null;
}

export async function recordLoginFailure(
  userId: string,
  maxAttempts: number,
  lockoutSeconds: number,
): Promise<{ attempts: number; locked_until: Date | null } | null> {
  const rows = await callDefinerUnscoped<{ attempts: number; locked_until: Date | null }>(
    "auth_record_login_failure",
    userId,
    maxAttempts,
    lockoutSeconds,
  );
  return rows[0] ?? null;
}

/** Store the hash of a fresh token. True when the email belongs to a live member of a household. */
export async function issuePasswordReset(email: string, tokenHash: string, ttlSeconds: number): Promise<boolean> {
  return (await callDefinerUnscoped("password_reset_issue", email, tokenHash, ttlSeconds)).length > 0;
}

/** Single use, race-free. The user id, or null when the token is unknown, used or expired. */
export async function consumePasswordReset(tokenHash: string, newHash: string): Promise<string | null> {
  return (await callDefinerUnscoped<{ user_id: string }>("password_reset_consume", tokenHash, newHash))[0]?.user_id ?? null;
}

/** Shared reference data: the runtime role holds no write on the table, so this is the writer. */
export async function upsertCurrency(code: string, name: string, usdRate: string): Promise<void> {
  await callDefinerUnscoped("currency_upsert", code, name, usdRate);
}

/** An audit row with NO household (a login attempt). It cannot take a household, so it cannot forge one. */
export async function insertPreHouseholdAudit(id: string, action: string, metadata: unknown = null): Promise<void> {
  await callDefinerUnscoped("audit_log_insert", id, action, metadata === null ? null : JSON.stringify(metadata));
}

/** Household ids for a scheduled sweep. Each is then entered with `runAsHousehold`. Ids only, nothing else. */
export async function householdsForSweep(): Promise<string[]> {
  return (await callDefinerUnscoped<{ household_id: string }>("households_for_sweep")).map((r) => r.household_id);
}

/** Wipe every member of the household being erased. Asserts it is the scope's OWN household. */
export async function anonymizeHouseholdUsers(householdId: string): Promise<string[]> {
  return (await callDefiner<{ user_id: string }>("anonymize_household_users", householdId)).map((r) => r.user_id);
}
