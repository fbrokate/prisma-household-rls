/**
 * What the database catalog MUST say.
 *
 * The policy text comes from the generator's `canonicalPolicies()`, never from a second copy
 * here: two hand-maintained strings make the catalog test a spelling comparison, and the easier
 * one to edit wins. The independent reading is the one that cannot be generated: the PRIVILEGES
 * below, some of them written out by hand so they can disagree with a generator that forgot one.
 */
import {
  canonicalPolicies,
  PRIVILEGE_REVOKES,
  PRIVILEGE_REVOKES_CREDENTIAL,
  PRIVILEGE_REVOKES_LATER,
  type PolicySpec,
  type PrivilegeRevokes,
} from "../../scripts/rls-generate-sql";
import { USER_SECRET_COLUMNS, type RlsModelName } from "../../src/rls-registry";

export interface ExpectedPolicy {
  cmd: PolicySpec["command"];
  using: string | null;
  check: string | null;
}

const CANONICAL = canonicalPolicies();

/** The policy set a model must carry, or undefined when none is written down. */
export function expectedPoliciesFor(model: RlsModelName): readonly ExpectedPolicy[] | undefined {
  return CANONICAL[model]?.map((p) => ({ cmd: p.command, using: p.using ?? null, check: p.withCheck ?? null }));
}

/** Table-level writes the runtime role must NOT hold, after every migration has run. */
export const REVOKED_WRITES: PrivilegeRevokes = {
  ...PRIVILEGE_REVOKES,
  ...PRIVILEGE_REVOKES_CREDENTIAL,
  ...PRIVILEGE_REVOKES_LATER,
};

/** User column privileges it must NOT hold. The UPDATE rows are by hand, not from the generator. */
export const USER_COLUMN_REVOKES: readonly { column: string; privilege: "SELECT" | "UPDATE" }[] = [
  ...USER_SECRET_COLUMNS.map((column) => ({ column, privilege: "SELECT" as const })),
  { column: "householdId", privilege: "UPDATE" },
  { column: "hashedPassword", privilege: "UPDATE" },
  { column: "failedLoginAttempts", privilege: "UPDATE" },
  { column: "lockedUntil", privilege: "UPDATE" },
];

export const DEFINER_SCHEMA = "app_private";
export const DEFINER_SEARCH_PATH = "pg_catalog, public";
export const APP_RLS_FUNCTIONS = ["hh", "uid", "mode", "visible", "assert_same_household", "enforce_app_privileges"] as const;
