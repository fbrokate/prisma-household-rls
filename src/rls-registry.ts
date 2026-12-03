/**
 * The RLS registry: every Prisma model, classified.
 *
 * `satisfies Record<Prisma.ModelName, RlsEntry>` makes this exhaustive at compile time: a
 * new model with no entry fails `tsc`, so no table can merge without someone deciding how
 * it is isolated. The registry is the single source for:
 *   - `scripts/rls-lint.ts`, which checks each classification is TRUE of the schema;
 *   - `scripts/rls-generate-sql.ts`, which turns it into policies, triggers and revokes;
 *   - the catalog test and the isolation suite, which check the live database against it;
 *   - the scope extension (`db-scope.ts`), whose `runUnscoped` refuses any model outside
 *     global / infra-open / deny-all / custom.
 *
 * CLASSES
 *   household       a direct, non-null `householdId`. Policy: visible("householdId").
 *   household-root  the Household row itself. Policy: visible(id).
 *   household-child reaches its household through `parent`. Its `householdId` is
 *                   denormalised and held equal to the parent's by a composite FK; then
 *                   the same policy as `household`. (A policy that joined to the parent
 *                   would be slower on every read and easy to get wrong.)
 *   user            reserved: a row owned by a user rather than a household.
 *   deny-all        RLS on, and the only policy is false for every session. Reached only
 *                   through a definer function. MAY carry a `householdId` whose ONLY
 *                   purpose is the erasure cascade (lint rule R2a).
 *   global          shared reference data: readable by all, written by none of them.
 *   infra-open      infrastructure keyed by something other than a household.
 *   custom          a hand-written policy; `justification` says what it is.
 *
 * SAME-HOUSEHOLD REFERENCES
 *   A household-child's reference to its `parent` is a COMPOSITE FK
 *   ([fk, householdId] -> [id, householdId]), so it cannot point across households. Every
 *   OTHER reference from a scoped model to a scoped model, optional or required, is listed
 *   in `sameHousehold` and enforced by the generic constraint trigger
 *   `app_rls.assert_same_household()`. Why a trigger and not another composite FK: a
 *   nullable FK with ON DELETE SET NULL cannot be composite with a non-null `householdId`
 *   (SET NULL would null both columns). Lint rule R7 fails when such a reference is
 *   neither composite nor listed. A reference to `User` is in scope too: `User` carries a
 *   householdId, so a stamp like `Account.ownerUserId` must name one of the household's own.
 *
 * TRANSITIONAL MARKERS
 *   `pendingDenormalisation` / `pendingIndex` let a migration stage a classification. Each
 *   names an owner and is self-sunsetting: the lint FAILS when a marker outlives the
 *   condition it excuses. None is in use here.
 */
import type { Prisma } from "./generated/prisma/client";

export type RlsClass =
  | "household"
  | "household-root"
  | "household-child"
  | "user"
  | "deny-all"
  | "global"
  | "infra-open"
  | "custom";

export type RlsModelName = Prisma.ModelName;

/** One same-household reference: the FK column on this model, and the model it points at. */
export interface SameHouseholdRef {
  fk: string;
  target: RlsModelName;
}

export interface RlsEntry {
  class: RlsClass;
  /** household-child only: the parent that carries the household, and the FK to it. */
  parent?: { model: RlsModelName; fk: string };
  /** Required for every class except household / household-child. */
  justification?: string;
  /** household-child: not yet fully denormalised (column / composite FK / index). The owner's name. */
  pendingDenormalisation?: string;
  /** household: no index leads with `householdId` yet. The owner's name. */
  pendingIndex?: string;
  /** household / household-child: non-composite references that must stay inside the household. */
  sameHousehold?: readonly SameHouseholdRef[];
}

const HH = { class: "household" } as const satisfies RlsEntry;

function hh(...sameHousehold: SameHouseholdRef[]): RlsEntry {
  return { class: "household", sameHousehold };
}

function child(model: RlsModelName, fk: string, ...sameHousehold: SameHouseholdRef[]): RlsEntry {
  return sameHousehold.length
    ? { class: "household-child", parent: { model, fk }, sameHousehold }
    : { class: "household-child", parent: { model, fk } };
}

function ref(fk: string, target: RlsModelName): SameHouseholdRef {
  return { fk, target };
}

export const RLS_REGISTRY = {
  // ── Root and identity ──────────────────────────────────────────────────────
  Household: {
    class: "household-root",
    justification: "The household row itself: USING / WITH CHECK (visible(id)).",
  },
  User: {
    class: "custom",
    justification:
      "SELECT: own row by uid OR same household. INSERT: same household. UPDATE / DELETE: own row by uid, and the " +
      "household column cannot move. Credential columns are revoked from the runtime role and read only through " +
      "app_private.auth_user_by_email.",
  },
  PasswordResetToken: {
    class: "deny-all",
    justification:
      "Pre-session credential material; only the app_private.password_reset_* definers touch it. householdId exists " +
      "only for the erasure cascade (lint R2a).",
  },

  // ── Direct householdId ─────────────────────────────────────────────────────
  Account: hh(ref("ownerUserId", "User")),
  Category: hh(ref("parentId", "Category")),
  Goal: hh(ref("ownerUserId", "User")),
  HouseholdKey: HH,

  // ── Via a parent: denormalised, composite FK ───────────────────────────────
  Transaction: child("Account", "accountId", ref("categoryId", "Category")),
  TransactionSplit: child("Transaction", "transactionId", ref("categoryId", "Category")),

  // ── Global ─────────────────────────────────────────────────────────────────
  Currency: {
    class: "global",
    justification:
      "Reference data shared by every household: readable by all, written by none of them. The runtime role holds " +
      "SELECT only; rates are written through app_private.currency_upsert. A poisoned rate would move every household.",
  },

  // ── Audit ──────────────────────────────────────────────────────────────────
  AuditLog: {
    class: "custom",
    justification:
      "SELECT: same household. INSERT: householdId NULL (pre-household events) or own. UPDATE / DELETE revoked: " +
      "append-only. No FK to Household, so an erasure's attestation survives the erasure it attests.",
  },
} satisfies Record<Prisma.ModelName, RlsEntry>;

export type RlsRegistry = Record<RlsModelName, RlsEntry>;

/**
 * One named exception to the erasure-cascade rule (lint R8). `reason` says why the model's
 * rows are reached by something other than the `DELETE Household` cascade. `proof` names the
 * database test that shows erasure still reaches them, cited as file + the literal title of
 * the `describe` that proves it. The lint is static: it checks the citation, not the run.
 */
export interface CascadeException {
  reason: string;
  proof: { file: string; title: string };
}

/**
 * The ONE register of household / household-child models whose parent relation is not
 * `onDelete: Cascade`. Rule and exceptions are judged together:
 *   - a model not listed here must cascade from its parent;
 *   - a listed model that DOES cascade fails (a stale exception: remove it);
 *   - a listed model without a reason, or whose proof is missing, skipped or renamed, fails.
 */
export const CASCADE_EXCEPTIONS: Partial<Record<RlsModelName, CascadeException>> = {
  HouseholdKey: {
    reason:
      "Destroying a household's encryption key IS the crypto-shred, and a shred must be attested. eraseHousehold " +
      "deletes the keys and writes the AuditLog row naming them in one transaction, before the household delete. A " +
      "database cascade would destroy keys with no record.",
    proof: {
      file: "tests/erasure.db.test.ts",
      title: "CASCADE_EXCEPTIONS: HouseholdKey is destroyed and attested by eraseHousehold",
    },
  },
};

/**
 * The `User` columns the runtime role may not SELECT. ONE list, two consumers that must
 * never drift apart:
 *   - `src/prisma.ts`: the runtime client's client-level `omit`, so no default read selects
 *     them and the revoke below cannot break a request;
 *   - `scripts/rls-generate-sql.ts`: the column-privilege revoke itself.
 */
export const USER_SECRET_COLUMNS = ["hashedPassword", "failedLoginAttempts", "lockedUntil"] as const;
export type UserSecretColumn = (typeof USER_SECRET_COLUMNS)[number];
