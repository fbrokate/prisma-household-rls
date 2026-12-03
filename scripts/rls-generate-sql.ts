/**
 * `npm run rls:generate`: the policy SQL, generated from the registry.
 *
 * The registry (`src/rls-registry.ts`) is the single source. This script turns it into four
 * checked-in migrations:
 *
 *   POLICIES_MIGRATION           ENABLE + FORCE + the policies for every model, plus
 *                                `app_rls.enforce_app_privileges()`: the privilege revokes,
 *                                as one re-runnable function.
 *   SAME_HOUSEHOLD_MIGRATION     `app_rls.assert_same_household()` + one constraint trigger
 *                                per same-household reference.
 *   CREDENTIAL_REVOKE_MIGRATION  after the definers: the same function, re-emitted with the
 *                                User column revokes and the shared-table write revoke.
 *   STRICT_MIGRATION             the flip: `app_rls.mode()` becomes 'strict', plus every
 *                                policy the flip makes stale, as a computed diff.
 *
 * `--check` regenerates in memory and exits 1 if a checked-in file differs, so a hand edit,
 * or a generator change that rewrites history, fails.
 *
 * AN APPLIED MIGRATION IS IMMUTABLE, and that one fact explains most of this file. Once the
 * four files above have run anywhere, this script no longer says what the policies SHOULD be
 * (that is `canonicalPolicies`, which the catalog test asserts against the live database).
 * It can only REPRODUCE what they were. So a model or a reference that comes later, or goes,
 * is named in one of these maps, and lives in its own migration:
 *
 *   POLICIES_IN_LATER_MIGRATIONS        a model added after the policies file was applied
 *   SAME_HOUSEHOLD_IN_LATER_MIGRATIONS  a reference added after the triggers file was applied
 *   PRIVILEGE_REVOKES_LATER             a revoke added after the last re-emit
 *   FROZEN_DROPPED_MODELS               a model dropped since
 *
 * ONE POLICY SET, MODE-INVARIANT. The policy text is the end state and never changes across
 * the flip; the transition lives only inside `app_rls.visible()`:
 *   household / household-child   app_rls.visible("householdId")
 *   household-root                app_rls.visible(id)
 *   deny-all                      app_rls.visible(NULL): false for every session at strict
 *   global                        SELECT only, USING (true)
 *   custom                        see customPolicies()
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import { RLS_REGISTRY, USER_SECRET_COLUMNS, type RlsEntry, type RlsModelName } from "../src/rls-registry";

export const POLICIES_MIGRATION = "prisma/migrations/20260101020000_rls_policies/migration.sql";
export const SAME_HOUSEHOLD_MIGRATION = "prisma/migrations/20260101030000_same_household_triggers/migration.sql";
export const CREDENTIAL_REVOKE_MIGRATION = "prisma/migrations/20260101050000_credential_revoke/migration.sql";
export const STRICT_MIGRATION = "prisma/migrations/20260101060000_rls_strict/migration.sql";
export const ADD_GOAL_MIGRATION = "prisma/migrations/20260201000000_add_goal/migration.sql";

/** The runtime role every revoke names. Not an owner, not a superuser, not BYPASSRLS. */
export const APP_ROLE = "app_user";

/** The household predicate, as written in every household policy. */
export const P_HH = `app_rls.visible("householdId")`;

export interface PolicySpec {
  name: string;
  command: "ALL" | "SELECT" | "INSERT" | "UPDATE" | "DELETE";
  using?: string;
  withCheck?: string;
}

export type WritePrivilege = "INSERT" | "UPDATE" | "DELETE";
export type PrivilegeRevokes = Partial<Record<RlsModelName, readonly WritePrivilege[]>>;

/** Table privileges taken from the runtime role beyond the blanket grant. FROZEN: applied in POLICIES_MIGRATION. */
export const PRIVILEGE_REVOKES: PrivilegeRevokes = {
  // An append-only attestation.
  AuditLog: ["UPDATE", "DELETE"],
};

/**
 * Added by CREDENTIAL_REVOKE_MIGRATION, after the definers exist. FROZEN. `Currency` is shared
 * reference data every household reads: a poisoned rate moves all of them, so the runtime role
 * writes none of it. Its writer is `app_private.currency_upsert`, which had to exist first.
 */
export const PRIVILEGE_REVOKES_CREDENTIAL: PrivilegeRevokes = {
  Currency: ["INSERT", "UPDATE", "DELETE"],
};

/**
 * THE ADD CASE FOR REVOKES. The files above are history, so a later revoke is one row here,
 * and the migration that adds it CREATE OR REPLACEs the function with
 * {@link enforcePrivilegesSqlCurrent} (every prior revoke plus these) and becomes
 * {@link LATEST_PRIVILEGES_MIGRATION}. `tests/rls-generate-sql.test.ts` proves that file
 * carries the text verbatim.
 */
export const PRIVILEGE_REVOKES_LATER: PrivilegeRevokes = {
  // A goal is archived, never deleted, by the application. Erasure still reaches every row:
  // the Household cascade runs as the table owner.
  Goal: ["DELETE"],
};

/** The migration that last re-emitted `enforce_app_privileges()`. */
export const LATEST_PRIVILEGES_MIGRATION = ADD_GOAL_MIGRATION;

export { USER_SECRET_COLUMNS };

/**
 * User columns the runtime role may not UPDATE: the household (nobody walks into another one),
 * the credential and the lockout state. Their writers are definers.
 */
export const USER_UPDATE_REVOKED_COLUMNS = [
  "householdId",
  "hashedPassword",
  "failedLoginAttempts",
  "lockedUntil",
] as const;

/**
 * A model added AFTER the policies migration was applied -> the migration that carries its
 * {@link modelPolicyBlockSql}. The coverage test fails by name until a new model is here.
 */
export const POLICIES_IN_LATER_MIGRATIONS: Readonly<Partial<Record<RlsModelName, string>>> = {
  Goal: ADD_GOAL_MIGRATION,
};

/** `"<Model>.<fk>"` added after the triggers migration -> the file carrying {@link sameHouseholdTriggerSql}. */
export const SAME_HOUSEHOLD_IN_LATER_MIGRATIONS: Readonly<Record<string, string>> = {
  "Goal.ownerUserId": ADD_GOAL_MIGRATION,
};

/**
 * THE DROP CASE. A model that left the schema left the registry with it, but the applied
 * policies file still names it. The tempting "fix", re-emitting that file without the dropped
 * table, EDITS AN APPLIED MIGRATION, and `prisma migrate deploy` does not object: every
 * database that already ran it keeps a checksum that no longer matches, in silence. So the
 * dropped model keeps its frozen entry here; the DROP is its own migration.
 */
export const FROZEN_DROPPED_MODELS: Readonly<Record<string, RlsEntry>> = {
  /** Dropped by 20260301000000_drop_tag. */
  Tag: { class: "household" },
};

// ── Policies ────────────────────────────────────────────────────────────────

function hh(cmd: PolicySpec["command"], name = "rls_household"): PolicySpec {
  return {
    name,
    command: cmd,
    ...(cmd === "INSERT" ? {} : { using: P_HH }),
    ...(cmd === "SELECT" || cmd === "DELETE" ? {} : { withCheck: P_HH }),
  };
}

/** "Only with no scope, and only in transitional mode": FALSE for every session at strict. */
const UNSCOPED = "app_rls.visible(NULL)";

/** The canonical policies for one model: THE end state, asserted against the live catalog. */
export function policiesFor(model: RlsModelName, entry: RlsEntry): PolicySpec[] {
  switch (entry.class) {
    case "household":
    case "household-child":
      return [hh("ALL")];
    case "household-root":
      return [{ name: "rls_household", command: "ALL", using: "app_rls.visible(id)", withCheck: "app_rls.visible(id)" }];
    case "global":
      // SELECT is open to all, and there is NO permissive policy for a write: it is denied by
      // the absence of a policy, not by a predicate that happens to evaluate false.
      return [{ name: "rls_read", command: "SELECT", using: "true" }];
    case "deny-all":
      return [{ name: "rls_deny_all", command: "ALL", using: UNSCOPED, withCheck: UNSCOPED }];
    case "user":
      throw new Error(`rls-generate: class "user" has no canonical policy yet (${model})`);
    case "infra-open":
      throw new Error(`rls-generate: class "infra-open" has no canonical policy yet (${model})`);
    case "custom":
      return customPolicies(model);
  }
}

function customPolicies(model: RlsModelName): PolicySpec[] {
  const nullOrHh = `(("householdId" IS NULL) OR ${P_HH})`;
  const self = `((id = app_rls.uid()) OR ${UNSCOPED})`;
  /**
   * The UPDATE WITH CHECK is judged against the NEW row. `self` alone constrains only WHICH row
   * you may update, not what you may set it to: a user could SET "householdId" to someone
   * else's on their own row and walk into that household, and every policy here would hand
   * them its data. The second term pins the new value to the scope's own household.
   * `IS NOT DISTINCT FROM`, not `=`, so NULL = NULL holds for a household-less row.
   */
  const selfNoMove = `((id = app_rls.uid()) AND ("householdId" IS NOT DISTINCT FROM app_rls.hh()))`;
  switch (model) {
    case "User":
      return [
        { name: "rls_select", command: "SELECT", using: `((id = app_rls.uid()) OR ${P_HH})` },
        { name: "rls_insert", command: "INSERT", withCheck: P_HH },
        { name: "rls_update", command: "UPDATE", using: self, withCheck: selfNoMove },
        { name: "rls_delete", command: "DELETE", using: self },
      ];
    case "AuditLog":
      return [hh("SELECT", "rls_select"), { name: "rls_insert", command: "INSERT", withCheck: nullOrHh }];
    default:
      throw new Error(`rls-generate: custom model ${model} has no policy definition: add one here`);
  }
}

export type Registry = Partial<Record<RlsModelName, RlsEntry>>;

/** THE canonical policy set, keyed by model. */
export function canonicalPolicies(registry: Registry = RLS_REGISTRY): Partial<Record<RlsModelName, PolicySpec[]>> {
  return Object.fromEntries(
    (Object.keys(registry) as RlsModelName[]).map((m) => [m, policiesFor(m, registry[m]!)]),
  ) as Partial<Record<RlsModelName, PolicySpec[]>>;
}

const paren = (expr: string): string => (expr.startsWith("(") ? expr : `(${expr})`);

function policySql(table: string, p: PolicySpec): string {
  const parts = [`CREATE POLICY ${p.name} ON "${table}" AS PERMISSIVE FOR ${p.command} TO PUBLIC`];
  if (p.using) parts.push(`USING ${paren(p.using)}`);
  if (p.withCheck) parts.push(`WITH CHECK ${paren(p.withCheck)}`);
  return parts.join("\n  ") + ";";
}

/** Only USING / WITH CHECK: an ALTER can never widen a policy's command or roles by accident. */
function alterPolicySql(table: string, p: PolicySpec): string {
  const parts = [`ALTER POLICY ${p.name} ON "${table}"`];
  if (p.using) parts.push(`USING ${paren(p.using)}`);
  if (p.withCheck) parts.push(`WITH CHECK ${paren(p.withCheck)}`);
  return parts.join("\n  ") + ";";
}

function sortedModels(registry: Registry): RlsModelName[] {
  return (Object.keys(registry) as RlsModelName[]).sort();
}

/** The models a generated policies file covers (its per-table header comments). */
export function modelsInPoliciesSql(sql: string): RlsModelName[] {
  const classes = "household|household-root|household-child|user|deny-all|global|infra-open|custom";
  return [...sql.matchAll(new RegExp(`^-- (\\w+) \\((?:${classes})\\)`, "gm"))].map((m) => m[1] as RlsModelName);
}

/** The registry restricted to `models`: a shipped migration covers a fixed set of tables. */
export function pick(registry: Registry, models: readonly RlsModelName[]): Registry {
  return Object.fromEntries(models.map((m) => [m, registry[m]])) as Registry;
}

/** The registry as the FROZEN policies file knew it. A live model always wins over a dropped one. */
export function frozenRegistry(registry: Registry = RLS_REGISTRY): Registry {
  return { ...FROZEN_DROPPED_MODELS, ...registry } as Registry;
}

/**
 * What the applied policies file says for one model. It differs from `policiesFor` in exactly
 * one place: `Currency` shipped with a second, write policy on `visible(NULL)`, so the rate
 * sync could keep writing unscoped during the transition. The flip dropped it: a permissive
 * policy that can never again pass reads like a sanctioned write path that still exists.
 */
export function frozenPoliciesFor(model: RlsModelName, entry: RlsEntry): PolicySpec[] {
  if (model === "Currency") {
    return [
      { name: "rls_read", command: "SELECT", using: "true" },
      { name: "rls_unscoped_write", command: "ALL", using: UNSCOPED, withCheck: UNSCOPED },
    ];
  }
  return policiesFor(model, entry);
}

function policyBlock(model: RlsModelName, entry: RlsEntry, policies: readonly PolicySpec[]): string[] {
  return [
    `-- ${model} (${entry.class})`,
    `ALTER TABLE "${model}" ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE "${model}" FORCE ROW LEVEL SECURITY;`,
    ...policies.map((p) => policySql(model, p)),
  ];
}

/** One model's block, exactly as the generator writes it: what a LATER migration pastes for a new model. */
export function modelPolicyBlockSql(model: RlsModelName, registry: Registry = RLS_REGISTRY): string {
  return policyBlock(model, registry[model]!, policiesFor(model, registry[model]!)).join("\n");
}

const GENERATED = `-- GENERATED by scripts/rls-generate-sql.ts from src/rls-registry.ts. Do not hand-edit.`;

export function generatePoliciesSql(registry: Registry): string {
  const out = [
    GENERATED,
    `-- ENABLE + FORCE row-level security and the canonical policies on every table.`,
    `--`,
    `-- Mode: TRANSITIONAL (app_rls.mode(), rls_foundation). Scoped requests are isolated from here`,
    `-- on; unscoped ops keep working until rls_strict. Policy text never varies by mode.`,
    `--`,
    `-- ROLLBACK (named): for each table, DROP POLICY <each> ON "<table>"; ALTER TABLE "<table>"`,
    `-- NO FORCE ROW LEVEL SECURITY; ALTER TABLE "<table>" DISABLE ROW LEVEL SECURITY; then`,
    `-- DROP FUNCTION app_rls.enforce_app_privileges() and re-grant.`,
    ``,
  ];
  for (const model of sortedModels(registry)) {
    out.push(...policyBlock(model, registry[model]!, frozenPoliciesFor(model, registry[model]!)), "");
  }
  out.push(...enforcePrivilegesSql(PRIVILEGE_REVOKES, false), ``);
  return out.join("\n");
}

// ── Privileges ──────────────────────────────────────────────────────────────

/**
 * `app_rls.enforce_app_privileges()`: the single definition of every privilege the runtime
 * role must NOT hold, as a re-runnable function. Anything that re-grants ALL TABLES (a restore,
 * a provisioning script) calls it afterwards to take the exceptions back.
 */
function enforcePrivilegesSql(table: PrivilegeRevokes, userColumns: boolean): string[] {
  const revokes = (Object.entries(table) as [RlsModelName, readonly string[]][])
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([t, privs]) => `  EXECUTE 'REVOKE ${privs.join(", ")} ON TABLE public."${t}" FROM ${APP_ROLE}';`);
  const list = (cols: readonly string[]) => cols.map((c) => `'${c}'`).join(", ");
  const columnGrant = (priv: "SELECT" | "UPDATE", except: readonly string[]) => [
    `  EXECUTE 'REVOKE ${priv} ON TABLE public."User" FROM ${APP_ROLE}';`,
    `  EXECUTE (SELECT format('GRANT ${priv} (%s) ON TABLE public."User" TO ${APP_ROLE}',`,
    `      string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position))`,
    `    FROM information_schema.columns`,
    `    WHERE table_schema = 'public' AND table_name = 'User'`,
    `      AND column_name <> ALL (ARRAY[${list(except)}]));`,
  ];
  return [
    `-- Privilege revokes, as one re-runnable function.`,
    `CREATE OR REPLACE FUNCTION app_rls.enforce_app_privileges() RETURNS void`,
    `  LANGUAGE plpgsql`,
    `  SET search_path = pg_catalog, public`,
    `AS $fn$`,
    `BEGIN`,
    `  -- Migration history is never the runtime role's business.`,
    `  IF to_regclass('public._prisma_migrations') IS NOT NULL THEN`,
    `    EXECUTE 'REVOKE ALL ON TABLE public._prisma_migrations FROM ${APP_ROLE}';`,
    `  END IF;`,
    `  -- Per-table exceptions (PRIVILEGE_REVOKES).`,
    ...revokes,
    ...(userColumns
      ? [
          `  -- Column privileges only bite once the TABLE-level privilege is gone, so each becomes a`,
          `  -- column list, computed from information_schema at CALL time: a migration that adds a`,
          `  -- User column only has to re-run this function.`,
          ...columnGrant("SELECT", USER_SECRET_COLUMNS),
          `  -- The policy's WITH CHECK already pins the household; this is the second lock on the same`,
          `  -- door, so a future policy edit cannot re-open it alone. The credential and the lockout`,
          `  -- state are written only by definers.`,
          ...columnGrant("UPDATE", USER_UPDATE_REVOKED_COLUMNS),
        ]
      : []),
    `END`,
    `$fn$;`,
    `REVOKE ALL ON FUNCTION app_rls.enforce_app_privileges() FROM PUBLIC;`,
    `SELECT app_rls.enforce_app_privileges();`,
  ];
}

/** The function as it stands NOW. {@link LATEST_PRIVILEGES_MIGRATION} carries it verbatim. */
export function enforcePrivilegesSqlCurrent(): string {
  return enforcePrivilegesSql(
    { ...PRIVILEGE_REVOKES, ...PRIVILEGE_REVOKES_CREDENTIAL, ...PRIVILEGE_REVOKES_LATER },
    true,
  ).join("\n");
}

export function generateCredentialRevokeSql(): string {
  return [
    GENERATED,
    `-- The User column revokes, and the shared-table write revoke.`,
    `--`,
    `-- A SEPARATE migration, after the definers, because ordering is the whole point: the only`,
    `-- sanctioned reader of these columns (app_private.auth_user_by_email) and the only writer of`,
    `-- Currency (app_private.currency_upsert) must exist before the runtime role loses them, and`,
    `-- the runtime client must already omit the columns by default (USER_SECRET_OMIT,`,
    `-- src/prisma.ts), or every default read of User fails.`,
    `--`,
    `-- ROLLBACK (named): GRANT SELECT, UPDATE ON TABLE public."User" TO ${APP_ROLE}; GRANT INSERT,`,
    `-- UPDATE, DELETE ON TABLE public."Currency" TO ${APP_ROLE}; then re-apply the previous body.`,
    ``,
    ...enforcePrivilegesSql({ ...PRIVILEGE_REVOKES, ...PRIVILEGE_REVOKES_CREDENTIAL }, true),
    ``,
  ].join("\n");
}

// ── Same-household triggers ─────────────────────────────────────────────────

/** One reference's constraint trigger, exactly as the generator writes it. */
export function sameHouseholdTriggerSql(model: RlsModelName, r: { fk: string; target: string }): string {
  return [
    `CREATE CONSTRAINT TRIGGER "rls_same_household_${r.fk}" AFTER INSERT OR UPDATE OF "${r.fk}", "householdId" ON "${model}"`,
    `  FOR EACH ROW WHEN (NEW."${r.fk}" IS NOT NULL)`,
    `  EXECUTE FUNCTION app_rls.assert_same_household('${r.fk}', '${r.target}');`,
  ].join("\n");
}

export function generateSameHouseholdSql(registry: Registry): string {
  const out = [
    GENERATED,
    `-- Every household-to-household reference that is not a composite FK must point inside the`,
    `-- row's own household (registry \`sameHousehold\`).`,
    `--`,
    `-- WHY RLS ALONE IS NOT ENOUGH: a foreign key is checked by the system, not by the caller's`,
    `-- policies. A row YOU own, whose FK names a row you cannot see, is accepted.`,
    `--`,
    `-- One generic constraint trigger, attached per FK column. Prisma ignores triggers, so there is`,
    `-- no schema drift. SECURITY INVOKER on purpose: the lookup runs under the caller's RLS, so a`,
    `-- foreign target is invisible (NULL) and refused; an owner's lookup sees the true household.`,
    `-- The error is SQLSTATE 23503, like a composite FK's, and names no foreign value.`,
    `-- Not covered, by design: a TARGET changing household later. householdId never changes`,
    `-- (WITH CHECK, the column revoke, and the composite FKs are ON UPDATE RESTRICT).`,
    `--`,
    `-- ROLLBACK (named): DROP TRIGGER rls_same_household_<fk> ON "<table>" for each trigger below,`,
    `-- then DROP FUNCTION app_rls.assert_same_household().`,
    ``,
    `CREATE OR REPLACE FUNCTION app_rls.assert_same_household() RETURNS trigger`,
    `  LANGUAGE plpgsql`,
    `  SET search_path = pg_catalog, public`,
    `AS $fn$`,
    `DECLARE`,
    `  fk_column   text := TG_ARGV[0];`,
    `  target      text := TG_ARGV[1];`,
    `  row_json    jsonb := to_jsonb(NEW);`,
    `  ref_id      text := row_json ->> fk_column;`,
    `  own_hh      text := row_json ->> 'householdId';`,
    `  target_hh   text;`,
    `BEGIN`,
    `  IF ref_id IS NULL THEN`,
    `    RETURN NULL;`,
    `  END IF;`,
    `  EXECUTE format('SELECT "householdId" FROM public.%I WHERE id = $1', target) INTO target_hh USING ref_id;`,
    `  IF target_hh IS NULL OR own_hh IS NULL OR target_hh <> own_hh THEN`,
    `    RAISE EXCEPTION 'cross-household reference: %.% must point at a % in the same household', TG_TABLE_NAME, fk_column, target`,
    `      USING ERRCODE = 'foreign_key_violation';`,
    `  END IF;`,
    `  RETURN NULL;`,
    `END`,
    `$fn$;`,
    ``,
  ];
  let n = 0;
  for (const model of sortedModels(registry)) {
    for (const r of registry[model]!.sameHousehold ?? []) {
      if (SAME_HOUSEHOLD_IN_LATER_MIGRATIONS[`${model}.${r.fk}`] !== undefined) continue;
      n++;
      out.push(sameHouseholdTriggerSql(model, r));
    }
  }
  out.push("", `-- ${n} same-household triggers.`, "");
  return out.join("\n");
}

// ── The flip ────────────────────────────────────────────────────────────────

const sameSpec = (a: PolicySpec, b: PolicySpec): boolean =>
  a.command === b.command && a.using === b.using && a.withCheck === b.withCheck;

export interface PolicyChange {
  model: RlsModelName;
  kind: "alter" | "drop" | "create";
  policy: PolicySpec;
}

/**
 * Every policy statement the flip owes: the DIFF between what the frozen migration created and
 * what `canonicalPolicies` says. Computed from the two functions the catalog test compares, so
 * "the migration is complete" is a property of the code, not of anyone's attention.
 */
export function strictPolicyDiff(registry: Registry = RLS_REGISTRY): PolicyChange[] {
  const out: PolicyChange[] = [];
  for (const model of sortedModels(registry)) {
    const before = frozenPoliciesFor(model, registry[model]!);
    const after = policiesFor(model, registry[model]!);
    for (const b of before) {
      const a = after.find((x) => x.name === b.name);
      if (!a) out.push({ model, kind: "drop", policy: b });
      else if (!sameSpec(a, b)) out.push({ model, kind: "alter", policy: a });
    }
    for (const a of after) if (!before.some((b) => b.name === a.name)) out.push({ model, kind: "create", policy: a });
  }
  return out;
}

export function generateStrictSql(registry: Registry = RLS_REGISTRY): string {
  const diff = strictPolicyDiff(registry);
  const rollback = diff.map((d) => {
    const before = frozenPoliciesFor(d.model, registry[d.model]!).find((b) => b.name === d.policy.name);
    const sql =
      d.kind === "create"
        ? `DROP POLICY ${d.policy.name} ON "${d.model}";`
        : d.kind === "drop"
          ? policySql(d.model, before!)
          : alterPolicySql(d.model, before!);
    return `--   ${sql.replace(/\n/g, "\n--   ")}`;
  });
  const statements = diff.flatMap((d) => {
    if (d.kind === "alter") return [`-- ${d.model}.${d.policy.name}: rejoins the canonical text.`, alterPolicySql(d.model, d.policy), ``];
    if (d.kind === "drop") return [`-- ${d.model}.${d.policy.name}: unreachable at strict, removed.`, `DROP POLICY ${d.policy.name} ON "${d.model}";`, ``];
    return [`-- ${d.model}.${d.policy.name}: new in the canonical set.`, policySql(d.model, d.policy), ``];
  });
  return [
    GENERATED,
    `-- rls_strict: THE FLIP.`,
    `--`,
    `-- The policies have been live since rls_policies, and a SCOPED request isolated since then. What`,
    `-- transitional mode kept open was the UNSCOPED op (app_rls.visible()'s second branch), so login,`,
    `-- webhooks, seeds and workers kept working while each was moved onto a definer or an explicit`,
    `-- scope, with rls.unscoped_query logging every straggler. This closes that branch: an op with no`,
    `-- household reads ZERO rows and its writes are refused, everywhere.`,
    `--`,
    `-- STILL STABLE, deliberately, NOT IMMUTABLE. The predicate must now fold, and it does: the planner`,
    `-- inlines a one-expression SQL function when it is STABLE just as when it is IMMUTABLE,`,
    `--`,
    `--   app_rls.visible(h) -> h = hh() OR ('strict' = 'transitional' AND ...)`,
    `--                      -> h = hh() OR false  -> h = hh()      -- index-usable`,
    `--`,
    `-- and IMMUTABLE would cost the rollback, since its body can be folded into a plan that outlives a`,
    `-- later CREATE OR REPLACE.`,
    `--`,
    `-- ROLLBACK (named): in one transaction, with no data motion:`,
    `--   CREATE OR REPLACE FUNCTION app_rls.mode() RETURNS text LANGUAGE sql STABLE PARALLEL SAFE`,
    `--     AS $$ SELECT CASE WHEN current_setting('app.rls_strict', true) = 'on'`,
    `--                       THEN 'strict' ELSE 'transitional' END $$;`,
    ...rollback,
    `--`,
    `-- No table is rewritten and no row touched. ALTER/DROP POLICY needs an ACCESS EXCLUSIVE lock, so`,
    `-- it runs behind a short lock_timeout rather than queueing behind long readers.`,
    ``,
    `SET LOCAL lock_timeout = '5s';`,
    ``,
    `-- 1 · the flip.`,
    `CREATE OR REPLACE FUNCTION app_rls.mode() RETURNS text`,
    `  LANGUAGE sql STABLE PARALLEL SAFE`,
    `  AS $$ SELECT 'strict'::text $$;`,
    ``,
    `-- 2 · the policies the flip makes stale (a generated diff).`,
    ...statements,
    `-- 3 · prove it inside the same transaction: a migration that silently bound nothing must not`,
    `-- report success.`,
    `DO $$`,
    `DECLARE`,
    `  unscoped_open boolean;`,
    `  stale int;`,
    `BEGIN`,
    `  IF app_rls.mode() <> 'strict' THEN`,
    `    RAISE EXCEPTION 'rls_strict: app_rls.mode() is % after the flip', app_rls.mode();`,
    `  END IF;`,
    `  -- visible(NULL) with no scope IS the transitional branch. For a POLICY, "hide the row" means`,
    `  -- false OR NULL, hence the coalesce.`,
    `  SELECT coalesce(app_rls.visible(NULL), false) INTO unscoped_open;`,
    `  IF unscoped_open THEN`,
    `    RAISE EXCEPTION 'rls_strict: app_rls.visible(NULL) is still true: the unscoped branch is open';`,
    `  END IF;`,
    `  -- A session that had opted in the other way cannot get back to transitional.`,
    `  PERFORM set_config('app.rls_strict', 'off', true);`,
    `  IF app_rls.mode() <> 'strict' THEN`,
    `    RAISE EXCEPTION 'rls_strict: app.rls_strict can still loosen the mode';`,
    `  END IF;`,
    `  SELECT count(*) INTO stale FROM pg_policies WHERE schemaname = 'public' AND policyname = 'rls_unscoped_write';`,
    `  IF stale <> 0 THEN`,
    `    RAISE EXCEPTION 'rls_strict: % stale pre-flip policies remain', stale;`,
    `  END IF;`,
    `END`,
    `$$;`,
    ``,
  ].join("\n");
}

// ── Files ───────────────────────────────────────────────────────────────────

export function generateAll(registry: Registry = RLS_REGISTRY): Record<string, string> {
  return {
    [POLICIES_MIGRATION]: generatePoliciesSql(registry),
    [SAME_HOUSEHOLD_MIGRATION]: generateSameHouseholdSql(registry),
    [CREDENTIAL_REVOKE_MIGRATION]: generateCredentialRevokeSql(),
    [STRICT_MIGRATION]: generateStrictSql(registry),
  };
}

function readOrEmpty(abs: string): string {
  try {
    return readFileSync(abs, "utf8");
  } catch {
    return ""; // missing counts as stale
  }
}

/**
 * What each checked-in file SHOULD contain, restricted to the tables it covers. The policies
 * file is reproduced from {@link frozenRegistry}, because its bytes are history; the others
 * from the live registry, so a dropped table cannot creep back into a trigger or a revoke.
 * Both modes of this script answer from here: a plain `rls:generate` can never re-emit an
 * applied migration from the registry of the day.
 */
export function expectedCheckedIn(root: string, registry: Registry = RLS_REGISTRY): Record<string, string> {
  const shipped = readOrEmpty(path.resolve(root, POLICIES_MIGRATION));
  const frozen = frozenRegistry(registry);
  const covered = shipped
    ? modelsInPoliciesSql(shipped)
    : sortedModels(frozen).filter((m) => POLICIES_IN_LATER_MIGRATIONS[m] === undefined);
  const live = covered.filter((m) => registry[m] !== undefined);
  return {
    ...generateAll(pick(registry, live)),
    [POLICIES_MIGRATION]: generatePoliciesSql(pick(frozen, covered)),
  };
}

/** The text a later migration needs for a model or reference: `npm run rls:generate -- --model Goal`. */
export function laterMigrationSql(model: RlsModelName, registry: Registry = RLS_REGISTRY): string {
  const refs = registry[model]!.sameHousehold ?? [];
  return [
    modelPolicyBlockSql(model, registry),
    ...refs.map((r) => sameHouseholdTriggerSql(model, r)),
    ``,
    enforcePrivilegesSqlCurrent(),
    ``,
  ].join("\n");
}

function main(): void {
  const at = process.argv.indexOf("--model");
  if (at !== -1) {
    const model = process.argv[at + 1] as RlsModelName;
    if (!RLS_REGISTRY[model]) throw new Error(`rls-generate: ${String(model)} is not in the registry`);
    process.stdout.write(laterMigrationSql(model));
    return;
  }
  const check = process.argv.includes("--check");
  let stale = 0;
  for (const [rel, sql] of Object.entries(expectedCheckedIn(process.cwd()))) {
    const abs = path.resolve(process.cwd(), rel);
    if (check) {
      if (readOrEmpty(abs) !== sql) {
        stale++;
        console.error(`rls-generate: ${rel} is out of date with the registry: run npm run rls:generate`);
      }
    } else {
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileSync(abs, sql);
      console.log(`rls-generate: wrote ${rel}`);
    }
  }
  if (stale) process.exit(1);
  if (check) console.log("rls-generate: checked-in SQL matches the registry");
}

if (process.argv[1] && /rls-generate-sql\.ts$/.test(process.argv[1])) main();
