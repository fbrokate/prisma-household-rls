/**
 * The catalog census. It reads the Postgres catalog, not the app and not the registry's opinion
 * of itself, and fails when the database that the migrations actually build is not the one the
 * registry promises:
 *
 *   1. every `public` table (minus `_prisma_migrations`) is a registry model, hand-written
 *      tables included, and every registry model has a table;
 *   2. every one has row security ENABLED and FORCED;
 *   3. its policies are exactly the canonical set (compared as `pg_get_expr` text, both sides
 *      rendered by Postgres);
 *   4. `app_rls.mode()` is 'strict', unconditionally;
 *   5. the runtime role is no superuser, no BYPASSRLS, owns nothing, and lacks every revoked
 *      privilege;
 *   6. the `app_private` functions are exactly `callDefiner`'s allowlist, each SECURITY DEFINER
 *      with a pinned search_path, executable by the runtime role and not by PUBLIC;
 *   7. the same-household triggers are exactly the registry's references.
 *
 * A new table without protection fails here even if nobody wrote a test for it.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { DEFINER_FUNCTIONS } from "../src/db-scope";
import { RLS_REGISTRY, type RlsEntry, type RlsModelName } from "../src/rls-registry";

import {
  APP_RLS_FUNCTIONS,
  DEFINER_SCHEMA,
  DEFINER_SEARCH_PATH,
  REVOKED_WRITES,
  USER_COLUMN_REVOKES,
  expectedPoliciesFor,
  type ExpectedPolicy,
} from "./helpers/catalog-expectations";
import { appRoleName, withOwnerConnection } from "./helpers/db-roles";
import { loadDatamodel, tableName, type Datamodel } from "./helpers/fixture-builder";
import { createFixtureGate, disconnectOwnerPrisma, ownerPrisma } from "./helpers/test-db";

interface TableRow {
  relname: string;
  relrowsecurity: boolean;
  relforcerowsecurity: boolean;
}
interface PolicyRow {
  tablename: string;
  policyname: string;
  permissive: string;
  cmd: string;
  qual: string | null;
  with_check: string | null;
}

const ENTRIES = Object.entries(RLS_REGISTRY) as [RlsModelName, RlsEntry][];

let dm: Datamodel;
let tables: TableRow[] = [];
let policies: PolicyRow[] = [];
const modelByTable = new Map<string, RlsModelName>();
const tableByModel = new Map<RlsModelName, string>();

const gate = createFixtureGate("rls-catalog");

beforeAll(() =>
  gate.run(async () => {
    dm = await loadDatamodel();
    for (const m of dm.models) {
      modelByTable.set(tableName(m), m.name as RlsModelName);
      tableByModel.set(m.name as RlsModelName, tableName(m));
    }
    const owner = ownerPrisma();
    tables = await owner.$queryRaw<TableRow[]>`
      SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname <> '_prisma_migrations'
       ORDER BY c.relname`;
    policies = await owner.$queryRaw<PolicyRow[]>`
      SELECT tablename::text, policyname::text, permissive, cmd, qual, with_check
        FROM pg_policies WHERE schemaname = 'public'`;
  }),
);

afterAll(async () => {
  await disconnectOwnerPrisma();
});

// ── Canonical rendering ─────────────────────────────────────────────────────

/**
 * Render each expected policy through Postgres: a policy on a scratch temp
 * table with the columns the expressions reference, read back from
 * pg_policies, then rolled back. Both sides of the comparison are therefore
 * `pg_get_expr` output — whitespace, parentheses and casts normalised by the
 * same deparser.
 */
async function renderCanonical(expected: readonly ExpectedPolicy[]): Promise<string[]> {
  if (expected.length === 0) return [];
  return withOwnerConnection(async (c) => {
    await c.query(`CREATE TEMP TABLE rls_canon (id text, "householdId" text) ON COMMIT DROP`);
    await c.query(`ALTER TABLE rls_canon ENABLE ROW LEVEL SECURITY`);
    for (let i = 0; i < expected.length; i++) {
      const p = expected[i];
      await c.query(
        `CREATE POLICY canon_${i} ON rls_canon FOR ${p.cmd}` +
          (p.using !== null ? ` USING (${p.using})` : "") +
          (p.check !== null ? ` WITH CHECK (${p.check})` : ""),
      );
    }
    const res = await c.query<PolicyRow>(
      `SELECT tablename::text, policyname::text, permissive, cmd, qual, with_check
         FROM pg_policies WHERE tablename = 'rls_canon'`,
    );
    return res.rows.map(policyKey).sort();
  });
}

function policyKey(p: Pick<PolicyRow, "permissive" | "cmd" | "qual" | "with_check">): string {
  return `${p.permissive} ${p.cmd} USING ${p.qual ?? "∅"} CHECK ${p.with_check ?? "∅"}`;
}

// ── 1 · table ⇔ registry ────────────────────────────────────────────────────

describe("1 · every public table is a registry model, and every model has a table", () => {
  it("no table outside the registry (hand-SQL tables included)", () => {
    gate.assertReady();
    const unregistered = tables.map((t) => t.relname).filter((t) => !modelByTable.has(t));
    expect(unregistered, "public tables with no RLS_REGISTRY entry").toEqual([]);
  });

  it("no registry model without a table", () => {
    gate.assertReady();
    const present = new Set(tables.map((t) => t.relname));
    const missing = ENTRIES.map(([m]) => tableByModel.get(m) ?? m).filter((t) => !present.has(t));
    expect(missing, "registry models whose table is absent after migrate deploy").toEqual([]);
  });
});

// ── 2 + 3 · RLS on, forced, canonical policies ─────────────────────────────

describe.each(ENTRIES)("2+3 · %s", (model, entry) => {
  it("row security is ENABLED and FORCED", () => {
    gate.assertReady();
    const t = tables.find((x) => x.relname === (tableByModel.get(model) ?? model));
    expect(t, `${model}: no table`).toBeDefined();
    expect({ enabled: t!.relrowsecurity, forced: t!.relforcerowsecurity }).toEqual({
      enabled: true,
      forced: true,
    });
  });

  it(`policies are exactly the canonical set for class "${entry.class}"`, async () => {
    gate.assertReady();
    const expected = expectedPoliciesFor(model);
    expect(
      expected,
      `${model} (${entry.class}): no canonical policy set is written down`,
    ).toBeDefined();
    const table = tableByModel.get(model) ?? model;
    const actual = policies
      .filter((p) => p.tablename === table)
      .map(policyKey)
      .sort();
    expect(actual).toEqual(await renderCanonical(expected!));
  });
});

// ── 4 · mode ────────────────────────────────────────────────────────────────

describe("4 · app_rls", () => {
  it("the policy helper functions exist", async () => {
    gate.assertReady();
    const rows = await ownerPrisma().$queryRaw<{ proname: string }[]>`
      SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = 'app_rls'`;
    const names = new Set(rows.map((r) => r.proname));
    expect(APP_RLS_FUNCTIONS.filter((f) => !names.has(f))).toEqual([]);
  });

  it("mode() is 'strict' for every session, and NOTHING can loosen it", async () => {
    gate.assertReady();
    // THE flip assertion, unconditional on purpose. An environment variable that let this
    // expect 'transitional' "for now" would leave a database exempt forever. If anyone reverts
    // rls_strict, THIS is the test that says so, by name.
    const [{ mode }] = await ownerPrisma().$queryRaw<
      { mode: string }[]
    >`SELECT app_rls.mode()::text AS mode`;
    expect(mode).toBe("strict");

    // The old per-connection opt-in (`app.rls_strict`) is inert now — including
    // the 'off' direction. A GUC must never be able to re-open the database.
    const under = await withOwnerConnection(async (c) => {
      const out: Record<string, string> = {};
      await c.query(`SET LOCAL app.rls_strict = 'on'`);
      out.on = (await c.query<{ mode: string }>(`SELECT app_rls.mode()::text AS mode`)).rows[0].mode;
      await c.query(`SET LOCAL app.rls_strict = 'off'`);
      out.off = (await c.query<{ mode: string }>(`SELECT app_rls.mode()::text AS mode`)).rows[0].mode;
      await c.query(`SET LOCAL app.rls_strict = 'transitional'`);
      out.transitional = (await c.query<{ mode: string }>(`SELECT app_rls.mode()::text AS mode`)).rows[0].mode;
      return out;
    });
    expect(under).toEqual({ on: "strict", off: "strict", transitional: "strict" });
  });

  it("visible() is the whole predicate now: own household true, anything else false", async () => {
    gate.assertReady();
    // The transition lived entirely inside this function. At strict, `visible(h)` reduces to
    // `h = hh()`, which is what makes the predicate index-usable.
    //
    // `coalesce(…, false)` is how a POLICY reads the predicate: a NULL USING
    // result hides the row, exactly as false does. Unscoped returns NULL rather
    // than false (`hh()` is NULL, so the comparison is unknown) — invisible to
    // RLS, but not to `toEqual`, hence the coalesce.
    const rows = await withOwnerConnection(async (c) => {
      const v = async (arg: string) =>
        (await c.query(`SELECT coalesce(app_rls.visible(${arg}), false) AS v`)).rows[0].v as boolean;
      const out: Record<string, boolean> = {};
      // No scope at all — the branch transitional mode kept open. Closed now.
      out.unscoped_null = await v("NULL");
      out.unscoped_value = await v("'hh-1'");
      await c.query(`SELECT set_config('app.current_household_id', 'hh-1', true)`);
      out.scoped_match = await v("'hh-1'");
      out.scoped_other = await v("'hh-2'");
      out.scoped_null_row = await v("NULL");
      return out;
    });
    expect(rows).toEqual({
      unscoped_null: false,
      unscoped_value: false,
      scoped_match: true,
      scoped_other: false,
      scoped_null_row: false,
    });
  });
});

// ── 5 · the runtime role ────────────────────────────────────────────────────

describe("5 · the runtime role's privileges", () => {
  const role = () => appRoleName();

  it("is neither SUPERUSER nor BYPASSRLS", async () => {
    gate.assertReady();
    const rows = await ownerPrisma().$queryRaw<{ rolsuper: boolean; rolbypassrls: boolean }[]>`
      SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = ${role()}`;
    expect(rows).toEqual([{ rolsuper: false, rolbypassrls: false }]);
  });

  it("holds no privilege on _prisma_migrations", async () => {
    gate.assertReady();
    const privs = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"];
    const held: string[] = [];
    for (const p of privs) {
      const [{ has }] = await ownerPrisma().$queryRaw<{ has: boolean }[]>`
        SELECT has_table_privilege(${role()}, 'public._prisma_migrations', ${p}) AS has`;
      if (has) held.push(p);
    }
    expect(held).toEqual([]);
  });

  it("owns nothing, and cannot create in any schema it uses", async () => {
    gate.assertReady();
    const owned = await ownerPrisma().$queryRaw<{ relname: string }[]>`
      SELECT c.relname::text FROM pg_class c WHERE pg_get_userbyid(c.relowner) = ${role()}`;
    expect(owned).toEqual([]);
    const rows = await ownerPrisma().$queryRaw<{ s: string }[]>`
      SELECT s FROM unnest(ARRAY['public', 'app_rls', 'app_private']) s WHERE has_schema_privilege(${role()}, s, 'CREATE')`;
    expect(rows).toEqual([]);
  });

  it.each(Object.entries(REVOKED_WRITES))(
    "%s: revoked writes are not held",
    async (model, privs) => {
      gate.assertReady();
      const table = `public.${JSON.stringify(tableByModel.get(model as RlsModelName) ?? model)}`;
      const held: string[] = [];
      for (const p of privs ?? []) {
        const [{ has }] = await ownerPrisma().$queryRaw<{ has: boolean }[]>`
        SELECT has_table_privilege(${role()}, ${table}, ${p}) AS has`;
        if (has) held.push(p);
      }
      expect(held).toEqual([]);
    },
  );

  it("the User column revokes are in place", async () => {
    gate.assertReady();
    const held: string[] = [];
    for (const { column, privilege } of USER_COLUMN_REVOKES) {
      const [{ has }] = await ownerPrisma().$queryRaw<{ has: boolean }[]>`
        SELECT has_column_privilege(${role()}, 'public."User"', ${column}, ${privilege}) AS has`;
      if (has) held.push(`${privilege}(${column})`);
    }
    expect(held).toEqual([]);
  });
});

// ── 6 · the privileged path ─────────────────────────────────────────────────

describe("6 · app_private definer functions match callDefiner's allowlist", () => {
  interface ProcRow {
    proname: string;
    prosecdef: boolean;
    proconfig: string[] | null;
    pronargs: number;
    args: string;
    can_execute: boolean;
    public_execute: boolean;
  }
  /** The callable surface — the `_`-prefixed helpers are private (see below). */
  let procs: ProcRow[] = [];
  let helpers: ProcRow[] = [];

  beforeAll(async () => {
    if (!gate.ok) return;
    const all = await ownerPrisma().$queryRaw<ProcRow[]>`
      SELECT p.proname::text, p.prosecdef, p.proconfig, p.pronargs,
             pg_get_function_arguments(p.oid)::text AS args,
             has_function_privilege(${appRoleName()}, p.oid, 'EXECUTE') AS can_execute,
             EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                      WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') AS public_execute
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = ${DEFINER_SCHEMA}`;
    procs = all.filter((p) => !p.proname.startsWith("_"));
    helpers = all.filter((p) => p.proname.startsWith("_"));
  });

  it("the set of functions is exactly the allowlist (no extra, none missing, no overloads)", () => {
    gate.assertReady();
    expect(procs.map((p) => p.proname).sort()).toEqual(Object.keys(DEFINER_FUNCTIONS).sort());
  });

  it("each function's ARITY matches the allowlist (a signature change cannot land silently)", () => {
    gate.assertReady();
    const live = Object.fromEntries(procs.map((p) => [p.proname, p.pronargs]));
    expect(live).toEqual({ ...DEFINER_FUNCTIONS });
  });

  it("the `_`-prefixed helpers are private: not on the allowlist, and executable by nobody", () => {
    gate.assertReady();
    // They read the scope GUCs for the definers above. Granting them would give
    // the runtime role a way to probe the scope outside a sanctioned call.
    expect(helpers.map((h) => h.proname).sort()).toEqual(["_scope_household", "_scope_user"]);
    for (const h of helpers) {
      expect({ name: h.proname, app: h.can_execute, pub: h.public_execute }).toEqual({
        name: h.proname,
        app: false,
        pub: false,
      });
    }
  });

  it("no definer is executable by PUBLIC", () => {
    gate.assertReady();
    expect(procs.filter((p) => p.public_execute).map((p) => p.proname)).toEqual([]);
  });

  it("the definers that must never take a household do not have the parameter", () => {
    gate.assertReady();
    // `audit_log_insert` can only write a NULL-household attestation, and
    // `currency_upsert` touches a table that belongs to no household. If either
    // ever grows a household argument it stops being safe to call scope-free.
    for (const name of ["audit_log_insert", "currency_upsert"]) {
      const p = procs.find((x) => x.proname === name);
      expect(p, `${name} is missing`).toBeDefined();
      expect(p!.args, name).not.toMatch(/household/i);
    }
  });

  it("each is SECURITY DEFINER, pins search_path, and is executable by the runtime role", () => {
    gate.assertReady();
    const bad = procs
      .map((p) => {
        const sp = (p.proconfig ?? []).find((c) => c.startsWith("search_path="));
        const norm = (s: string) => s.replace(/\s+/g, "").replace(/"/g, "");
        const problems = [
          p.prosecdef ? null : "not SECURITY DEFINER",
          sp && norm(sp.slice("search_path=".length)) === norm(DEFINER_SEARCH_PATH)
            ? null
            : `search_path is ${sp ?? "unpinned"} (want ${DEFINER_SEARCH_PATH})`,
          p.can_execute ? null : "runtime role lacks EXECUTE",
        ].filter(Boolean);
        return problems.length ? `${p.proname}: ${problems.join(", ")}` : null;
      })
      .filter(Boolean);
    expect(bad).toEqual([]);
  });
});

// ── 7 · the same-household triggers ─────────────────────────────────────────

describe("7 · same-household triggers", () => {
  it("one per registry reference, calling the shared function with the right target, and no other", async () => {
    gate.assertReady();
    const rows = await ownerPrisma().$queryRaw<{ t: string; name: string; args: string; enabled: string }[]>`
      SELECT c.relname::text AS t, g.tgname::text AS name, encode(g.tgargs, 'escape') AS args, g.tgenabled::text AS enabled
        FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid
        JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = 'app_rls' AND p.proname = 'assert_same_household'`;
    const live = rows.map((r) => `${r.t}.${r.args.split("\\000").slice(0, 2).join("->")} ${r.enabled}`).sort();
    const want = ENTRIES.flatMap(([m, e]) => (e.sameHousehold ?? []).map((r) => `${m}.${r.fk}->${r.target} O`)).sort();
    expect(live).toEqual(want);
  });
});
