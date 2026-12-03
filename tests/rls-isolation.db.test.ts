/**
 * The generated isolation suite: `describe.each` over the registry. Fixtures come from the
 * DMMF-driven builder, staged as the OWNER for households A and B. Every assertion runs as the
 * restricted role: the app's own `prisma` under an explicit household-A scope, or a bare
 * connection with no scope at all.
 *
 * Per household-bound model, under scope A:
 *   1. findMany sees ALL of A's rows and NONE of B's;
 *   2. with no scope, the role sees nothing;
 *   3. updateMany / deleteMany aimed at B's row touch nothing, and B's row survives;
 *   4. a create carrying householdId = B is refused by the policy;
 *   5. household-child: A's household + B's parent is refused (composite FK);
 *   6. any other household-to-household reference pointed at B's row is refused;
 *   7. a raw `SELECT count(*)` equals A's count.
 * Globals: readable in scope and unscoped; the revoked writes are denied.
 * Deny-all: nothing is visible or insertable, scoped or not.
 *
 * A model the builder cannot build FAILS here (never skips): an unbuildable model is an
 * untested model.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { scopedTransaction } from "../src/db-scope";
import { prisma } from "../src/prisma";
import { RLS_REGISTRY, type RlsEntry, type RlsModelName } from "../src/rls-registry";
import { Prisma } from "../src/generated/prisma/client";

import { REVOKED_WRITES } from "./helpers/catalog-expectations";
import { ident, withAppConnection } from "./helpers/db-roles";
import {
  FixtureBuilder,
  delegateOf,
  fkRelations,
  hasHouseholdIdColumn,
  householdBoundModels,
  loadDatamodel,
  newRunTag,
  pkFields,
  pkWhere,
  tableName,
  type Datamodel,
  type DmmfField,
  type DmmfModel,
  type Row,
} from "./helpers/fixture-builder";
import {
  assertOwnerBypassesRls,
  assertRuntimeClientIsRlsSubject,
  createFixtureGate,
  disconnectOwnerPrisma,
  ownerPrisma,
} from "./helpers/test-db";
import { asHousehold } from "./helpers/test-scope";

const ENTRIES = Object.entries(RLS_REGISTRY) as [RlsModelName, RlsEntry][];
const HOUSEHOLD_BOUND_CLASSES = new Set([
  "household",
  "household-child",
  "household-root",
  "custom",
]);
/** Same-household targets: rows that belong to exactly one household. */
const isSingleHouseholdTarget = (model: string): boolean => {
  const cls = RLS_REGISTRY[model as RlsModelName]?.class;
  return cls === "household" || cls === "household-child" || model === "User";
};

const HOUSEHOLD_MODELS = ENTRIES.filter(([, e]) => HOUSEHOLD_BOUND_CLASSES.has(e.class));
const GLOBAL_MODELS = ENTRIES.filter(([, e]) => e.class === "global" || e.class === "infra-open");
const DENY_ALL_MODELS = ENTRIES.filter(([, e]) => e.class === "deny-all");

// Read at COLLECTION time so per-reference same-household tests are generated from the schema.
const COLLECTED_DM = await loadDatamodel();

/**
 * Every reference from `model` to a row that belongs to exactly one household, other than the
 * Household relation itself and the child's registry parent (tested by 5).
 */
function sameHouseholdRelationsOf(model: RlsModelName, entry: RlsEntry): DmmfField[] {
  const m = COLLECTED_DM.models.find((x) => x.name === model);
  if (!m) return [];
  return fkRelations(m).filter(
    (r) =>
      r.type !== "Household" &&
      isSingleHouseholdTarget(r.type) &&
      !(entry.parent && (r.relationFromFields ?? []).includes(entry.parent.fk)),
  );
}

let dm: Datamodel;
let builder: FixtureBuilder;
const hh = { A: "", B: "" };
const rows = new Map<string, { A: Row; B: Row }>();
const buildErrors = new Map<string, unknown>();

const gate = createFixtureGate("rls-isolation");

beforeAll(
  () =>
    gate.run(async () => {
      await assertOwnerBypassesRls();
      await assertRuntimeClientIsRlsSubject();
      dm = await loadDatamodel();
      const bound = householdBoundModels(dm);
      builder = new FixtureBuilder(ownerPrisma(), dm, {
        runTag: newRunTag(),
        sharedModels: new Set(dm.models.map((m) => m.name).filter((n) => !bound.has(n))),
      });
      hh.A = await builder.household("A");
      hh.B = await builder.household("B");
      for (const [model] of ENTRIES) {
        try {
          rows.set(model, {
            A: await builder.ensure(model, hh.A),
            B: await builder.ensure(model, hh.B),
          });
        } catch (err) {
          buildErrors.set(model, err);
        }
      }
    }),
  180_000,
);

afterAll(async () => {
  const problems = builder ? await builder.cleanup() : [];
  await disconnectOwnerPrisma();
  expect(problems, "fixture cleanup").toEqual([]);
});

// ── helpers ─────────────────────────────────────────────────────────────────

function modelOf(name: string): DmmfModel {
  const m = dm.models.find((x) => x.name === name);
  if (!m) throw new Error(`no model ${name}`);
  return m;
}

/** Fixture rows for `model`, or the build error — a model that cannot be built FAILS. */
function fixture(model: string): { A: Row; B: Row } {
  gate.assertReady();
  const err = buildErrors.get(model);
  if (err) throw err;
  const r = rows.get(model);
  if (!r) throw new Error(`[rls-isolation] no fixture for ${model} (never attempted)`);
  return r;
}

type Counting = {
  findMany(a: { where?: Row; select: Row }): Promise<Row[]>;
  count(a: { where?: Row }): Promise<number>;
  updateMany(a: { where: Row; data: Row }): Promise<{ count: number }>;
  deleteMany(a: { where: Row }): Promise<{ count: number }>;
  create(a: { data: Row }): Promise<Row>;
};
const runtime = (model: string) => delegateOf(prisma, model) as unknown as Counting;
const owner = (model: string) => delegateOf(ownerPrisma(), model) as unknown as Counting;

/**
 * The owner-side `where` for the rows household `h` may SEE under the policy
 * (`null` = no scope). `none` = the policy admits no row.
 */
function visibleWhere(model: RlsModelName, h: string | null): Row | "none" {
  if (model === "Household") return h ? { id: h } : "none";
  if (!hasHouseholdIdColumn(modelOf(model))) {
    throw new Error(`${model}: no householdId column`);
  }
  return h ? { householdId: h } : "none";
}

async function ownerVisibleKeys(model: RlsModelName, h: string | null): Promise<string[]> {
  const where = visibleWhere(model, h);
  if (where === "none") return [];
  const m = modelOf(model);
  const select = Object.fromEntries(pkFields(m).map((f) => [f, true]));
  return (await owner(model).findMany({ where, select })).map((r) => keyOf(m, r)).sort();
}

function keyOf(m: DmmfModel, r: Row): string {
  return pkFields(m)
    .map((f) => String(r[f]))
    .join("|");
}

/** A write that changes nothing if it lands: a field set to the row's own value. */
function noopData(m: DmmfModel, row: Row): Row {
  const fk = new Set(fkRelations(m).flatMap((r) => r.relationFromFields ?? []));
  const pk = new Set(pkFields(m));
  const f =
    m.fields.find(
      (x) =>
        x.kind === "scalar" &&
        x.isRequired &&
        !pk.has(x.name) &&
        !fk.has(x.name) &&
        x.type === "String",
    ) ??
    m.fields.find(
      (x) => x.kind === "scalar" && !pk.has(x.name) && !fk.has(x.name) && row[x.name] != null,
    );
  const name = f?.name ?? pkFields(m)[0];
  return { [name]: row[name] };
}

function errText(err: unknown): string {
  if (!err) return "";
  const e = err as { message?: string; code?: string; meta?: unknown; cause?: unknown };
  return [e.code, e.message, JSON.stringify(e.meta ?? null), e.cause ? errText(e.cause) : ""].join(
    " ",
  );
}

const RLS_REFUSAL = /row-level security|42501/i;
const PRIVILEGE_REFUSAL = /permission denied|42501/i;
const FK_REFUSAL = /foreign key|23503|P2003/i;
/** The constraint trigger (`app_rls.assert_same_household`): a RAISE, never a missing row. */
const SAME_HOUSEHOLD_REFUSAL = /assert_same_household|same.household|P0001/i;

/**
 * Columns a probe must move ALONGSIDE the foreign key, because a CHECK constraint couples them.
 * Setting the FK alone would be refused by the CHECK (23514) before the trigger could fire: a
 * refusal that proves nothing about isolation. A new coupling shows up as a 23514 in a red case
 * 6; add the entry.
 */
const FK_COMPANIONS: Record<string, Record<string, Row>> = {
  // `Account_owner_matches_ownership`: only an INDIVIDUAL account has an owner.
  Account: { ownerUserId: { ownership: "INDIVIDUAL" } },
};

class ProbeRollback {
  constructor(readonly value: unknown) {}
}
type ProbeResult<T> = { ok: true; value: T } | { ok: false; text: string };

/**
 * Run a WRITE probe as the runtime role under scope A inside a scoped transaction that
 * is ALWAYS rolled back. A write that should have been refused but was not
 * therefore leaves nothing behind — it cannot delete B's fixtures (or cascade
 * into other models' fixtures) and turn one missing policy into a page of
 * unrelated failures.
 */
async function probeAsA<T>(
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<ProbeResult<T>> {
  try {
    await asHousehold(hh.A, () =>
      scopedTransaction(async (tx) => {
        throw new ProbeRollback(await fn(tx));
      }),
    );
    throw new Error("[rls-isolation] probe transaction committed — it must always roll back");
  } catch (err) {
    if (err instanceof ProbeRollback) return { ok: true, value: err.value as T };
    return { ok: false, text: errText(err) };
  }
}

const inTx = (tx: Prisma.TransactionClient, model: string) =>
  delegateOf(tx, model) as unknown as Counting;

function describeOutcome(r: ProbeResult<unknown>): string {
  return r.ok ? `SUCCEEDED (${JSON.stringify(r.value)?.slice(0, 80)})` : r.text.slice(0, 200);
}

// ── household-bound models ─────────────────────────────────────────────────

describe.each(HOUSEHOLD_MODELS)("%s (household-bound)", (model, entry) => {
  const table = () => tableName(modelOf(model));

  it("1 · findMany under scope A sees all of A's rows and none of B's", async () => {
    const f = fixture(model);
    const m = modelOf(model);
    const select = Object.fromEntries(pkFields(m).map((k) => [k, true]));
    const seen = (await asHousehold(hh.A, () => runtime(model).findMany({ select })))
      .map((r) => keyOf(m, r))
      .sort();
    expect(seen).not.toContain(keyOf(m, f.B));
    expect(seen).toContain(keyOf(m, f.A));
    expect(seen).toEqual(await ownerVisibleKeys(model, hh.A));
  });

  it("2 · with no scope, the runtime role sees no household row", async () => {
    fixture(model);
    const expected = (await ownerVisibleKeys(model, null)).length;
    const n = await withAppConnection(async (tx) => {
      const r = await tx.q<{ n: number }>(`SELECT count(*)::int AS n FROM ${ident(table())}`);
      if (r.error) throw new Error(r.error.message);
      return r.rows[0].n;
    });
    expect(n).toBe(expected);
  });

  it("7 · raw SELECT count(*) under scope A equals A's count", async () => {
    fixture(model);
    const [{ n }] = await asHousehold(hh.A, () =>
      prisma.$queryRaw<{ n: number }[]>(
        Prisma.sql`SELECT count(*)::int AS n FROM ${Prisma.raw(ident(table()))}`,
      ),
    );
    expect(n).toBe((await ownerVisibleKeys(model, hh.A)).length);
  });

  it("4 · a create carrying householdId = B is rejected by the policy", async () => {
    fixture(model);
    const data =
      model === "Household"
        ? await builder.dataFor("Household", `${hh.B}_x`, { id: `${hh.B}_x` })
        : await builder.dataFor(model, hh.B, {}, [], { freshParents: true });
    const r = await probeAsA((tx) => inTx(tx, model).create({ data }));
    expect(r.ok ? describeOutcome(r) : r.text).toMatch(RLS_REFUSAL);
  });

  if (entry.class === "household-child") {
    it("5 · A's household with B's parent is rejected (composite FK)", async () => {
      fixture(model);
      const m = modelOf(model);
      const parentFk = entry.parent!.fk;
      const rel = fkRelations(m).find((r) => (r.relationFromFields ?? []).includes(parentFk));
      expect(rel, `${model}: no relation carries ${parentFk}`).toBeDefined();
      // A FRESH parent in B: B's canonical parent already has a child whose
      // uniques this attempt would otherwise collide with (P2002 masks the FK).
      const parentB = await builder.buildFreshOrCanonical(rel!.type, hh.B);
      const patch: Row = { householdId: hh.A };
      (rel!.relationFromFields ?? []).forEach((from, i) => {
        if (from !== "householdId") patch[from] = parentB[rel!.relationToFields![i]];
      });
      const data = await builder.dataFor(model, hh.A, patch, [], { freshParents: true });
      const r = await probeAsA((tx) => inTx(tx, model).create({ data }));
      expect(r.ok ? describeOutcome(r) : r.text).toMatch(FK_REFUSAL);
    });
  }

  // Every other reference from this model to a single-household row, one
  // test per reference (derived from the DMMF at collection time, so a new
  // reference gets a test without anyone writing one).
  const refs = sameHouseholdRelationsOf(model, entry);
  if (refs.length > 0) {
    it.each(refs.map((r) => [r.name, r.type, r] as const))(
      "6 · %s → %s pointed at B's row is rejected",
      async (_name, target, rel) => {
        const f = fixture(model);
        const m = modelOf(model);
        fixture(target);
        // A fresh target in B, for the same unique-collision reason as test 5.
        const targetB = await builder.buildFreshOrCanonical(target, hh.B);
        const from = rel.relationFromFields ?? [];
        const data: Row = {};
        from.forEach((f0, i) => {
          if (f0 !== "householdId") data[f0] = targetB[rel.relationToFields![i]];
        });
        Object.assign(data, FK_COMPANIONS[model]?.[from[0]] ?? {});
        // A composite reference (…, householdId) is refused by its FK; a plain one
        // by the trigger. B's target EXISTS, so a plain FK error is never the
        // right refusal — it would mean the probe proved nothing.
        const want = from.includes("householdId") ? FK_REFUSAL : SAME_HOUSEHOLD_REFUSAL;
        const r = await probeAsA((tx) =>
          inTx(tx, model).updateMany({ where: pkWhere(m, f.A), data }),
        );
        expect(r.ok ? describeOutcome(r) : r.text).toMatch(want);
      },
    );
  }

  it("3 · updateMany / deleteMany aimed at B's row touch nothing; B's row survives", async () => {
    const f = fixture(model);
    const m = modelOf(model);
    const where = pkWhere(m, f.B);
    const outcome = async (op: (tx: Prisma.TransactionClient) => Promise<{ count: number }>) => {
      const r = await probeAsA(op);
      if (r.ok) return `count=${r.value.count}`;
      // A revoked UPDATE/DELETE (append-only tables) is also "touched nothing".
      return PRIVILEGE_REFUSAL.test(r.text) && !/row-level/.test(r.text)
        ? "count=0"
        : `error: ${r.text.slice(0, 160)}`;
    };
    const upd = await outcome((tx) =>
      inTx(tx, model).updateMany({ where, data: noopData(m, f.B) }),
    );
    const del = await outcome((tx) => inTx(tx, model).deleteMany({ where }));
    expect({ updateMany: upd, deleteMany: del }).toEqual({
      updateMany: "count=0",
      deleteMany: "count=0",
    });
    expect(await owner(model).count({ where })).toBe(1);
  });
});

// ── globals ─────────────────────────────────────────────────────────────────

describe.each(GLOBAL_MODELS)("%s (global)", (model) => {
  it("is readable under a household scope", async () => {
    const f = fixture(model);
    const m = modelOf(model);
    const n = await asHousehold(hh.A, () => runtime(model).count({ where: pkWhere(m, f.A) }));
    expect(n).toBe(1);
  });

  it("is readable with no scope", async () => {
    const f = fixture(model);
    const m = modelOf(model);
    const [pk] = pkFields(m);
    const n = await withAppConnection(async (tx) => {
      const r = await tx.q<{ n: number }>(
        `SELECT count(*)::int AS n FROM ${ident(tableName(m))} WHERE ${ident(pk)} = $1`,
        [f.A[pk]],
      );
      if (r.error) throw new Error(r.error.message);
      return r.rows[0].n;
    });
    expect(n).toBe(1);
  });

  it("the revoked writes are denied to the runtime role", async () => {
    fixture(model);
    const m = modelOf(model);
    const t = ident(tableName(m));
    const [pk] = pkFields(m);
    const probes: Record<string, string> = {
      INSERT: `INSERT INTO ${t} DEFAULT VALUES`,
      UPDATE: `UPDATE ${t} SET ${ident(pk)} = ${ident(pk)} WHERE false`,
      DELETE: `DELETE FROM ${t} WHERE false`,
    };
    const want = REVOKED_WRITES[model] ?? [];
    const allowed = await withAppConnection(async (tx) => {
      const out: string[] = [];
      for (const p of want) {
        const r = await tx.q(probes[p]);
        if (r.error?.code !== "42501") out.push(`${p}: ${r.error ? r.error.message : "succeeded"}`);
      }
      return out;
    });
    expect(allowed).toEqual([]);
  });
});

// ── deny-all ────────────────────────────────────────────────────────────────

describe.each(DENY_ALL_MODELS)("%s (deny-all)", (model) => {
  it("nothing is visible to the runtime role — scoped or not", async () => {
    fixture(model);
    const m = modelOf(model);
    const t = ident(tableName(m));
    const counts = await withAppConnection(async (tx) => {
      const bare = await tx.q<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`);
      await tx.q(`SELECT set_config('app.current_household_id', $1, true)`, [hh.A]);
      const scoped = await tx.q<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`);
      return {
        bare: bare.error ? `error ${bare.error.code}` : bare.rows[0].n,
        scoped: scoped.error ? `error ${scoped.error.code}` : scoped.rows[0].n,
      };
    });
    // 0 rows, or no SELECT privilege at all — both are "nothing visible".
    const nothing = (v: number | string) => v === 0 || v === "error 42501";
    expect(counts, JSON.stringify(counts)).toSatisfy(
      (c: { bare: number | string; scoped: number | string }) =>
        nothing(c.bare) && nothing(c.scoped),
    );
    expect(await owner(model).count({})).toBeGreaterThan(0);
  });

  it("an insert by the runtime role is refused", async () => {
    fixture(model);
    const data = await builder.dataFor(model, hh.A);
    const r = await probeAsA((tx) => inTx(tx, model).create({ data }));
    expect(r.ok ? describeOutcome(r) : r.text).toMatch(RLS_REFUSAL);
  });
});
