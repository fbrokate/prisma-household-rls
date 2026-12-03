/**
 * Right-to-erasure reaches every row. One row of EVERY household-bound model is staged (by the
 * fixture builder, so a new model joins without anyone writing it in), the household is erased,
 * and nothing of it remains but the attestation and the anonymised stubs.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { anonymizeHouseholdUsers } from "../src/app-private";
import { registerRequestScopeInvalidator } from "../src/db-scope";
import { eraseHousehold } from "../src/erase-household";
import { FixtureBuilder, hasHouseholdIdColumn, householdBoundModels, loadDatamodel, newRunTag, type Datamodel } from "./helpers/fixture-builder";
import { ident, withOwnerConnection } from "./helpers/db-roles";
import { createFixtureGate, disconnectOwnerPrisma, ownerPrisma } from "./helpers/test-db";
import { asHousehold } from "./helpers/test-scope";

let dm: Datamodel;
let builder: FixtureBuilder;
let erased = "";
let kept = "";
let keyId = "";
let userId = "";
let before: Record<string, number> = {};
let after: Record<string, number> = {};
let keptBefore: Record<string, number> = {};
let keptAfter: Record<string, number> = {};
let invalidated: readonly string[] = [];
let result: Awaited<ReturnType<typeof eraseHousehold>>;
const gate = createFixtureGate("erasure");

async function census(householdId: string): Promise<Record<string, number>> {
  return withOwnerConnection(async (c) => {
    const out: Record<string, number> = {};
    for (const m of dm.models) {
      const col = m.name === "Household" ? "id" : hasHouseholdIdColumn(m) ? "householdId" : null;
      if (!col) continue;
      const r = await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${ident(m.name)} WHERE ${ident(col)} = $1`, [householdId]);
      out[m.name] = r.rows[0].n;
    }
    return out;
  });
}

beforeAll(() =>
  gate.run(async () => {
    dm = await loadDatamodel();
    const bound = householdBoundModels(dm);
    builder = new FixtureBuilder(ownerPrisma(), dm, {
      runTag: newRunTag(),
      sharedModels: new Set(dm.models.map((m) => m.name).filter((n) => !bound.has(n))),
    });
    erased = await builder.household("erased");
    kept = await builder.household("kept");
    for (const h of [erased, kept]) for (const m of bound) await builder.ensure(m, h);
    keyId = (await builder.ensure("HouseholdKey", erased)).id as string;
    userId = (await builder.ensure("User", erased)).id as string;
    before = await census(erased);
    keptBefore = await census(kept);
    registerRequestScopeInvalidator((ids) => (invalidated = ids));
    result = await eraseHousehold(erased);
    after = await census(erased);
    keptAfter = await census(kept);
  }),
);

afterAll(async () => {
  registerRequestScopeInvalidator(() => undefined);
  const problems = builder ? await builder.cleanup() : [];
  await disconnectOwnerPrisma();
  expect(problems).toEqual([]);
});

describe("eraseHousehold", () => {
  it("every household-bound model had a row, and none has one after, but the audit trail", () => {
    gate.assertReady();
    expect(Object.entries(before).filter(([, n]) => n === 0)).toEqual([]);
    expect(Object.entries(after).filter(([, n]) => n > 0).map(([m]) => m)).toEqual(["AuditLog"]);
  });

  it("the other household is untouched", () => {
    gate.assertReady();
    expect(keptAfter).toEqual(keptBefore);
  });

  it("the member survives as an anonymised stub, and its cached scope is dropped", async () => {
    gate.assertReady();
    const stub = await ownerPrisma().user.findUnique({ where: { id: userId } });
    expect(stub).toMatchObject({ email: `erased+${userId}@invalid`, name: null, hashedPassword: "", householdId: null });
    expect(stub!.anonymizedAt).not.toBeNull();
    expect(invalidated).toEqual([userId]);
  });

  it("nobody anonymises a household that is not their scope's own", async () => {
    gate.assertReady();
    await expect(asHousehold(erased, () => anonymizeHouseholdUsers(kept))).rejects.toThrow(/not the scoped household/);
  });
});

describe("CASCADE_EXCEPTIONS: HouseholdKey is destroyed and attested by eraseHousehold", () => {
  it("the key is gone, and the attestation naming it outlives the household", async () => {
    gate.assertReady();
    expect(result.keysDestroyed).toEqual([keyId]);
    expect(await ownerPrisma().householdKey.count({ where: { householdId: erased } })).toBe(0);
    const [row] = await ownerPrisma().auditLog.findMany({ where: { householdId: erased, action: "HOUSEHOLD_ERASED" } });
    expect(row.metadata).toEqual({ keysDestroyed: [keyId] });
    expect(await ownerPrisma().household.count({ where: { id: erased } })).toBe(0);
  });

  it("a bare DELETE of the household would have left the key behind: that is why it is an exception", async () => {
    gate.assertReady();
    const left = await withOwnerConnection(async (c) => {
      await c.query(`DELETE FROM "Household" WHERE id = $1`, [kept]);
      return (await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM "HouseholdKey" WHERE "householdId" = $1`, [kept])).rows[0].n;
    }); // rolled back
    expect(left).toBe(1);
  });
});
