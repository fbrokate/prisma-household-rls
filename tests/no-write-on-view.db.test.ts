/**
 * No write on view. `viewEverything` stands for whatever your application does to SHOW a
 * household: point it at your pages or your GET handlers. Here it reads every household-bound
 * model through the runtime client. The digest must not move, and the RED cases prove it would.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { prisma } from "../src/prisma";
import { withOwnerConnection } from "./helpers/db-roles";
import { delegateOf, FixtureBuilder, householdBoundModels, loadDatamodel, newRunTag, type Datamodel } from "./helpers/fixture-builder";
import { householdDigest, moved, type Allowance, type HouseholdDigest } from "./helpers/household-digest";
import { createFixtureGate, disconnectOwnerPrisma, ownerPrisma } from "./helpers/test-db";
import { asHousehold } from "./helpers/test-scope";

let dm: Datamodel;
let builder: FixtureBuilder;
let hh = "";
const gate = createFixtureGate("no-write-on-view");

beforeAll(() =>
  gate.run(async () => {
    dm = await loadDatamodel();
    const bound = householdBoundModels(dm);
    builder = new FixtureBuilder(ownerPrisma(), dm, {
      runTag: newRunTag(),
      sharedModels: new Set(dm.models.map((m) => m.name).filter((n) => !bound.has(n))),
    });
    hh = await builder.household("view");
    for (const m of bound) await builder.ensure(m, hh);
  }),
);

afterAll(async () => {
  const problems = builder ? await builder.cleanup() : [];
  await disconnectOwnerPrisma();
  expect(problems).toEqual([]);
});

const digest = (): Promise<HouseholdDigest> => withOwnerConnection((c) => householdDigest(c, hh));

async function viewEverything(): Promise<void> {
  await asHousehold(hh, async () => {
    for (const m of householdBoundModels(dm)) {
      await (delegateOf(prisma, m) as unknown as { findMany(): Promise<unknown[]> }).findMany();
    }
  });
}

/** Run `act` between two digests, with the household's writes undone afterwards by the caller. */
async function around(act: () => Promise<unknown>, allowed?: readonly Allowance[]): Promise<string[]> {
  const before = await digest();
  await act();
  return moved(before, await digest(), allowed);
}

describe("no write on view", () => {
  it("the digest covers every table with a household, and the household itself", async () => {
    gate.assertReady();
    const d = await digest();
    expect([...d.keys()].sort()).toEqual([...householdBoundModels(dm)].sort());
    expect([...d].filter(([, rows]) => rows.size === 0)).toEqual([]);
  });

  it("viewing every model writes nothing", async () => {
    gate.assertReady();
    expect(await around(viewEverything)).toEqual([]);
  });

  it("RED: an in-place rewrite, which moves no count, is caught by column", async () => {
    gate.assertReady();
    expect(await around(() => asHousehold(hh, () => prisma.account.updateMany({ data: { name: "stamped" } })))).toEqual([
      "Account: name written",
    ]);
    expect(await around(() => asHousehold(hh, () => prisma.household.updateMany({ data: { name: "stamped" } })))).toEqual([
      "Household: name written",
    ]);
  });

  it("an allowance admits exactly what it names: the insert, not the rewrite, and not another kind of insert", async () => {
    gate.assertReady();
    const audit: Allowance[] = [
      { table: "AuditLog", scope: "insert-only", insertWhere: { column: "action", equals: "VIEWED" }, reason: "a view is recorded" },
    ];
    const log = (action: string) => () => asHousehold(hh, () => prisma.auditLog.create({ data: { householdId: hh, action } }));
    expect(await around(log("VIEWED"))).toEqual(["AuditLog: a row inserted"]);
    expect(await around(log("VIEWED"), audit)).toEqual([]);
    expect(await around(log("DELETED"), audit)).toEqual(["AuditLog: a row inserted with action = DELETED"]);
    const named: Allowance[] = [{ table: "Account", scope: "columns", columns: ["name"], reason: "example" }];
    const rename = () => asHousehold(hh, () => prisma.account.updateMany({ data: { name: `n${Date.now()}` } }));
    expect(await around(rename, named)).toEqual([]);
  });
});
