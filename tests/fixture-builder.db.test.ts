/**
 * The fixture builder, proved on its own. The isolation suite is only as strong as its
 * fixtures, so this builds EVERY registry model for two households as the owner and asserts
 * each lands in the right household. It needs no policies: a red isolation suite beside a green
 * one of these means a policy, never the fixtures.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { RLS_REGISTRY } from "../src/rls-registry";

import {
  assertOwnerBypassesRls,
  createFixtureGate,
  disconnectOwnerPrisma,
  ownerPrisma,
} from "./helpers/test-db";
import {
  FixtureBuildError,
  FixtureBuilder,
  hasHouseholdIdColumn,
  householdBoundModels,
  loadDatamodel,
  newRunTag,
  pkWhere,
  delegateOf,
  type Datamodel,
  type Row,
} from "./helpers/fixture-builder";

const MODELS = Object.keys(RLS_REGISTRY).sort();

function pkKey(m: Parameters<typeof pkWhere>[0], row: Row): string {
  return JSON.stringify(pkWhere(m, row));
}

let builder: FixtureBuilder;
let dm: Datamodel;
const hh: { A: string; B: string } = { A: "", B: "" };
const built = new Map<string, { A?: Row; B?: Row; error?: unknown }>();

const gate = createFixtureGate("rls-fixture-builder");

beforeAll(
  () =>
    gate.run(async () => {
      await assertOwnerBypassesRls();
      dm = await loadDatamodel();
      const bound = householdBoundModels(dm);
      builder = new FixtureBuilder(ownerPrisma(), dm, {
        runTag: newRunTag(),
        sharedModels: new Set(dm.models.map((m) => m.name).filter((n) => !bound.has(n))),
      });
      hh.A = await builder.household("A");
      hh.B = await builder.household("B");
      for (const model of MODELS) {
        const entry: { A?: Row; B?: Row; error?: unknown } = {};
        try {
          entry.A = await builder.ensure(model, hh.A);
          entry.B = await builder.ensure(model, hh.B);
        } catch (err) {
          entry.error = err;
        }
        built.set(model, entry);
      }
    }),
  120_000,
);

afterAll(async () => {
  const problems = builder ? await builder.cleanup() : [];
  await disconnectOwnerPrisma();
  expect(problems).toEqual([]);
});

describe("every registry model is buildable for households A and B", () => {
  it("the datamodel and the registry name the same models", () => {
    gate.assertReady();
    expect(dm.models.map((m) => m.name).sort()).toEqual(MODELS);
  });

  it.each(MODELS)("%s", (model) => {
    gate.assertReady();
    const entry = built.get(model);
    expect(entry, `${model} was never attempted`).toBeDefined();
    if (entry?.error) throw entry.error;
    expect(entry?.A).toBeDefined();
    expect(entry?.B).toBeDefined();
    const m = dm.models.find((x) => x.name === model)!;
    const bound = householdBoundModels(dm).has(model);
    // A household-bound model gets one row PER household; a shared one, one row.
    expect(pkKey(m, entry!.A!) === pkKey(m, entry!.B!), `${model}: A and B share a row`).toBe(
      !bound,
    );
    if (model === "Household") {
      expect(entry!.A!.id).toBe(hh.A);
      expect(entry!.B!.id).toBe(hh.B);
    } else if (hasHouseholdIdColumn(m) && householdBoundModels(dm).has(model)) {
      expect(entry!.A!.householdId).toBe(hh.A);
      expect(entry!.B!.householdId).toBe(hh.B);
    }
  });
});

describe("the builder never skips", () => {
  it("a model the database refuses is a FixtureBuildError naming the model", async () => {
    const refusing = {
      widget: {
        create: async () => {
          throw new Error('new row violates check constraint "Widget_shape_check"');
        },
      },
    };
    const synthetic: Datamodel = {
      enums: [],
      models: [
        {
          name: "Widget",
          dbName: null,
          primaryKey: null,
          fields: [
            {
              name: "id",
              kind: "scalar",
              type: "String",
              isRequired: true,
              isList: false,
              isId: true,
              isUnique: false,
              hasDefaultValue: true,
            },
            {
              name: "shape",
              kind: "scalar",
              type: "String",
              isRequired: true,
              isList: false,
              isId: false,
              isUnique: false,
              hasDefaultValue: false,
            },
          ],
        },
      ],
    };
    const b = new FixtureBuilder(refusing as never, synthetic, {
      runTag: "t",
      sharedModels: new Set(["Widget"]),
    });
    const err = await b.build("Widget", "hh").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FixtureBuildError);
    expect((err as FixtureBuildError).model).toBe("Widget");
    expect((err as Error).message).toMatch(/fixture-overrides\.ts/);
  });

  it("a staged row is owner-visible (the builder writes through the owner, not the scope under test)", async () => {
    gate.assertReady();
    const acct = built.get("Account")?.A;
    expect(acct).toBeDefined();
    const n = await (
      delegateOf(ownerPrisma(), "Account") as unknown as {
        count(a: { where: Row }): Promise<number>;
      }
    ).count({ where: { id: acct!.id } });
    expect(n).toBe(1);
  });
});
