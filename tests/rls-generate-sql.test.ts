/**
 * The generator: the checked-in migrations are exactly its output, and the maps that let an
 * applied migration stay immutable (the ADD and DROP cases) hold in both directions. The
 * live-catalog half is tests/rls-catalog.db.test.ts.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  canonicalPolicies,
  enforcePrivilegesSqlCurrent,
  expectedCheckedIn,
  FROZEN_DROPPED_MODELS,
  LATEST_PRIVILEGES_MIGRATION,
  laterMigrationSql,
  modelPolicyBlockSql,
  modelsInPoliciesSql,
  P_HH,
  POLICIES_IN_LATER_MIGRATIONS,
  POLICIES_MIGRATION,
  PRIVILEGE_REVOKES_LATER,
  SAME_HOUSEHOLD_IN_LATER_MIGRATIONS,
  SAME_HOUSEHOLD_MIGRATION,
  sameHouseholdTriggerSql,
  strictPolicyDiff,
  STRICT_MIGRATION,
} from "../scripts/rls-generate-sql";
import { RLS_REGISTRY, type RlsEntry, type RlsModelName } from "../src/rls-registry";

const root = path.resolve(import.meta.dirname, "..");
const read = (rel: string) => readFileSync(path.resolve(root, rel), "utf8");
const entries = Object.entries(RLS_REGISTRY) as [RlsModelName, RlsEntry][];
const canonical = canonicalPolicies();

describe("the checked-in SQL", () => {
  it("is the generator's output", () => {
    for (const [rel, sql] of Object.entries(expectedCheckedIn(root))) expect(read(rel), rel).toBe(sql);
  });

  it("the latest privileges migration carries the CURRENT function verbatim, every later revoke in it", () => {
    const shipped = read(LATEST_PRIVILEGES_MIGRATION);
    expect(shipped).toContain(enforcePrivilegesSqlCurrent());
    for (const [model, privs] of Object.entries(PRIVILEGE_REVOKES_LATER)) {
      expect(shipped, model).toContain(`REVOKE ${privs!.join(", ")} ON TABLE public."${model}" FROM app_user`);
    }
  });
});

describe("the ADD case", () => {
  it("a model added after the policies migration carries its generated block in its own", () => {
    const later = Object.entries(POLICIES_IN_LATER_MIGRATIONS) as [RlsModelName, string][];
    expect(later.map(([m]) => m)).toEqual(["Goal"]);
    for (const [model, migration] of later) {
      expect(read(migration), model).toContain(modelPolicyBlockSql(model));
      expect(read(migration), model).toContain(laterMigrationSql(model));
    }
  });

  it("a reference added after the triggers migration carries its trigger in its own", () => {
    for (const [key, migration] of Object.entries(SAME_HOUSEHOLD_IN_LATER_MIGRATIONS)) {
      const [model, fk] = key.split(".") as [RlsModelName, string];
      const ref = (RLS_REGISTRY[model] as RlsEntry | undefined)?.sameHousehold?.find((r) => r.fk === fk);
      expect(ref, `${key} names no registry reference`).toBeDefined();
      expect(read(migration), key).toContain(sameHouseholdTriggerSql(model, ref!));
    }
  });

  it("a registry reference is in exactly one place: the frozen file, or a later migration", () => {
    const frozen = read(SAME_HOUSEHOLD_MIGRATION);
    const wrong: string[] = [];
    for (const [model, e] of entries) {
      for (const r of e.sameHousehold ?? []) {
        const inFrozen = frozen.includes(sameHouseholdTriggerSql(model, r));
        const inLater = SAME_HOUSEHOLD_IN_LATER_MIGRATIONS[`${model}.${r.fk}`] !== undefined;
        if (inFrozen === inLater) wrong.push(`${model}.${r.fk}: ${inFrozen ? "in BOTH" : "in NEITHER"}`);
      }
    }
    expect(wrong).toEqual([]);
    // The applied file's count. It never moves: a new reference is a later-migration entry.
    expect(frozen.match(/^CREATE CONSTRAINT TRIGGER/gm)).toHaveLength(4);
  });
});

describe("the DROP case", () => {
  it("the policies migration covers every registry model, less the later ones, PLUS the dropped ones", () => {
    const covered = modelsInPoliciesSql(read(POLICIES_MIGRATION));
    const later = new Set(Object.keys(POLICIES_IN_LATER_MIGRATIONS));
    const dropped = Object.keys(FROZEN_DROPPED_MODELS);
    expect([...covered].sort()).toEqual([...entries.map(([m]) => m).filter((m) => !later.has(m)), ...dropped].sort());
    for (const m of dropped) {
      expect(RLS_REGISTRY[m as RlsModelName], `${m} is both dropped and live`).toBeUndefined();
      expect(read("prisma/migrations/20260301000000_drop_tag/migration.sql")).toContain(`DROP TABLE "${m}"`);
    }
  });
});

describe("the canonical policies", () => {
  it("every household and household-child table carries exactly P_HH", () => {
    for (const [model, entry] of entries) {
      if (entry.class !== "household" && entry.class !== "household-child") continue;
      expect(canonical[model], model).toEqual([{ name: "rls_household", command: "ALL", using: P_HH, withCheck: P_HH }]);
    }
  });

  it("policy text never varies by mode", () => {
    for (const p of Object.values(canonical).flat()) {
      expect(`${p!.using} ${p!.withCheck}`).not.toMatch(/mode\(|transitional/);
    }
  });

  it("the flip owes exactly what the transition left behind, and its migration pays it", () => {
    expect(strictPolicyDiff().map((d) => `${d.kind} ${d.model}.${d.policy.name}`)).toEqual(["drop Currency.rls_unscoped_write"]);
    expect(read(STRICT_MIGRATION)).toContain(`DROP POLICY rls_unscoped_write ON "Currency";`);
  });
});
