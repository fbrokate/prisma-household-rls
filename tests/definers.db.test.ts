/** The privileged paths, each end to end as the restricted role, with no household in scope. */
import { randomBytes } from "node:crypto";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  authUserByEmail,
  consumePasswordReset,
  householdsForSweep,
  insertPreHouseholdAudit,
  issuePasswordReset,
  recordLoginFailure,
  sessionScope,
  upsertCurrency,
} from "../src/app-private";
import { registerRequestScopeResolver, clearRequestScopeResolverForTests, currentScope, type DbScope } from "../src/db-scope";
import { prisma } from "../src/prisma";
import { withAppConnection } from "./helpers/db-roles";
import { createFixtureGate, disconnectOwnerPrisma, ownerPrisma } from "./helpers/test-db";
import { asHousehold } from "./helpers/test-scope";

const tag = randomBytes(4).toString("hex");
const hh = `definers-${tag}`;
const userId = `user-${tag}`;
const email = `person-${tag}@example.test`;
const code = `T${tag.slice(0, 4)}`.toUpperCase();
const gate = createFixtureGate("definers");

beforeAll(() =>
  gate.run(async () => {
    await ownerPrisma().household.create({ data: { id: hh, name: hh } });
    await ownerPrisma().user.create({ data: { id: userId, email, hashedPassword: "hash-1", householdId: hh } });
  }),
);

afterAll(async () => {
  clearRequestScopeResolverForTests();
  await ownerPrisma().auditLog.deleteMany({ where: { id: tag } });
  await ownerPrisma().currency.deleteMany({ where: { code } });
  await ownerPrisma().user.deleteMany({ where: { id: userId } });
  await ownerPrisma().household.deleteMany({ where: { id: hh } });
  await disconnectOwnerPrisma();
});

describe("auth, before a household is in scope", () => {
  it("the credential is readable by the definer and by nothing else", async () => {
    gate.assertReady();
    expect(await authUserByEmail(email)).toMatchObject({ id: userId, hashed_password: "hash-1", household_id: hh });
    // Not by a default read (the client omits it), and not by asking for it (the column is revoked).
    const row = await asHousehold(hh, () => prisma.user.findUniqueOrThrow({ where: { id: userId } }));
    expect(row).not.toHaveProperty("hashedPassword");
    await expect(
      asHousehold(hh, () => prisma.user.findUnique({ where: { id: userId }, select: { hashedPassword: true } })),
    ).rejects.toThrow(/denied|42501/i);
  });

  it("a failed login counts and locks; the runtime role cannot reset its own counter", async () => {
    gate.assertReady();
    expect(await recordLoginFailure(userId, 2, 60)).toMatchObject({ attempts: 1, locked_until: null });
    const second = await recordLoginFailure(userId, 2, 60);
    expect(second!.attempts).toBe(2);
    expect(second!.locked_until).not.toBeNull();
    await expect(
      asHousehold(hh, () => prisma.user.update({ where: { id: userId }, data: { failedLoginAttempts: 0 } }), { userId }),
    ).rejects.toThrow(/denied|42501/i);
  });

  it("a password reset is single use, even raced", async () => {
    gate.assertReady();
    expect(await issuePasswordReset("nobody@example.test", `none-${tag}`, 60)).toBe(false);
    expect(await issuePasswordReset(email, `token-${tag}`, 60)).toBe(true);
    const raced = await Promise.all([consumePasswordReset(`token-${tag}`, "hash-2"), consumePasswordReset(`token-${tag}`, "hash-2")]);
    expect(raced.filter(Boolean)).toEqual([userId]);
    expect(await authUserByEmail(email)).toMatchObject({ hashed_password: "hash-2", failed_login_attempts: 0 });
  });

  it("the request resolver built on session_scope cannot recurse into itself", async () => {
    gate.assertReady();
    let calls = 0;
    registerRequestScopeResolver(async (): Promise<DbScope | null> => {
      calls++;
      const household = await sessionScope(userId);
      return household ? { householdId: household, userId, source: "request" } : null;
    });
    expect((await currentScope())?.householdId).toBe(hh);
    expect(calls).toBe(1);
    clearRequestScopeResolverForTests();
  });
});

describe("a person cannot walk into another household", () => {
  it("not by the column privilege, and not by the policy behind it", async () => {
    gate.assertReady();
    await withAppConnection(
      async (tx) => {
        const move = await tx.q(`UPDATE "User" SET "householdId" = 'elsewhere' WHERE id = $1`, [userId]);
        expect(move.error?.code).toBe("42501");
        const own = await tx.q(`UPDATE "User" SET name = 'renamed' WHERE id = $1 RETURNING name`, [userId]);
        expect(own.rows).toEqual([{ name: "renamed" }]);
      },
      { "app.current_household_id": hh, "app.current_user_id": userId },
    );
  });
});

describe("shared data, audit, sweeps", () => {
  it("a currency is written through its definer, which refuses a nonsense rate; the runtime role cannot write one", async () => {
    gate.assertReady();
    await upsertCurrency(code, "Test", "1.25");
    await upsertCurrency(code, "Test", "1.5");
    const row = await asHousehold(hh, () => prisma.currency.findUniqueOrThrow({ where: { code } }));
    expect(row.usdRate.toString()).toBe("1.5");
    await expect(upsertCurrency(code, "Test", "0")).rejects.toThrow(/positive/);
    await expect(asHousehold(hh, () => prisma.currency.update({ where: { code }, data: { usdRate: "9" } }))).rejects.toThrow(/denied|42501/i);
  });

  it("a pre-household audit row is written, carries no household, and no session can read it", async () => {
    gate.assertReady();
    await insertPreHouseholdAudit(tag, "LOGIN_FAILED", { attempts: 2 });
    expect(await ownerPrisma().auditLog.findUnique({ where: { id: tag } })).toMatchObject({ householdId: null, metadata: { attempts: 2 } });
    expect(await asHousehold(hh, () => prisma.auditLog.count({ where: { id: tag } }))).toBe(0);
  });

  it("the sweep's list is ids only", async () => {
    gate.assertReady();
    expect(await householdsForSweep()).toContain(hh);
  });
});
