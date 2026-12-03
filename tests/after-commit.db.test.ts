/**
 * The after-commit queue (`afterThisCommit`).
 *
 *   AC-COMMIT    an act runs once, AFTER the commit, and the call returns only after it ran.
 *   AC-NESTED    a nested scopedTransaction joins the outer one: its act waits for the OUTER commit.
 *   AC-ROLLBACK  a callback that throws drops the queue.
 *   AC-FAILED    a COMMIT that fails after the callback resolved drops the queue.
 *   AC-SCOPE     the act runs under the OUTERMOST scope even when the ambient one is gone.
 *   AC-DEDUPE    (name, household) queued twice drains ONE act.
 *   AC-ISOLATE   a throwing act neither stops the next nor reaches the caller.
 *   AC-REFUSE    another household / a transaction that is not open: refused, never queued.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ownerPrisma, disconnectOwnerPrisma } from "./helpers/test-db";
import { asHousehold } from "./helpers/test-scope";
import { afterThisCommit, clearRequestScopeResolverForTests, registerRequestScopeResolver, scopedTransaction } from "../src/db-scope";
import { prisma } from "../src/prisma";

const owner = () => ownerPrisma();
const A = "after-commit-hh-a";
const B = "after-commit-hh-b";

beforeAll(async () => {
  await owner().household.deleteMany({ where: { id: { in: [A, B] } } });
  await owner().household.create({ data: { id: A, name: A } });
  await owner().household.create({ data: { id: B, name: B } });
}, 60_000);

afterAll(async () => {
  await owner().household.deleteMany({ where: { id: { in: [A, B] } } });
  await disconnectOwnerPrisma();
}, 60_000);

afterEach(() => clearRequestScopeResolverForTests());

/** A row the act can only see once the transaction committed (its own scope's household). */
const insertFence = (tx: Parameters<Parameters<typeof scopedTransaction>[0]>[0], hh: string) =>
  tx.category.create({ data: { householdId: hh, name: "fence" } });

describe("AC-COMMIT: once, after the commit, awaited", () => {
  it("the act sees the committed row, runs once, and has run when the call returns", async () => {
    await owner().category.deleteMany({ where: { householdId: A } });
    const seen: number[] = [];
    await asHousehold(A, () =>
      scopedTransaction(async (tx) => {
        await insertFence(tx, A);
        expect(afterThisCommit(tx, "ac-commit", A, async () => void seen.push(await prisma.category.count({ where: { householdId: A } })))).toBe("queued");
        expect(seen).toEqual([]); // not before the commit
      }),
    );
    expect(seen).toEqual([1]);
  });
});

describe("AC-NESTED: an inner call's act waits for the outer commit", () => {
  it("nothing runs when the inner call returns; one run after the outer commit", async () => {
    const ran: string[] = [];
    await asHousehold(A, () =>
      scopedTransaction(async () => {
        await scopedTransaction(async (inner) => {
          afterThisCommit(inner, "ac-nested", A, async () => void ran.push("act"));
        });
        ran.push("inner returned");
      }),
    );
    expect(ran).toEqual(["inner returned", "act"]);
  });
});

describe("AC-ROLLBACK / AC-FAILED: a transaction that does not commit drops its queue", () => {
  it("a callback that throws: nothing runs", async () => {
    const ran: string[] = [];
    await expect(
      asHousehold(A, () =>
        scopedTransaction(async (tx) => {
          afterThisCommit(tx, "ac-rollback", A, async () => void ran.push("act"));
          throw new Error("rolled back");
        }),
      ),
    ).rejects.toThrow("rolled back");
    expect(ran).toEqual([]);
  });

  it("a COMMIT that fails after the callback resolved (the transaction timed out): nothing runs", async () => {
    const ran: string[] = [];
    await expect(
      asHousehold(A, () =>
        scopedTransaction(
          async (tx) => {
            afterThisCommit(tx, "ac-failed", A, async () => void ran.push("act"));
            await new Promise((r) => setTimeout(r, 400));
          },
          { timeout: 100 },
        ),
      ),
    ).rejects.toThrow();
    expect(ran).toEqual([]);
  });
});

describe("AC-SCOPE: the act runs under the outermost transaction's scope", () => {
  it("with the ambient scope gone at the drain, the act still reads as household A", async () => {
    // A resolver that answers A once (the transaction's open) and then nothing: the drain has no ambient scope.
    let answered = false;
    registerRequestScopeResolver(async () => {
      if (answered) return null;
      answered = true;
      return { householdId: A, userId: null, source: "request" };
    });
    let ids: string[] = [];
    await scopedTransaction(async (tx) => {
      afterThisCommit(tx, "ac-scope", A, async () => {
        ids = (await prisma.household.findMany({ where: { id: { in: [A, B] } }, select: { id: true } })).map((h) => h.id);
      });
    });
    expect(ids).toEqual([A]);
  });
});

describe("AC-DEDUPE / AC-ISOLATE", () => {
  it("the same (name, household) twice drains once; a throwing act does not stop the next or reach the caller", async () => {
    const ran: string[] = [];
    await asHousehold(A, () =>
      scopedTransaction(async (tx) => {
        expect(afterThisCommit(tx, "ac-throws", A, async () => { throw new Error("act failed"); })).toBe("queued");
        expect(afterThisCommit(tx, "ac-dedupe", A, async () => void ran.push("first"))).toBe("queued");
        expect(afterThisCommit(tx, "ac-dedupe", A, async () => void ran.push("second"))).toBe("duplicate");
      }),
    );
    expect(ran).toEqual(["first"]);
  });
});

describe("AC-REFUSE: never queued where it cannot run right", () => {
  it("another household's act, and a transaction that is no longer open", async () => {
    let settled: Parameters<Parameters<typeof scopedTransaction>[0]>[0] | null = null;
    await asHousehold(A, () =>
      scopedTransaction(async (tx) => {
        expect(afterThisCommit(tx, "ac-other", B, async () => {})).toBe("household-mismatch");
        settled = tx;
      }),
    );
    await asHousehold(A, async () => {
      expect(afterThisCommit(settled!, "ac-settled", A, async () => {})).toBe("no-open-transaction");
    });
  });
});
