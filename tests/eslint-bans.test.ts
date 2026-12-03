/** The ban fires on each way around the scope extension, and stays quiet on the sanctioned form. */
import path from "node:path";

import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const root = path.resolve(import.meta.dirname, "..");
const eslint = new ESLint({ cwd: root });

async function messages(code: string, file = "src/some-service.ts"): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath: path.join(root, file) });
  return result.messages.map((m) => `${m.ruleId ?? "parse"}: ${m.message}`);
}

describe("the RLS lint bans", () => {
  it.each([
    ["array-form $transaction", `export const f = (prisma: any) => prisma.$transaction([prisma.a.count()]);`, /scopedBatch/],
    ["interactive $transaction", `export const f = (p: any) => p.$transaction(async (tx: any) => tx.a.count());`, /scopedTransaction/],
    ["a second client", `import { PrismaClient } from "./generated/prisma/client";\nexport const c = new PrismaClient({} as never);`, /second PrismaClient/],
    ["the owner's credential", `export const url = process.env.DATABASE_URL;`, /owner's credential/],
    ["the un-extended client", `import { unscopedBasePrisma } from "./prisma";\nexport const n = unscopedBasePrisma;`, /bypasses the scope extension/],
    ["a bare after()", `import { after } from "next/server";\nafter(() => {});`, /scopedAfter/],
  ])("%s is refused", async (_name, code, want) => {
    expect((await messages(code)).join("\n")).toMatch(want);
  });

  it("the sanctioned form passes, and the scope machinery is exempt", async () => {
    expect(
      await messages(
        `import { scopedTransaction } from "./db-scope";\nexport const f = () => scopedTransaction(async (tx) => tx.account.count());`,
      ),
    ).toEqual([]);
    expect(await messages(`export const f = (b: any) => b.$transaction([]);`, "src/db-scope.ts")).toEqual([]);
  });
});
