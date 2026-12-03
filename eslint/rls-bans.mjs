/**
 * The scope spine's escape hatches, closed. Every database op in application code must pass
 * through the scope extension (`src/db-scope.ts`); these are the ways around it.
 *
 * Flat config REPLACES a rule's options rather than merging them: if another block of yours sets
 * `no-restricted-syntax` or `no-restricted-imports` for the same files, spread these into it.
 */
export const RLS_SYNTAX_BANS = [
  {
    selector: "CallExpression[callee.property.name='$transaction']",
    message:
      "RLS: use scopedTransaction(async (tx) => ...) or scopedBatch([...]). A raw $transaction is unscoped, and its array form cannot be scoped at all.",
  },
  {
    selector: "NewExpression[callee.name='PrismaClient']",
    message: "RLS: application code uses the scoped `prisma` from src/prisma, never a second PrismaClient.",
  },
  {
    selector:
      "MemberExpression[object.type='MemberExpression'][object.object.name='process'][object.property.name='env'][property.name='DATABASE_URL']",
    message: "RLS: DATABASE_URL is the owner's credential. Scripts and migrations only.",
  },
  {
    selector: "Identifier[name='unscopedBasePrisma']",
    message: "RLS: unscopedBasePrisma bypasses the scope extension. Scope machinery only.",
  },
];

/** A bare after() callback loses the request's scope: use one wrapped by `bindScopedAfter`. */
export const RLS_IMPORT_BANS = [
  {
    name: "next/server",
    importNames: ["after", "unstable_after"],
    message: "RLS: use a scopedAfter built with bindScopedAfter. A bare after() loses the request's household.",
  },
];

/** @param {{ files: string[], ignores?: string[] }} where */
export function rlsBans({ files, ignores = [] }) {
  return {
    files,
    ignores,
    rules: {
      "no-restricted-syntax": ["error", ...RLS_SYNTAX_BANS],
      "no-restricted-imports": ["error", { paths: RLS_IMPORT_BANS }],
    },
  };
}
