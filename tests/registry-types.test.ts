/**
 * Guard layer 1: the registry is exhaustive AT COMPILE TIME. `tsc` runs over this file
 * (`npm run typecheck`), and an unused `@ts-expect-error` is itself an error, so the day a
 * missing model stops being a type error, this stops compiling.
 */
import { expect, it } from "vitest";

import type { Prisma } from "../src/generated/prisma/client";
import { RLS_REGISTRY, type RlsEntry } from "../src/rls-registry";

const { Account: _removed, ...withoutAccount } = RLS_REGISTRY;

// @ts-expect-error Account is missing, so this is not a Record over every model.
const incomplete = withoutAccount satisfies Record<Prisma.ModelName, RlsEntry>;

it("a registry without Account does not typecheck (see the @ts-expect-error above)", () => {
  expect("Account" in RLS_REGISTRY).toBe(true);
  expect("Account" in incomplete).toBe(false);
});
