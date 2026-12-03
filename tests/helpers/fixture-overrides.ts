/**
 * Per-model patches for the fixture builder. One exists ONLY where the database itself refuses
 * the derived row, and each says which rule it satisfies. Keep them minimal: a patch that grows
 * into a hand-written fixture defeats the point of generating them.
 */
export interface FixtureContext {
  householdId: string;
  /** A fresh run-unique string. */
  uniq(label: string): string;
  /** A fresh run-unique positive int (for Int columns under a unique constraint). */
  uniqInt(): number;
  /** The canonical row of another model in the same household (built on demand). */
  parent(model: string): Promise<Record<string, unknown>>;
}

export type FixtureOverride = (
  ctx: FixtureContext,
  derived: Readonly<Record<string, unknown>>,
) => Record<string, unknown> | Promise<Record<string, unknown>>;

export const FIXTURE_OVERRIDES: Readonly<Record<string, FixtureOverride>> = {
  // @@unique([householdId, version]): a second key for one household needs its own version.
  HouseholdKey: (ctx) => ({ version: ctx.uniqInt() }),
};
