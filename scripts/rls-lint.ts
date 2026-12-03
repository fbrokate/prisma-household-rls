/**
 * `npm run rls:lint`: the static schema lint for row-level security.
 *
 * Reads the DMMF straight from a schema file (`--schema <path>`, default
 * `prisma/schema.prisma`; not the generated client, which can be stale) and checks it
 * against `src/rls-registry.ts`. `satisfies Record<Prisma.ModelName, ...>` already makes an
 * unclassified model fail `tsc`; this layer checks that each classification is TRUE:
 *
 *   R1  registry and schema agree: every model classified, no stale entries.
 *   R2  a model with a `householdId` is household / household-child / user / custom (never
 *       global / infra-open), or deny-all under R2a.
 *   R2a a deny-all model's `householdId` exists ONLY for the erasure cascade: non-null, a
 *       required relation to Household with onDelete Cascade, and an index leading with it.
 *       deny-all is strictly CLOSED, so the column opens nothing; what R2 exists to stop (a
 *       household table escaping as OPEN) cannot happen through it.
 *   R3  household: `householdId` is non-null and an index/unique/PK leads with it.
 *   R4  household-child: a real relation to a household-scoped parent; once denormalised, a
 *       non-null `householdId` inside a COMPOSITE relation to that parent, and an index
 *       leading with it.
 *   R5  every class except household / household-child carries a justification.
 *   R6  transitional markers are self-sunsetting: they FAIL once what they excuse exists.
 *   R7  every household-to-household reference is a composite FK or a listed `sameHousehold`
 *       reference, and every listed one is real. `User` counts as a target.
 *   R8  right-to-erasure reaches every scoped row: a household model's relation to Household,
 *       and a child's to its parent, is `onDelete: Cascade`. Prisma's default (Restrict on a
 *       required relation) is a violation. The only exceptions are CASCADE_EXCEPTIONS
 *       entries, each with a reason and a database proof cited as file + `describe` title.
 *       A listed model that now cascades is STALE and fails; a proof whose file is missing,
 *       whose title is not literally in a `describe(`, or that skips, narrows or
 *       conditionally runs a case, fails.
 *       What a text check CANNOT see: a proof that keeps its title and stops asserting.
 *       Running the proof catches that. R8 judges household / household-child only.
 *
 * Exit 1 on any violation.
 */
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

import { getDMMF } from "@prisma/get-dmmf";

import { CASCADE_EXCEPTIONS, RLS_REGISTRY, type CascadeException, type RlsEntry } from "../src/rls-registry";

// ── A minimal view of the DMMF this lint needs ──────────────────────────────

export interface LintField {
  name: string;
  kind: string;
  type: string;
  isRequired: boolean;
  isId?: boolean;
  isUnique?: boolean;
  relationFromFields?: readonly string[];
  /** DMMF `relationOnDelete` on the relation field ("Cascade", "SetNull", …). */
  relationOnDelete?: string;
}
export interface LintModel {
  name: string;
  fields: readonly LintField[];
  primaryKey?: { fields: readonly string[] } | null;
}
export interface LintIndex {
  model: string;
  type: string;
  fields: readonly { name: string }[];
}
export interface LintSchema {
  models: readonly LintModel[];
  indexes: readonly LintIndex[];
}

const HOUSEHOLD_ISH = new Set(["household", "household-child", "household-root"]);
const MAY_HAVE_HOUSEHOLD_ID = new Set(["household", "household-child", "user", "custom", "deny-all"]);
const NEEDS_JUSTIFICATION = new Set(["household-root", "user", "deny-all", "global", "infra-open", "custom"]);

function leadsWithHouseholdId(model: LintModel, indexes: readonly LintIndex[]): boolean {
  const hh = model.fields.find((f) => f.name === "householdId");
  if (hh?.isId || hh?.isUnique) return true;
  if (model.primaryKey?.fields[0] === "householdId") return true;
  return indexes.some((i) => i.model === model.name && i.fields[0]?.name === "householdId");
}

/** A registry entry as the lint sees it (model names are plain strings, so synthetic schemas can be linted). */
export type LintEntry = Omit<RlsEntry, "parent" | "sameHousehold"> & {
  parent?: { model: string; fk: string };
  sameHousehold?: readonly { fk: string; target: string }[];
};

const SCOPED_TABLE = new Set(["household", "household-child"]);

/**
 * Same-household targets beyond the scoped tables. `User` is `custom`, but it carries a
 * `householdId`, so `app_rls.assert_same_household()` reads it with no change: a household
 * row that stamps a user (`Account.ownerUserId`) must stamp one of its OWN members.
 */
const EXTRA_SAME_HOUSEHOLD_TARGETS = new Set(["User"]);

export function lintRlsRegistry(schema: LintSchema, registry: Record<string, LintEntry>): string[] {
  const errors: string[] = [];
  const byName = new Map(schema.models.map((m) => [m.name, m]));

  // R1
  for (const m of schema.models) {
    if (!registry[m.name]) errors.push(`R1 ${m.name}: model is not in src/rls-registry.ts`);
  }
  for (const name of Object.keys(registry)) {
    if (!byName.has(name)) errors.push(`R1 ${name}: registry entry has no model in prisma/schema.prisma`);
  }

  for (const m of schema.models) {
    const entry = registry[m.name];
    if (!entry) continue;
    const hh = m.fields.find((f) => f.name === "householdId");
    const where = `${m.name} (${entry.class})`;

    // R2
    if (hh && !MAY_HAVE_HOUSEHOLD_ID.has(entry.class)) {
      errors.push(`R2 ${where}: has a householdId, so it must be household / household-child / user / custom (or deny-all, R2a)`);
    }

    // R2a: deny-all carries a householdId only for the erasure cascade.
    if (hh && entry.class === "deny-all") {
      const toHousehold = m.fields.find(
        (f) => f.kind === "object" && f.type === "Household" && f.relationFromFields?.includes("householdId"),
      );
      if (!hh.isRequired) errors.push(`R2a ${where}: householdId must be non-null`);
      if (!toHousehold) {
        errors.push(`R2a ${where}: householdId must be a relation to Household (it exists only for the erasure cascade)`);
      } else if (toHousehold.relationOnDelete !== "Cascade") {
        errors.push(`R2a ${where}: the Household relation must be onDelete: Cascade (got ${toHousehold.relationOnDelete ?? "none"})`);
      }
      if (!leadsWithHouseholdId(m, schema.indexes)) {
        errors.push(`R2a ${where}: no index/unique leads with householdId (the cascade scans it)`);
      }
    }

    // R5
    if (NEEDS_JUSTIFICATION.has(entry.class) && !entry.justification?.trim()) {
      errors.push(`R5 ${where}: class needs a justification`);
    }
    if (entry.class === "household-root" && m.name !== "Household") {
      errors.push(`R5 ${where}: only Household is the household root`);
    }

    // R3 + R6 (pendingIndex)
    if (entry.class === "household") {
      if (!hh) errors.push(`R3 ${where}: no householdId field`);
      else if (!hh.isRequired) errors.push(`R3 ${where}: householdId must be non-null`);
      const indexed = leadsWithHouseholdId(m, schema.indexes);
      if (!indexed && !entry.pendingIndex) {
        errors.push(`R3 ${where}: no index/unique leads with householdId`);
      }
      if (indexed && entry.pendingIndex) {
        errors.push(`R6 ${where}: pendingIndex is stale — the index exists; remove the marker`);
      }
    } else if (entry.pendingIndex) {
      errors.push(`R6 ${where}: pendingIndex applies to household models only`);
    }

    // R4 + R6 (pendingDenormalisation)
    if (entry.class === "household-child") {
      const parent = entry.parent;
      if (!parent) {
        errors.push(`R4 ${where}: household-child needs a parent`);
      } else {
        const parentEntry = registry[parent.model];
        if (!parentEntry || !HOUSEHOLD_ISH.has(parentEntry.class)) {
          errors.push(`R4 ${where}: parent ${parent.model} is not a household-scoped model`);
        }
        const rel = m.fields.find(
          (f) => f.kind === "object" && f.type === parent.model && f.relationFromFields?.includes(parent.fk),
        );
        if (!rel) {
          errors.push(`R4 ${where}: no relation to ${parent.model} through ${parent.fk}`);
        } else if (!rel.isRequired) {
          errors.push(`R4 ${where}: the relation to ${parent.model} must be required`);
        }
        const gaps: string[] = [];
        if (!hh) gaps.push("householdId not denormalised onto the child");
        else if (!hh.isRequired) gaps.push("householdId must be non-null");
        if (rel && !rel.relationFromFields?.includes("householdId")) {
          gaps.push(`relation to ${parent.model} must be composite ([${parent.fk}, householdId])`);
        }
        if (!leadsWithHouseholdId(m, schema.indexes)) gaps.push("no index/unique leads with householdId");
        if (entry.pendingDenormalisation) {
          if (gaps.length === 0) {
            errors.push(`R6 ${where}: pendingDenormalisation is stale — the child is fully denormalised; remove the marker`);
          }
        } else {
          for (const g of gaps) errors.push(`R4 ${where}: ${g}`);
        }
      }
    } else if (entry.parent || entry.pendingDenormalisation) {
      errors.push(`R4 ${where}: parent/pendingDenormalisation apply to household-child only`);
    }

    // R7: every household-to-household reference is either a composite FK or a
    // listed same-household reference (and every listed one is real).
    if (SCOPED_TABLE.has(entry.class)) {
      const listed = new Map((entry.sameHousehold ?? []).map((r) => [r.fk, r.target]));
      for (const f of m.fields) {
        if (f.kind !== "object" || !f.relationFromFields?.length) continue;
        const targetEntry = registry[f.type];
        if (!targetEntry) continue;
        if (!SCOPED_TABLE.has(targetEntry.class) && !EXTRA_SAME_HOUSEHOLD_TARGETS.has(f.type)) continue;
        if (f.relationFromFields.includes("householdId")) continue; // composite: DB-enforced
        // The child→parent relation is R4's to judge (composite, or a live marker).
        if (entry.parent && f.type === entry.parent.model && f.relationFromFields.includes(entry.parent.fk)) continue;
        const fk = f.relationFromFields.join("+");
        if (listed.get(fk) !== f.type) {
          errors.push(
            `R7 ${where}: ${fk} → ${f.type} is neither a composite FK nor listed in sameHousehold (constraint trigger)`,
          );
        }
        listed.delete(fk);
      }
      for (const [fk, target] of listed) {
        errors.push(`R7 ${where}: sameHousehold ${fk} → ${target} matches no non-composite relation`);
      }
    } else if (entry.sameHousehold?.length) {
      errors.push(`R7 ${where}: sameHousehold applies to household / household-child only`);
    }
  }
  return errors;
}

/** Reads a proof file by its repo-relative path; `null` when it does not exist. */
export type ProofReader = (repoRelativePath: string) => string | null;

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

export const readProofFromRepo: ProofReader = (p) => {
  const abs = path.resolve(REPO_ROOT, p);
  return existsSync(abs) ? readFileSync(abs, "utf8") : null;
};

/** The relation R8 judges for one registry entry, or `undefined` when there is none. */
function cascadeRelation(m: LintModel, entry: LintEntry): LintField | undefined {
  if (entry.class === "household") {
    return m.fields.find(
      (f) => f.kind === "object" && f.type === "Household" && f.relationFromFields?.includes("householdId"),
    );
  }
  const parent = entry.parent;
  if (!parent) return undefined;
  return m.fields.find(
    (f) => f.kind === "object" && f.type === parent.model && f.relationFromFields?.includes(parent.fk),
  );
}

/**
 * R8: the erasure-cascade rule and its register of exceptions (see the header).
 * Returns the violations and the number of parent relations it judged.
 */
export function lintCascade(
  schema: LintSchema,
  registry: Record<string, LintEntry>,
  exceptions: Readonly<Record<string, CascadeException | undefined>>,
  readProof: ProofReader = readProofFromRepo,
): { errors: string[]; checked: number } {
  const errors: string[] = [];
  let checked = 0;
  const byName = new Map(schema.models.map((m) => [m.name, m]));

  for (const m of schema.models) {
    const entry = registry[m.name];
    if (!entry || !SCOPED_TABLE.has(entry.class)) continue;
    const where = `${m.name} (${entry.class})`;
    const rel = cascadeRelation(m, entry);
    // A household-child with no relation to its parent is R4's finding; do not repeat it.
    if (!rel && entry.class === "household-child") continue;
    checked++;
    const cascades = rel?.relationOnDelete === "Cascade";
    const listed = exceptions[m.name];
    if (listed) {
      if (cascades) {
        errors.push(`R8 ${where}: stale CASCADE_EXCEPTIONS entry — the relation now cascades; remove the exception`);
      }
      continue;
    }
    if (cascades) continue;
    const target = entry.class === "household" ? "Household" : entry.parent!.model;
    const got = !rel ? `no relation to ${target}` : `onDelete ${rel.relationOnDelete ?? "default (Restrict)"}`;
    errors.push(
      `R8 ${where}: the relation to ${target} must be onDelete: Cascade so erasure reaches it (${got}) — ` +
        `or a CASCADE_EXCEPTIONS entry with its reason and database proof`,
    );
  }

  for (const [name, ex] of Object.entries(exceptions)) {
    if (!ex) continue;
    const where = `CASCADE_EXCEPTIONS.${name}`;
    const entry = registry[name];
    if (!byName.has(name) || !entry) {
      errors.push(`R8 ${where}: no such model in the schema and registry`);
      continue;
    }
    if (!SCOPED_TABLE.has(entry.class)) {
      errors.push(`R8 ${where}: class ${entry.class} is outside R8 (household / household-child only); remove the exception`);
    }
    if (!ex.reason?.trim()) errors.push(`R8 ${where}: needs a reason`);
    const file = ex.proof?.file?.trim() ?? "";
    const title = ex.proof?.title?.trim() ?? "";
    if (!file || !title) {
      errors.push(`R8 ${where}: needs a database proof cited as { file, title }`);
      continue;
    }
    if (!file.endsWith(".db.test.ts")) {
      errors.push(`R8 ${where}: proof ${file} is not a database test (*.db.test.ts)`);
    }
    const text = readProof(file);
    if (text === null) {
      errors.push(`R8 ${where}: proof file ${file} does not exist`);
      continue;
    }
    // The literal call, not the quoted title anywhere: a title held in a const or a
    // comment survives a rename of the describe itself.
    if (![`"`, `'`, "`"].some((q) => text.includes(`describe(${q}${title}${q}`))) {
      errors.push(`R8 ${where}: proof file ${file} has no describe("${title}" — the title must be inlined at the describe`);
    }
    // A skipped or conditionally-run proof reads as a pass in the DB lane's summary.
    if (/\.(skip|todo|only|skipIf|runIf)\b|\bx(it|describe|test)\(/.test(text)) {
      errors.push(
        `R8 ${where}: proof file ${file} skips, stubs, narrows or conditionally runs a case ` +
          `(.skip / .todo / .only / .skipIf / .runIf / xit / xdescribe) — a proof must run`,
      );
    }
  }
  return { errors, checked };
}

export async function loadSchema(schemaPath: string): Promise<LintSchema> {
  const dmmf = await getDMMF({ datamodel: readFileSync(schemaPath, "utf8") });
  const dm = (dmmf as unknown as { datamodel: { models: LintModel[]; indexes?: LintIndex[] } }).datamodel;
  if (!Array.isArray(dm.indexes)) {
    // A Prisma upgrade that drops `datamodel.indexes` would make every index check vacuous.
    throw new Error("rls-lint: DMMF has no datamodel.indexes — cannot check indexes");
  }
  return { models: dm.models, indexes: dm.indexes };
}

async function main(): Promise<void> {
  const at = process.argv.indexOf("--schema");
  const schemaPath = path.resolve(process.cwd(), at === -1 ? "prisma/schema.prisma" : (process.argv[at + 1] ?? ""));
  const schema = await loadSchema(schemaPath);
  const cascade = lintCascade(schema, RLS_REGISTRY, CASCADE_EXCEPTIONS);
  const errors = [...lintRlsRegistry(schema, RLS_REGISTRY), ...cascade.errors];

  const counts = new Map<string, number>();
  for (const e of Object.values(RLS_REGISTRY) as RlsEntry[]) counts.set(e.class, (counts.get(e.class) ?? 0) + 1);
  const pending = (Object.entries(RLS_REGISTRY) as [string, RlsEntry][])
    .filter(([, e]) => e.pendingDenormalisation || e.pendingIndex)
    .map(([n, e]) => `${n}(${e.pendingDenormalisation ? "denorm" : "index"}:${e.pendingDenormalisation ?? e.pendingIndex})`);

  console.log(
    `rls-lint: ${schema.models.length} models · ` +
      [...counts.entries()].map(([k, v]) => `${k} ${v}`).join(" · "),
  );
  if (pending.length) console.log(`rls-lint: ${pending.length} transitional marker(s): ${pending.join(", ")}`);
  const excepted = Object.keys(CASCADE_EXCEPTIONS);
  console.log(
    `rls-lint: R8 judged ${cascade.checked} parent relations · ${excepted.length} cascade exception(s): ${excepted.join(", ") || "none"}`,
  );
  if (errors.length) {
    for (const e of errors) console.error(`  ✗ ${e}`);
    console.error(`rls-lint: ${errors.length} violation(s)`);
    process.exit(1);
  }
  console.log("rls-lint: OK");
}

if (process.argv[1] && /rls-lint\.ts$/.test(process.argv[1])) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
