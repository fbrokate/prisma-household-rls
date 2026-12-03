/**
 * The fixture builder: a minimal VALID row of any Prisma model, straight from the schema's
 * DMMF, for two households, staged through the OWNER connection.
 *
 *   - required scalars get a type default (strings are unique per run);
 *   - a relation to `Household` always points at the household being built, nullable or not;
 *   - every other REQUIRED relation is satisfied by building (or reusing) the parent row IN THE
 *     SAME HOUSEHOLD, recursively. Composite relations fall out of the same mapping;
 *   - optional non-household relations stay null: the same-household probes set them;
 *   - `fixture-overrides.ts` patches the few models whose CHECKs or uniques a type default
 *     cannot satisfy.
 *
 * NO SKIP PATH. A model that cannot be built throws `FixtureBuildError` naming the model and
 * the dependency chain. A new model therefore fails the isolation suite until it is buildable,
 * which is the point: nothing ships untested because its fixture was hard.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { getDMMF } from "@prisma/get-dmmf";

import type { PrismaClient } from "../../src/generated/prisma/client";

import { FIXTURE_OVERRIDES, type FixtureContext } from "./fixture-overrides";

// ── A minimal view of the DMMF ──────────────────────────────────────────────

export interface DmmfField {
  name: string;
  kind: "scalar" | "object" | "enum" | "unsupported";
  type: string;
  isRequired: boolean;
  isList: boolean;
  isId: boolean;
  isUnique: boolean;
  hasDefaultValue: boolean;
  isUpdatedAt?: boolean;
  isGenerated?: boolean;
  relationName?: string | null;
  relationFromFields?: readonly string[];
  relationToFields?: readonly string[];
  relationOnDelete?: string;
}
export interface DmmfModel {
  name: string;
  dbName: string | null;
  fields: readonly DmmfField[];
  primaryKey: { name: string | null; fields: readonly string[] } | null;
}
export interface DmmfEnum {
  name: string;
  values: readonly { name: string }[];
}
export interface Datamodel {
  models: readonly DmmfModel[];
  enums: readonly DmmfEnum[];
}

let datamodelPromise: Promise<Datamodel> | undefined;

/** The schema's datamodel, read from `prisma/schema.prisma` (never a stale generated client). */
export function loadDatamodel(): Promise<Datamodel> {
  datamodelPromise ??= (async () => {
    const schemaPath = path.resolve(process.cwd(), "prisma/schema.prisma");
    const dmmf = await getDMMF({ datamodel: readFileSync(schemaPath, "utf8") });
    return (dmmf as unknown as { datamodel: Datamodel }).datamodel;
  })();
  return datamodelPromise;
}

/** The SQL table name of a model (`@@map` aware). */
export function tableName(model: DmmfModel): string {
  return model.dbName ?? model.name;
}

/** The fields that identify a row: `@id`, else `@@id([...])`. */
export function pkFields(model: DmmfModel): string[] {
  const single = model.fields.filter((f) => f.isId).map((f) => f.name);
  if (single.length > 0) return single;
  if (model.primaryKey?.fields.length) return [...model.primaryKey.fields];
  throw new Error(`[fixture-builder] ${model.name} has no primary key`);
}

/** A flat `where` that selects exactly this row (usable by findMany/updateMany/deleteMany). */
export function pkWhere(model: DmmfModel, row: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(pkFields(model).map((f) => [f, row[f]]));
}

/** The relation fields that carry a foreign key (the "owning" side). */
export function fkRelations(model: DmmfModel): DmmfField[] {
  return model.fields.filter((f) => f.kind === "object" && (f.relationFromFields?.length ?? 0) > 0);
}

export function hasHouseholdIdColumn(model: DmmfModel): boolean {
  return model.fields.some((f) => f.name === "householdId" && f.kind === "scalar");
}

/**
 * The models whose rows belong to a household: a `householdId` column, a
 * relation to `Household`, or a REQUIRED relation to a model that belongs to one. Everything else (globals,
 * pre-auth infra) is shared by every household and built once per run.
 */
export function householdBoundModels(datamodel: Datamodel): Set<string> {
  const bound = new Set<string>(["Household"]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const m of datamodel.models) {
      if (bound.has(m.name)) continue;
      const rels = fkRelations(m);
      // A bare `householdId` column (no FK: attestations, envelope keys) binds too.
      if (
        hasHouseholdIdColumn(m) ||
        rels.some((r) => r.type === "Household" || (r.isRequired && bound.has(r.type)))
      ) {
        bound.add(m.name);
        grew = true;
      }
    }
  }
  return bound;
}

// ── Errors ──────────────────────────────────────────────────────────────────

export class FixtureBuildError extends Error {
  constructor(
    readonly model: string,
    readonly chain: readonly string[],
    cause: unknown,
  ) {
    super(
      `[fixture-builder] cannot build ${model} (via ${chain.join(" → ") || "root"}): ` +
        (cause instanceof Error
          ? cause.message.split("\n").slice(-3).join(" ").trim()
          : String(cause)) +
        `: add a patch for ${model} to tests/helpers/fixture-overrides.ts`,
      { cause },
    );
    this.name = "FixtureBuildError";
  }
}

// ── The builder ─────────────────────────────────────────────────────────────

export type Row = Record<string, unknown>;
type Delegate = {
  create(args: { data: Row }): Promise<Row>;
  deleteMany(args: { where: Row }): Promise<{ count: number }>;
};

/** `Account` → `account`: the client delegate name. */
export function delegateName(model: string): string {
  return model.charAt(0).toLowerCase() + model.slice(1);
}

export function delegateOf(client: unknown, model: string): Delegate {
  const d = (client as Record<string, unknown>)[delegateName(model)];
  if (!d) throw new Error(`[fixture-builder] client has no delegate for ${model}`);
  return d as Delegate;
}

/** Scope key for rows that are not per-household (globals, infra tables). */
export const SHARED = "shared";

export interface FixtureBuilderOptions {
  /** Short tag stamped into every string the builder writes; must be unique per run. */
  runTag: string;
  /** Models whose rows have no household and are shared by A and B. */
  sharedModels: ReadonlySet<string>;
}

export class FixtureBuilder {
  private readonly models: Map<string, DmmfModel>;
  private readonly enums: Map<string, DmmfEnum>;
  /** One canonical row per (model, household): what parents resolve to. */
  private readonly canonical = new Map<string, Promise<Row>>();
  /** Every row this builder created, by model, in creation order. */
  readonly created = new Map<string, Row[]>();
  readonly households: string[] = [];
  private seq = 0;

  constructor(
    private readonly owner: PrismaClient,
    readonly datamodel: Datamodel,
    private readonly opts: FixtureBuilderOptions,
  ) {
    this.models = new Map(datamodel.models.map((m) => [m.name, m]));
    this.enums = new Map(datamodel.enums.map((e) => [e.name, e]));
  }

  model(name: string): DmmfModel {
    const m = this.models.get(name);
    if (!m) throw new Error(`[fixture-builder] unknown model ${name}`);
    return m;
  }

  /** A fresh unique string for this run. */
  uniq(label: string): string {
    this.seq += 1;
    return `rlsfx_${this.opts.runTag}_${label}_${this.seq}`;
  }

  /** A fresh positive int for this run, clear of hand-seeded small values. */
  uniqInt(): number {
    this.seq += 1;
    let h = 0;
    for (const c of this.opts.runTag) h = (h * 31 + c.charCodeAt(0)) % 1_000_000_000;
    return 1_000_000 + ((h + this.seq) % 1_000_000_000);
  }

  /** Create a household (the root) and return its id. */
  async household(label: string): Promise<string> {
    const id = this.uniq(`hh${label}`);
    const row = await this.createRow(
      "Household",
      id,
      [],
      await this.dataFor("Household", id, { id }),
    );
    this.households.push(id);
    this.canonical.set(this.key("Household", id), Promise.resolve(row));
    return id;
  }

  private key(model: string, hh: string): string {
    return `${model}|${this.opts.sharedModels.has(model) ? SHARED : hh}`;
  }

  /** The canonical row of `model` in household `hh` (built once, then reused as a parent). */
  ensure(model: string, hh: string, chain: readonly string[] = []): Promise<Row> {
    const k = this.key(model, hh);
    let p = this.canonical.get(k);
    if (!p) {
      p = this.build(model, hh, {}, chain);
      this.canonical.set(k, p);
    }
    return p;
  }

  /**
   * Build a NEW row of `model` for household `hh`. `patch` wins over everything
   * the builder derived (use it to point a foreign key somewhere specific).
   */
  async build(
    model: string,
    hh: string,
    patch: Row = {},
    chain: readonly string[] = [],
  ): Promise<Row> {
    const data = await this.dataFor(model, hh, patch, chain);
    return this.createRow(model, hh, chain, data);
  }

  /**
   * The `data` for a new row of `model` in household `hh`, WITHOUT creating it —
   * the isolation suite uses it to attempt forbidden writes as the runtime role.
   * Parents are still built (as owner) so the row is otherwise valid.
   *
   * `freshParents`: build NEW household parents instead of reusing the
   * canonical ones, so the attempted row cannot collide with the canonical
   * row on a unique that includes the parent key: a unique
   * violation fires before an RLS check or a deferred FK and would mask it.
   */
  async dataFor(
    model: string,
    hh: string,
    patch: Row = {},
    chain: readonly string[] = [],
    opts: { freshParents?: boolean } = {},
  ): Promise<Row> {
    if (chain.includes(model)) {
      throw new FixtureBuildError(model, chain, new Error("required-relation cycle"));
    }
    const m = this.model(model);
    const next = [...chain, model];
    const data: Row = {};

    for (const rel of fkRelations(m)) {
      const from = rel.relationFromFields ?? [];
      const to = rel.relationToFields ?? [];
      if (rel.type === "Household") {
        for (let i = 0; i < from.length; i++) data[from[i]] = hh;
        continue;
      }
      if (!rel.isRequired) continue;
      if (from.every((f) => f in patch)) continue;
      const parent =
        opts.freshParents && !this.opts.sharedModels.has(rel.type)
          ? await this.buildFreshOrCanonical(rel.type, hh, next)
          : await this.ensure(rel.type, hh, next);
      for (let i = 0; i < from.length; i++) data[from[i]] = parent[to[i]];
    }

    // A `householdId` column with no relation to Household (HouseholdKey,
    // AuditLog) still names the household.
    if (hasHouseholdIdColumn(m) && !("householdId" in data)) data.householdId = hh;

    for (const f of m.fields) {
      if (f.kind === "object" || f.name in data) continue;
      if (!f.isRequired || f.hasDefaultValue || f.isUpdatedAt || f.isGenerated) continue;
      data[f.name] = this.scalarDefault(m, f);
    }

    const override = FIXTURE_OVERRIDES[model];
    if (override) {
      const ctx: FixtureContext = {
        householdId: hh,
        uniq: (l) => this.uniq(l),
        uniqInt: () => this.uniqInt(),
        parent: (parentModel) => this.ensure(parentModel, hh, next),
      };
      Object.assign(data, await override(ctx, data));
    }
    return { ...data, ...patch };
  }

  /**
   * A fresh parent: unless the model admits one row per household (a unique
   * on `householdId`), in which case the
   * canonical row is the only one there can be.
   */
  async buildFreshOrCanonical(model: string, hh: string, chain: readonly string[] = []): Promise<Row> {
    try {
      return await this.build(model, hh, {}, chain);
    } catch (err) {
      const code = (err as { cause?: { code?: string } }).cause?.code;
      if (err instanceof FixtureBuildError && err.model === model && code === "P2002") {
        return this.ensure(model, hh, chain);
      }
      throw err;
    }
  }

  private scalarDefault(m: DmmfModel, f: DmmfField): unknown {
    if (f.kind === "enum") {
      const e = this.enums.get(f.type);
      if (!e || e.values.length === 0) throw new Error(`enum ${f.type} has no values`);
      return f.isList ? [e.values[0].name] : e.values[0].name;
    }
    const one = (() => {
      switch (f.type) {
        case "String":
          return this.uniq(`${m.name}_${f.name}`);
        case "Int":
          return 1;
        case "BigInt":
          return BigInt(1);
        case "Float":
          return 1;
        case "Decimal":
          return "1";
        case "Boolean":
          return false;
        case "DateTime":
          // A distinct DAY per value: date columns sit in uniques, and a repeated default collides.
          return new Date(Date.UTC(2026, 0, 15) + this.seq++ * 86_400_000);
        case "Json":
          return {};
        case "Bytes":
          return new Uint8Array([1, 2, 3, 4]);
        default:
          throw new Error(`no default for ${m.name}.${f.name} of type ${f.type}`);
      }
    })();
    return f.isList ? [one] : one;
  }

  private async createRow(
    model: string,
    hh: string,
    chain: readonly string[],
    data: Row,
  ): Promise<Row> {
    let row: Row;
    try {
      row = await delegateOf(this.owner, model).create({ data });
    } catch (err) {
      throw new FixtureBuildError(model, chain, err);
    }
    const list = this.created.get(model) ?? [];
    list.push(row);
    this.created.set(model, list);
    void hh;
    return row;
  }

  /**
   * Remove everything this builder staged: rows with no FK to Household (attestations, keys),
   * then the households (the cascade reaps what they own), then anything that outlives a
   * household delete by design (User is SetNull) and the shared rows, newest first.
   */
  async cleanup(): Promise<string[]> {
    const problems: string[] = [];
    if (this.households.length > 0) {
      for (const m of this.datamodel.models) {
        if (m.name === "Household" || !hasHouseholdIdColumn(m)) continue;
        // Rows with no FK to Household survive its delete; reap them explicitly.
        const hasHhRelation = fkRelations(m).some((r) => r.type === "Household");
        if (hasHhRelation) continue;
        try {
          await delegateOf(this.owner, m.name).deleteMany({
            where: { householdId: { in: this.households } },
          });
        } catch (err) {
          problems.push(`${m.name}: ${(err as Error).message.split("\n").pop()}`);
        }
      }
      try {
        await delegateOf(this.owner, "Household").deleteMany({
          where: { id: { in: this.households } },
        });
      } catch (err) {
        problems.push(`Household: ${(err as Error).message.split("\n").pop()}`);
      }
    }
    const leftovers = [...this.created.entries()].reverse();
    for (const [name, rows] of leftovers) {
      const m = this.model(name);
      for (const row of rows) {
        try {
          await delegateOf(this.owner, name).deleteMany({ where: pkWhere(m, row) });
        } catch (err) {
          problems.push(`${name}: ${(err as Error).message.split("\n").pop()}`);
        }
      }
    }
    return problems;
  }
}

/** A run tag unique enough to keep concurrent lanes' fixtures apart. */
export function newRunTag(): string {
  return `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
}
