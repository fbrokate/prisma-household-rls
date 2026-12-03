/**
 * A DIGEST of every row a household owns, per table: the instrument behind "a page view writes
 * nothing". A count misses an upsert that rewrites a row in place; a digest does not. It is read
 * from the catalog (every table with a `householdId`), so a new table joins by existing.
 *
 * Use it around anything that must not write: render a page, call every GET handler, open a
 * report; digest before and after; expect `moved()` to be empty. Where a view is SUPPOSED to
 * write, name exactly what, with a reason, as an `Allowance`.
 */
import { createHash } from "node:crypto";

import type { Client } from "pg";

import { ident } from "./db-roles";

export type Row = Record<string, unknown>;
export type HouseholdDigest = ReadonlyMap<string, ReadonlyMap<string, Row>>;

export interface Allowance {
  table: string;
  /** insert-only: new rows may appear, an existing row may not change. columns: only these may change, and no row may appear or vanish. */
  scope: "insert-only" | "columns";
  columns?: readonly string[];
  /** insert-only: the one kind of new row admitted. */
  insertWhere?: { column: string; equals: unknown };
  /** Why a view may write this. Required: an allowance without a reason is a hole. */
  reason: string;
}

const sha = (s: string) => createHash("sha256").update(s).digest("hex");

/** Tables reached by a key that is not `householdId`. `Household` is the one that matters. */
const EXTRA_SCOPED: readonly { table: string; where: string }[] = [{ table: "Household", where: `t."id" = $1` }];

export async function householdDigest(client: Client, householdId: string): Promise<HouseholdDigest> {
  const { rows: tables } = await client.query<{ table_name: string }>(
    `SELECT c.table_name FROM information_schema.columns c
      WHERE c.table_schema = 'public' AND c.column_name = 'householdId' ORDER BY c.table_name`,
  );
  const targets = [...tables.map((t) => ({ table: t.table_name, where: `t."householdId" = $1` })), ...EXTRA_SCOPED];
  const out = new Map<string, Map<string, Row>>();
  for (const { table, where } of targets) {
    const { rows } = await client.query<{ j: Row }>(`SELECT to_jsonb(t) AS j FROM ${ident(table)} t WHERE ${where}`, [householdId]);
    out.set(table, new Map(rows.map(({ j }) => [String(j.id ?? sha(JSON.stringify(j))), j])));
  }
  return out;
}

/** What changed and was not allowed to, one line per finding. Empty is the only passing answer. */
export function moved(before: HouseholdDigest, after: HouseholdDigest, allowed: readonly Allowance[] = []): string[] {
  const byTable = new Map(allowed.map((a) => [a.table, a]));
  const lines: string[] = [];
  for (const table of new Set([...before.keys(), ...after.keys()])) {
    const was = before.get(table) ?? new Map<string, Row>();
    const now = after.get(table) ?? new Map<string, Row>();
    const a = byTable.get(table);
    for (const [id, row] of was) {
      const next = now.get(id);
      if (!next) {
        lines.push(`${table}: a row vanished`);
        continue;
      }
      const changed = Object.keys({ ...row, ...next }).filter((k) => JSON.stringify(row[k]) !== JSON.stringify(next[k]));
      const bad = a?.scope === "columns" ? changed.filter((k) => !a.columns?.includes(k)) : changed;
      if (bad.length) lines.push(`${table}: ${bad.sort().join(", ")} written`);
    }
    for (const [id, row] of now) {
      if (was.has(id)) continue;
      const w = a?.insertWhere;
      if (a?.scope !== "insert-only") lines.push(`${table}: a row inserted`);
      else if (w && row[w.column] !== w.equals) lines.push(`${table}: a row inserted with ${w.column} = ${String(row[w.column])}`);
    }
  }
  return lines.sort();
}
