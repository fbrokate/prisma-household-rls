/**
 * `npm run migrations:manifest`: the append-only ledger of migration bytes.
 *
 * WHY THIS EXISTS. A migration that has been APPLIED is history, and nothing else here would
 * notice history being rewritten:
 *   - `prisma migrate deploy` and `prisma migrate status` do not compare checksums. Measured
 *     where this ran: a database holding the OLD checksum applied an edited branch with exit 0
 *     and no warning, and reported "Database schema is up to date!" after.
 *   - `prisma migrate diff --from-migrations --to-schema` compares folder to schema, never
 *     folder to database.
 *   - `rls:check` regenerates from the registry, so it AGREES with a rewrite.
 *
 * THE CONTRACT. `prisma/applied-migrations.json` maps every file under `prisma/migrations/` to
 * the sha256 of its bytes, and only grows: changed bytes, a missing file, or an unlisted file
 * is a violation. The one legal edit is `-- --append`, in the same commit as the new migration.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

export const MIGRATIONS_DIR = "prisma/migrations";
export const MANIFEST_FILE = "prisma/applied-migrations.json";

const MANIFEST_NOTE =
  "APPEND-ONLY. sha256 of every checked-in file under prisma/migrations/. An applied " +
  "migration is immutable: Prisma checksums nothing on `migrate deploy`, so a rewrite of " +
  "history is otherwise silent forever. New migration -> `npm run migrations:manifest " +
  "-- --append` in the same commit. Never edit or delete an existing entry.";

export interface Manifest {
  note: string;
  files: Record<string, string>;
}

export type Violation =
  | { kind: "changed"; file: string; expected: string; actual: string }
  | { kind: "missing"; file: string; expected: string }
  | { kind: "unlisted"; file: string; actual: string };

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Every file under `prisma/migrations/`, by path relative to that directory, POSIX-slashed. */
export function migrationFiles(root: string): string[] {
  const base = path.resolve(root, MIGRATIONS_DIR);
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir).sort()) {
      const abs = path.join(dir, name);
      if (statSync(abs).isDirectory()) walk(abs);
      else out.push(path.relative(base, abs).split(path.sep).join("/"));
    }
  };
  walk(base);
  return out.sort();
}

export function readManifest(root: string): Manifest {
  if (!existsSync(path.resolve(root, MANIFEST_FILE))) return { note: MANIFEST_NOTE, files: {} };
  const raw = JSON.parse(readFileSync(path.resolve(root, MANIFEST_FILE), "utf8")) as Manifest;
  return { note: raw.note, files: raw.files ?? {} };
}

function writeManifest(root: string, files: Record<string, string>): void {
  const sorted = Object.fromEntries(Object.keys(files).sort().map((k) => [k, files[k]]));
  const manifest: Manifest = { note: MANIFEST_NOTE, files: sorted };
  writeFileSync(path.resolve(root, MANIFEST_FILE), JSON.stringify(manifest, null, 2) + "\n");
}

/**
 * The whole guard, as one pure-ish function the test calls: the manifest against the tree.
 * An empty array is the only passing answer.
 */
export function verifyManifest(root: string): Violation[] {
  const manifest = readManifest(root);
  const onDisk = new Map(
    migrationFiles(root).map((f) => [f, sha256(readFileSync(path.resolve(root, MIGRATIONS_DIR, f)))]),
  );
  const violations: Violation[] = [];
  for (const [file, expected] of Object.entries(manifest.files)) {
    const actual = onDisk.get(file);
    if (actual === undefined) violations.push({ kind: "missing", file, expected });
    else if (actual !== expected) violations.push({ kind: "changed", file, expected, actual });
  }
  for (const [file, actual] of onDisk) {
    if (!(file in manifest.files)) violations.push({ kind: "unlisted", file, actual });
  }
  return violations;
}

export function describeViolation(v: Violation): string {
  if (v.kind === "changed")
    return `${v.file}: APPLIED MIGRATION EDITED — bytes are ${v.actual.slice(0, 16)}…, history says ${v.expected.slice(0, 16)}…. Restore it (git checkout origin/main -- prisma/migrations/${v.file}) and express the change as a NEW migration.`;
  if (v.kind === "missing")
    return `${v.file}: APPLIED MIGRATION DELETED — every database that ran it still has its row. Restore it.`;
  return `${v.file}: not in the manifest — append it in this commit with \`npm run migrations:manifest -- --append\`.`;
}

function main(): void {
  const root = process.cwd();
  const append = process.argv.includes("--append");
  const violations = verifyManifest(root);
  if (!append) {
    for (const v of violations) console.error(`applied-migrations: ${describeViolation(v)}`);
    if (violations.length) process.exit(1);
    console.log(`applied-migrations: ${Object.keys(readManifest(root).files).length} files match the manifest`);
    return;
  }
  // --append adds NEW files only. A changed or deleted entry is never rewritten from here:
  // that is the violation this manifest exists to report.
  const blocking = violations.filter((v) => v.kind !== "unlisted");
  if (blocking.length) {
    for (const v of blocking) console.error(`applied-migrations: ${describeViolation(v)}`);
    console.error("applied-migrations: --append refuses to rewrite history. Fix the above first.");
    process.exit(1);
  }
  const files = { ...readManifest(root).files };
  for (const v of violations) if (v.kind === "unlisted") files[v.file] = v.actual;
  writeManifest(root, files);
  console.log(`applied-migrations: appended ${violations.length} file(s); ${Object.keys(files).length} pinned`);
}

if (process.argv[1] && /applied-migrations-manifest\.ts$/.test(process.argv[1])) {
  main();
}
