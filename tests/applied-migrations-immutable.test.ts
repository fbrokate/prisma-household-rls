/**
 * An APPLIED migration is immutable, and nothing else here would say otherwise: `migrate deploy`
 * does not compare checksums, `migrate diff` compares folder to schema, and `rls:check`
 * regenerates the file and so agrees with a rewrite. The bytes are pinned instead, in a manifest
 * that only grows. Why a manifest and not `git diff origin/main`: it holds for a shallow clone, a
 * detached HEAD, and a reviewer with no remote.
 */
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { describeViolation, MIGRATIONS_DIR, readManifest, verifyManifest } from "../scripts/applied-migrations-manifest";

const root = path.resolve(import.meta.dirname, "..");
const POLICIES = "20260101020000_rls_policies/migration.sql";
let scratch: string | undefined;

function copyOfTree(): string {
  scratch = mkdtempSync(path.join(tmpdir(), "rls-manifest-"));
  cpSync(path.join(root, "prisma"), path.join(scratch, "prisma"), { recursive: true });
  return scratch;
}

afterEach(() => {
  if (scratch) rmSync(scratch, { recursive: true });
  scratch = undefined;
});

describe("applied migrations are immutable", () => {
  it("every checked-in migration's bytes match the manifest, with nothing missing or unlisted", () => {
    const violations = verifyManifest(root).map(describeViolation);
    expect(violations, violations.join("\n")).toEqual([]);
  });

  it("the manifest states its contract where a reviewer of the diff will read it", () => {
    expect(readManifest(root).note).toMatch(/APPEND-ONLY/);
    for (const [file, hash] of Object.entries(readManifest(root).files)) expect(hash, file).toMatch(/^[0-9a-f]{64}$/);
  });

  it("RED: an edited, a deleted and an unlisted migration are each reported", () => {
    const tree = copyOfTree();
    writeFileSync(path.join(tree, MIGRATIONS_DIR, POLICIES), "-- rewritten\n");
    expect(verifyManifest(tree).map((v) => `${v.kind} ${v.file}`)).toEqual([`changed ${POLICIES}`]);
    rmSync(path.join(tree, MIGRATIONS_DIR, POLICIES));
    expect(verifyManifest(tree).map((v) => `${v.kind} ${v.file}`)).toEqual([`missing ${POLICIES}`]);
    cpSync(path.join(root, MIGRATIONS_DIR, POLICIES), path.join(tree, MIGRATIONS_DIR, POLICIES));
    writeFileSync(path.join(tree, MIGRATIONS_DIR, "new.sql"), "SELECT 1;\n");
    expect(verifyManifest(tree).map((v) => `${v.kind} ${v.file}`)).toEqual(["unlisted new.sql"]);
  });
});
