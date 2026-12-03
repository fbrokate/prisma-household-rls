/** Guard layer 2: the schema lint. Each rule on a synthetic schema; the real one must pass; a broken one must not. */
import { spawnSync } from "node:child_process";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { CASCADE_EXCEPTIONS, RLS_REGISTRY } from "../src/rls-registry";
import { lintCascade, lintRlsRegistry, loadSchema, type LintField, type LintModel, type LintSchema } from "../scripts/rls-lint";

const root = path.resolve(import.meta.dirname, "..");

const f = (name: string, extra: Partial<LintField> = {}): LintField => ({
  name,
  kind: "scalar",
  type: "String",
  isRequired: true,
  ...extra,
});
const rel = (type: string, from: string[], isRequired = true): LintField => ({
  name: type.toLowerCase(),
  kind: "object",
  type,
  isRequired,
  relationFromFields: from,
});
const model = (name: string, fields: LintField[]): LintModel => ({ name, fields });

function schema(models: LintModel[], idx: [string, string[]][] = []): LintSchema {
  return { models, indexes: idx.map(([m, fs]) => ({ model: m, type: "normal", fields: fs.map((n) => ({ name: n })) })) };
}

const household = model("Household", [f("id", { isId: true })]);

describe("rls-lint rules", () => {
  it("R1: an unclassified model and a stale entry both fail", () => {
    const errs = lintRlsRegistry(schema([household, model("Orphan", [f("id")])]), {
      Household: { class: "household-root", justification: "root" },
      Gone: { class: "global", justification: "x" },
    });
    expect(errs.join("\n")).toMatch(/R1 Orphan/);
    expect(errs.join("\n")).toMatch(/R1 Gone/);
  });

  it("R2: a global model with a householdId fails", () => {
    const errs = lintRlsRegistry(schema([household, model("Thing", [f("id"), f("householdId")])]), {
      Household: { class: "household-root", justification: "root" },
      Thing: { class: "global", justification: "x" },
    });
    expect(errs.some((e) => e.startsWith("R2 Thing"))).toBe(true);
  });

  it("R2a: a deny-all model may carry a householdId ONLY as a cascading, indexed, required relation to Household", () => {
    const reg = { Household: { class: "household-root", justification: "r" } } as const;
    const deny = { class: "deny-all", justification: "pre-session credential" } as const;
    const cascade = { ...rel("Household", ["householdId"]), relationOnDelete: "Cascade" };
    const ok = model("Cred", [f("id"), f("householdId"), cascade]);
    expect(lintRlsRegistry(schema([household, ok], [["Cred", ["householdId"]]]), { ...reg, Cred: deny })).toEqual([]);

    const setNull = model("Cred", [f("id"), f("householdId"), { ...cascade, relationOnDelete: "SetNull" }]);
    expect(lintRlsRegistry(schema([household, setNull], [["Cred", ["householdId"]]]), { ...reg, Cred: deny })).toEqual([
      "R2a Cred (deny-all): the Household relation must be onDelete: Cascade (got SetNull)",
    ]);
    const bare = model("Cred", [f("id"), f("householdId")]);
    expect(lintRlsRegistry(schema([household, bare], [["Cred", ["householdId"]]]), { ...reg, Cred: deny })).toEqual([
      "R2a Cred (deny-all): householdId must be a relation to Household (it exists only for the erasure cascade)",
    ]);
    const unindexed = model("Cred", [f("id"), f("householdId"), cascade]);
    expect(lintRlsRegistry(schema([household, unindexed]), { ...reg, Cred: deny })).toEqual([
      "R2a Cred (deny-all): no index/unique leads with householdId (the cascade scans it)",
    ]);
  });

  it("R3: household needs a non-null householdId and a leading index; pendingIndex excuses only the index, and goes stale", () => {
    const reg = { Household: { class: "household-root", justification: "r" } } as const;
    const nullable = model("A", [f("id"), f("householdId", { isRequired: false })]);
    expect(lintRlsRegistry(schema([household, nullable], [["A", ["householdId"]]]), { ...reg, A: { class: "household" } })).toEqual([
      "R3 A (household): householdId must be non-null",
    ]);
    const unindexed = model("A", [f("id"), f("householdId")]);
    expect(lintRlsRegistry(schema([household, unindexed]), { ...reg, A: { class: "household" } })).toEqual([
      "R3 A (household): no index/unique leads with householdId",
    ]);
    expect(lintRlsRegistry(schema([household, unindexed]), { ...reg, A: { class: "household", pendingIndex: "platform" } })).toEqual([]);
    expect(
      lintRlsRegistry(schema([household, unindexed], [["A", ["householdId", "x"]]]), {
        ...reg,
        A: { class: "household", pendingIndex: "platform" },
      }),
    ).toEqual(["R6 A (household): pendingIndex is stale — the index exists; remove the marker"]);
  });

  it("R4/R6: a household-child needs a composite relation, non-null householdId and index — or a live pendingDenormalisation marker", () => {
    const parent = model("P", [f("id"), f("householdId")]);
    const reg = {
      Household: { class: "household-root", justification: "r" },
      P: { class: "household" },
    } as const;
    const idx: [string, string[]][] = [["P", ["householdId"]]];
    const bare = model("C", [f("id"), f("pId"), rel("P", ["pId"])]);
    expect(lintRlsRegistry(schema([household, parent, bare], idx), { ...reg, C: { class: "household-child", parent: { model: "P", fk: "pId" } } })).toEqual([
      "R4 C (household-child): householdId not denormalised onto the child",
      "R4 C (household-child): relation to P must be composite ([pId, householdId])",
      "R4 C (household-child): no index/unique leads with householdId",
    ]);
    expect(
      lintRlsRegistry(schema([household, parent, bare], idx), {
        ...reg,
        C: { class: "household-child", parent: { model: "P", fk: "pId" }, pendingDenormalisation: "platform" },
      }),
    ).toEqual([]);
    const done = model("C", [f("id"), f("pId"), f("householdId"), rel("P", ["pId", "householdId"])]);
    const doneIdx: [string, string[]][] = [...idx, ["C", ["householdId"]]];
    expect(lintRlsRegistry(schema([household, parent, done], doneIdx), { ...reg, C: { class: "household-child", parent: { model: "P", fk: "pId" } } })).toEqual([]);
    expect(
      lintRlsRegistry(schema([household, parent, done], doneIdx), {
        ...reg,
        C: { class: "household-child", parent: { model: "P", fk: "pId" }, pendingDenormalisation: "platform" },
      }),
    ).toEqual(["R6 C (household-child): pendingDenormalisation is stale — the child is fully denormalised; remove the marker"]);
    const optional = model("C", [f("id"), f("pId"), rel("P", ["pId"], false)]);
    expect(
      lintRlsRegistry(schema([household, parent, optional], idx), {
        ...reg,
        C: { class: "household-child", parent: { model: "P", fk: "pId" }, pendingDenormalisation: "platform" },
      }),
    ).toEqual(["R4 C (household-child): the relation to P must be required"]);
  });

  it("R5: non-household classes need a justification", () => {
    const errs = lintRlsRegistry(schema([household, model("G", [f("id")])]), {
      Household: { class: "household-root", justification: "r" },
      G: { class: "global" },
    });
    expect(errs).toEqual(["R5 G (global): class needs a justification"]);
  });
});

describe("rls-lint R7 (same-household references)", () => {
  const cat = model("Cat", [f("id"), f("householdId")]);
  const idx: [string, string[]][] = [
    ["Cat", ["householdId"]],
    ["Txn", ["householdId"]],
  ];
  const base = {
    Household: { class: "household-root", justification: "root" },
    Cat: { class: "household" },
  } as const;

  it("an unlisted, non-composite household→household reference fails; listing it passes", () => {
    const txn = model("Txn", [f("id"), f("householdId"), f("catId", { isRequired: false }), rel("Cat", ["catId"], false)]);
    const unlisted = lintRlsRegistry(schema([household, cat, txn], idx), { ...base, Txn: { class: "household" } });
    expect(unlisted.join("\n")).toMatch(/R7 Txn \(household\): catId → Cat/);
    const listed = lintRlsRegistry(schema([household, cat, txn], idx), {
      ...base,
      Txn: { class: "household", sameHousehold: [{ fk: "catId", target: "Cat" }] },
    });
    expect(listed).toEqual([]);
  });

  it("a composite reference needs no listing; a listed reference with no relation is stale", () => {
    const txn = model("Txn", [f("id"), f("householdId"), f("catId"), rel("Cat", ["catId", "householdId"])]);
    expect(lintRlsRegistry(schema([household, cat, txn], idx), { ...base, Txn: { class: "household" } })).toEqual([]);
    const stale = lintRlsRegistry(schema([household, cat, txn], idx), {
      ...base,
      Txn: { class: "household", sameHousehold: [{ fk: "gone", target: "Cat" }] },
    });
    expect(stale.join("\n")).toMatch(/R7 Txn \(household\): sameHousehold gone → Cat matches no/);
  });

  it("a reference to User is in scope; a reference to another custom table is not", () => {
    const user = model("User", [f("id"), f("householdId", { isRequired: false })]);
    const audit = model("AuditLog", [f("id"), f("householdId", { isRequired: false })]);
    const withCustom = {
      ...base,
      User: { class: "custom" as const, justification: "identity" },
      AuditLog: { class: "custom" as const, justification: "attestation" },
    };
    const stamped = model("Txn", [
      f("id"),
      f("householdId"),
      f("byUserId", { isRequired: false }),
      rel("User", ["byUserId"], false),
    ]);
    const unlisted = lintRlsRegistry(schema([household, cat, user, audit, stamped], idx), {
      ...withCustom,
      Txn: { class: "household" },
    });
    expect(unlisted.join("\n")).toMatch(/R7 Txn \(household\): byUserId → User/);
    const listed = lintRlsRegistry(schema([household, cat, user, audit, stamped], idx), {
      ...withCustom,
      Txn: { class: "household", sameHousehold: [{ fk: "byUserId", target: "User" }] },
    });
    expect(listed).toEqual([]);

    // AuditLog is not a same-household target: a household row may point at one without a trigger.
    const audited = model("Txn", [
      f("id"),
      f("householdId"),
      f("auditId", { isRequired: false }),
      rel("AuditLog", ["auditId"], false),
    ]);
    expect(
      lintRlsRegistry(schema([household, cat, user, audit, audited], idx), { ...withCustom, Txn: { class: "household" } }),
    ).toEqual([]);
  });
});

describe("rls-lint R8 (erasure reaches every scoped row)", () => {
  const onDelete = (r: LintField, action?: string): LintField => ({ ...r, relationOnDelete: action });
  const reg = {
    Household: { class: "household-root", justification: "root" },
    H: { class: "household" },
    C: { class: "household-child", parent: { model: "H", fk: "hId" } },
  } as const;
  const build = (hAction?: string, cAction?: string, withHRel = true) =>
    schema([
      household,
      model("H", [f("id"), f("householdId"), ...(withHRel ? [onDelete(rel("Household", ["householdId"]), hAction)] : [])]),
      model("C", [f("id"), f("hId"), f("householdId"), onDelete(rel("H", ["hId", "householdId"]), cAction)]),
    ]);
  const PROOF_FILE = "tests/x/h-erasure.db.test.ts";
  const PROOF_TITLE = "H — erasure reaches it";
  const proofText = `describe("${PROOF_TITLE}", () => { it("…", () => {}) });`;
  const reader = (files: Record<string, string>) => (p: string) => files[p] ?? null;
  const exception = { reason: "reached by its own erasure step", proof: { file: PROOF_FILE, title: PROOF_TITLE } };

  it("passes when every household and household-child parent relation cascades, and counts what it judged", () => {
    expect(lintCascade(build("Cascade", "Cascade"), reg, {})).toEqual({ errors: [], checked: 2 });
  });

  it("a household relation to Household that is SetNull, Restrict or the default fails", () => {
    for (const [action, said] of [
      ["SetNull", "onDelete SetNull"],
      ["Restrict", "onDelete Restrict"],
      [undefined, "onDelete default (Restrict)"],
    ] as const) {
      expect(lintCascade(build(action, "Cascade"), reg, {}).errors).toEqual([
        `R8 H (household): the relation to Household must be onDelete: Cascade so erasure reaches it (${said}) — or a CASCADE_EXCEPTIONS entry with its reason and database proof`,
      ]);
    }
  });

  it("a household model with no relation to Household fails; a household-child's parent relation must cascade too", () => {
    expect(lintCascade(build(undefined, "Cascade", false), reg, {}).errors).toEqual([
      "R8 H (household): the relation to Household must be onDelete: Cascade so erasure reaches it (no relation to Household) — or a CASCADE_EXCEPTIONS entry with its reason and database proof",
    ]);
    expect(lintCascade(build("Cascade", undefined), reg, {}).errors).toEqual([
      "R8 C (household-child): the relation to H must be onDelete: Cascade so erasure reaches it (onDelete default (Restrict)) — or a CASCADE_EXCEPTIONS entry with its reason and database proof",
    ]);
  });

  it("an exception with a reason and a proof file carrying its title excuses the model", () => {
    expect(lintCascade(build(undefined, "Cascade", false), reg, { H: exception }, reader({ [PROOF_FILE]: proofText }))).toEqual({
      errors: [],
      checked: 2,
    });
  });

  it("a listed model that now cascades is a stale exception", () => {
    expect(lintCascade(build("Cascade", "Cascade"), reg, { H: exception }, reader({ [PROOF_FILE]: proofText })).errors).toEqual([
      "R8 H (household): stale CASCADE_EXCEPTIONS entry — the relation now cascades; remove the exception",
    ]);
  });

  it("an exception without a reason or a proof, or whose proof is not a database test that carries the title and runs, fails", () => {
    const s = build(undefined, "Cascade", false);
    const ok = reader({ [PROOF_FILE]: proofText });
    expect(lintCascade(s, reg, { H: { ...exception, reason: " " } }, ok).errors).toEqual(["R8 CASCADE_EXCEPTIONS.H: needs a reason"]);
    expect(lintCascade(s, reg, { H: { ...exception, proof: { file: PROOF_FILE, title: "" } } }, ok).errors).toEqual([
      "R8 CASCADE_EXCEPTIONS.H: needs a database proof cited as { file, title }",
    ]);
    expect(lintCascade(s, reg, { H: exception }, reader({})).errors).toEqual([
      `R8 CASCADE_EXCEPTIONS.H: proof file ${PROOF_FILE} does not exist`,
    ]);
    expect(lintCascade(s, reg, { H: { ...exception, proof: { file: PROOF_FILE, title: "renamed" } } }, ok).errors).toEqual([
      `R8 CASCADE_EXCEPTIONS.H: proof file ${PROOF_FILE} has no describe("renamed" — the title must be inlined at the describe`,
    ]);
    // The title alive only in a const or a comment, the describe renamed: red.
    const notAtDescribe = `const TITLE = "${PROOF_TITLE}"; // "${PROOF_TITLE}"\ndescribe("renamed proof", () => { it("…", () => {}) });`;
    expect(lintCascade(s, reg, { H: exception }, reader({ [PROOF_FILE]: notAtDescribe })).errors).toEqual([
      `R8 CASCADE_EXCEPTIONS.H: proof file ${PROOF_FILE} has no describe("${PROOF_TITLE}" — the title must be inlined at the describe`,
    ]);
    const backtick = reader({ [PROOF_FILE]: `describe(\`${PROOF_TITLE}\`, () => { it("…", () => {}) });` });
    expect(lintCascade(s, reg, { H: exception }, backtick).errors).toEqual([]);
    const unit = "tests/x/h-erasure.test.ts";
    expect(lintCascade(s, reg, { H: { ...exception, proof: { file: unit, title: PROOF_TITLE } } }, reader({ [unit]: proofText })).errors).toEqual([
      `R8 CASCADE_EXCEPTIONS.H: proof ${unit} is not a database test (*.db.test.ts)`,
    ]);
    // Every way a case can be skipped, narrowed or run conditionally.
    const marker =
      `R8 CASCADE_EXCEPTIONS.H: proof file ${PROOF_FILE} skips, stubs, narrows or conditionally runs a case ` +
      `(.skip / .todo / .only / .skipIf / .runIf / xit / xdescribe) — a proof must run`;
    for (const marked of ["it.skip(", "it.todo(", "it.only(", "it.skipIf(true)(", "it.runIf(false)(", "xit("]) {
      const text = proofText.replace("it(", marked);
      expect(lintCascade(s, reg, { H: exception }, reader({ [PROOF_FILE]: text })).errors, marked).toEqual([marker]);
    }
    expect(lintCascade(s, reg, { H: exception }, reader({ [PROOF_FILE]: `x${proofText}` })).errors, "xdescribe(").toEqual([marker]);
  });

  it("an exception for a model R8 does not judge, or for no model at all, fails", () => {
    const withGlobal = { ...reg, G: { class: "global", justification: "x" } } as const;
    const s = schema([...build("Cascade", "Cascade").models, model("G", [f("id")])]);
    const ok = reader({ [PROOF_FILE]: proofText });
    expect(lintCascade(s, withGlobal, { G: exception }, ok).errors).toEqual([
      "R8 CASCADE_EXCEPTIONS.G: class global is outside R8 (household / household-child only); remove the exception",
    ]);
    expect(lintCascade(s, withGlobal, { Gone: exception }, ok).errors).toEqual([
      "R8 CASCADE_EXCEPTIONS.Gone: no such model in the schema and registry",
    ]);
  });
});

describe("the real schema + registry", () => {
  it("passes rls:lint", async () => {
    const real = await loadSchema(path.resolve(root, "prisma/schema.prisma"));
    expect(lintRlsRegistry(real, RLS_REGISTRY)).toEqual([]);
    expect(real.models).toHaveLength(Object.keys(RLS_REGISTRY).length);
  });

  it("passes R8: every scoped parent relation cascades except the one named exception", async () => {
    const real = await loadSchema(path.resolve(root, "prisma/schema.prisma"));
    expect(lintCascade(real, RLS_REGISTRY, CASCADE_EXCEPTIONS).errors).toEqual([]);
    expect(Object.keys(CASCADE_EXCEPTIONS)).toEqual(["HouseholdKey"]);
    // Without the register, the one exception is exactly what R8 reports.
    expect(lintCascade(real, RLS_REGISTRY, {}).errors).toEqual([
      "R8 HouseholdKey (household): the relation to Household must be onDelete: Cascade so erasure reaches it (no relation to Household) — or a CASCADE_EXCEPTIONS entry with its reason and database proof",
    ]);
  });
});

describe("the command itself", () => {
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/rls-lint.ts", ...args], { cwd: root, encoding: "utf8" });
    return { status: r.status, out: r.stdout + r.stderr };
  };

  it("is GREEN on the example schema", () => {
    const r = run();
    expect(r.out).toMatch(/rls-lint: OK/);
    expect(r.status).toBe(0);
  });

  it("is RED on the broken fixture, naming the model nobody classified, and nothing else", () => {
    const r = run("--schema", "tests/fixtures/broken/schema.prisma");
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/R1 Receipt: model is not in src\/rls-registry\.ts/);
    expect(r.out).toMatch(/rls-lint: 1 violation\(s\)/);
  });
});
