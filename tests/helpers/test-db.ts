/**
 * The real-database harness, and the two rules it enforces.
 *
 * STAGE-SETTING USES AN EXPLICIT OWNER CONNECTION, built from `DATABASE_URL` only. Every
 * assertion about visibility stays on the restricted client. Fixtures are NEVER built through
 * the scope mechanism: that is what is under test, and building fixtures with it means a broken
 * mechanism yields broken fixtures instead of a red test.
 *
 * NOTHING IN THIS LANE MAY SKIP. Vitest reports the tests of a file whose `beforeAll` threw as
 * *skipped*, and a skipped security proof is indistinguishable from a passing one in the
 * summary line. (Where this ran, an isolation suite proved nothing for two months that way.)
 * `globalSetup` hard-fails with no database, and `createFixtureGate` turns a blown setup into N
 * real FAILURES.
 */
import { Pool } from "pg";
import { PrismaPg } from "@prisma/adapter-pg";

import { PrismaClient } from "../../src/generated/prisma/client";

let ownerPool: Pool | undefined;
let ownerClient: PrismaClient | undefined;


/**
 * A Prisma client bound explicitly to `DATABASE_URL`: the owner, which bypasses RLS. Use for STAGE-SETTING and for owner-side ground-truth
 * reads ("what is ACTUALLY in the table"). NEVER use it for an assertion about
 * what the restricted role can see — that is what the test is trying to find
 * out, and the owner sees everything.
 */
export function ownerPrisma(): PrismaClient {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error(
      "[test-db] ownerPrisma() called with no DATABASE_URL. This lane is " +
        "supposed to hard-fail in globalSetup before reaching here: see " +
        "vitest.config.ts.",
    );
  }
  if (!ownerClient) {
    // DATABASE_URL only: the owner connection must stay the owner connection.
    ownerPool = new Pool({ connectionString, max: 4 });
    ownerClient = new PrismaClient({ adapter: new PrismaPg(ownerPool) });
  }
  return ownerClient;
}

/** Tear down the owner connection. Call from `afterAll`. */
export async function disconnectOwnerPrisma(): Promise<void> {
  if (ownerClient) {
    await ownerClient.$disconnect();
    ownerClient = undefined;
  }
  if (ownerPool) {
    await ownerPool.end();
    ownerPool = undefined;
  }
}

interface RoleRow {
  rolname: string;
  rolbypassrls: boolean;
  rolsuper: boolean;
}

/** The role a given client is actually connected as, read from `pg_roles`. */
async function currentRole(client: {
  $queryRaw: PrismaClient["$queryRaw"];
}): Promise<RoleRow | undefined> {
  const rows = await client.$queryRaw<
    RoleRow[]
  >`SELECT rolname, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user`;
  return rows[0];
}

/**
 * Prove the staging connection is genuinely the RLS-bypassing owner. If it is
 * not, fixtures would be silently RLS-filtered and every downstream assertion
 * would be meaningless — so this throws rather than warns.
 */
export async function assertOwnerBypassesRls(): Promise<void> {
  const row = await currentRole(ownerPrisma());
  if (!row || !(row.rolbypassrls || row.rolsuper)) {
    throw new Error(
      `[test-db] DATABASE_URL connects as "${row?.rolname ?? "unknown"}", ` +
        "which does NOT bypass RLS. Fixture staging would itself be RLS-filtered " +
        "and this suite would prove nothing. Point DATABASE_URL at the owning " +
        "role.",
    );
  }
}

/**
 * Prove the SHARED runtime client — the very `prisma` singleton every API route
 * uses — is subject to RLS. This is a different claim from "a hand-built
 * pool enforces": it is the claim that the APP, as configured, runs
 * behind the wall.
 *
 * Returns the role it found so a caller can report it. Throws when the shared
 * client turns out to bypass RLS, which means the lane is running UNARMED and
 * every isolation result it produces is about a posture we do not ship.
 */
export async function assertRuntimeClientIsRlsSubject(): Promise<RoleRow> {
  const { prisma } = await import("../../src/prisma");
  const { runAsHousehold } = await import("../../src/db-scope");
  // `pg_roles` is not household data, but every runtime op needs a scope under
  // RLS_STRICT_TEST. A household id that matches no row is the honest scope for
  // a catalog read: it is applied exactly as a request's would be, and grants
  // nothing.
  const row = await runAsHousehold(
    { householdId: "__rls_posture_probe__", userId: null, source: "explicit" },
    () => currentRole(prisma),
  );
  if (!row) {
    throw new Error("[test-db] could not resolve the runtime client's role from pg_roles.");
  }
  if (row.rolbypassrls || row.rolsuper) {
    throw new Error(
      `[test-db] THIS LANE IS RUNNING UNARMED. The shared runtime client is ` +
        `connected as "${row.rolname}" (bypassrls=${row.rolbypassrls}, ` +
        `super=${row.rolsuper}), so RLS does not apply to it and this suite is ` +
        "not testing the posture we ship. Point APP_DATABASE_URL at the restricted " +
        "role (docker/postgres-init/01-app-role.sql creates it).",
    );
  }
  return row;
}

export interface FixtureGate {
  /**
   * Run fixture setup, CAPTURING any failure instead of throwing it. Throwing
   * from `beforeAll` makes vitest report the suite's tests as *skipped*, which
   * is precisely the silence this gate exists to break.
   */
  run(fn: () => Promise<void>): Promise<void>;
  /**
   * Call FIRST in every test body. Turns a captured fixture failure into a real,
   * loud test failure carrying the original error as `cause`.
   */
  assertReady(): void;
  /** True when setup completed cleanly — for conditional teardown. */
  readonly ok: boolean;
}

/**
 * Build a gate that converts fixture-setup explosions into test FAILURES rather
 * than skips. See the module header for why that distinction is load-bearing.
 */
export function createFixtureGate(label: string): FixtureGate {
  let captured: unknown;
  let attempted = false;

  return {
    async run(fn: () => Promise<void>): Promise<void> {
      attempted = true;
      try {
        await fn();
      } catch (err) {
        captured = err;
      }
    },
    assertReady(): void {
      if (captured !== undefined) {
        throw new Error(
          `[${label}] FIXTURE SETUP FAILED — this acceptance case did NOT execute. ` +
            "A database is configured for this lane, so this is a real failure, " +
            "never a skip. Underlying error: " +
            (captured instanceof Error ? captured.message : String(captured)),
          { cause: captured },
        );
      }
      if (!attempted) {
        throw new Error(
          `[${label}] fixture setup never ran, yet the test body executed. ` +
            "The beforeAll hook is mis-wired.",
        );
      }
    },
    get ok(): boolean {
      return attempted && captured === undefined;
    },
  };
}
