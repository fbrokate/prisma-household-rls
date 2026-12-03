/** The lane's hard gate: no database, or a database without the migrations, is a FAILURE here. */
import { Client } from "pg";

import { applyLocalDefaults } from "../../local-database";

export default async function globalSetup(): Promise<void> {
  applyLocalDefaults();
  const client = new Client({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 5_000 });
  try {
    await client.connect();
    const r = await client.query<{ t: string | null }>(`SELECT to_regclass('public."Household"')::text AS t`);
    if (!r.rows[0]?.t) throw new Error("the schema is not there: run `npx prisma migrate deploy`");
  } catch (err) {
    throw new Error(
      `[global-setup] no usable database, so nothing here can prove anything: ${(err as Error).message}. ` +
        "Start one with `docker compose up -d --wait`.",
      { cause: err },
    );
  } finally {
    await client.end().catch(() => undefined);
  }
}
