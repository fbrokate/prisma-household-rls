/**
 * The local database `docker compose up -d` starts. These are the published,
 * local-only credentials of a throwaway container: they exist so a clean clone
 * runs with no .env file. Tooling only (prisma.config.ts, vitest): the runtime
 * (src/prisma.ts) has no default and refuses to guess.
 */
const port = process.env.RLS_PG_PORT ?? "54329";

/** The OWNER: runs migrations, owns the tables, bypasses row-level security. */
export const LOCAL_OWNER_URL = `postgresql://app_owner:owner_local_only@localhost:${port}/household_rls`;
/** The RUNTIME role: not an owner, not a superuser, not BYPASSRLS. */
export const LOCAL_APP_URL = `postgresql://app_user:app_local_only@localhost:${port}/household_rls`;

/** Fill in the local defaults for anything the environment does not set. */
export function applyLocalDefaults(env: NodeJS.ProcessEnv = process.env): void {
  env.DATABASE_URL ??= LOCAL_OWNER_URL;
  env.APP_DATABASE_URL ??= LOCAL_APP_URL;
}
