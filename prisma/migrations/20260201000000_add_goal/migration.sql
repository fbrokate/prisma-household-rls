-- THE ADD CASE: a model added after the policies migration was applied. `prisma migrate dev`
-- wrote the table; everything from "Goal (household)" down is the output of
--   npm run rls:generate -- --model Goal
-- pasted by hand, and tests/rls-generate-sql.test.ts proves it is that text exactly. A table
-- that ships without it is caught twice: by the coverage test (no database) and by the catalog
-- test (the live one).

-- CreateTable
CREATE TABLE "Goal" (
    "id" TEXT NOT NULL,
    "householdId" TEXT NOT NULL DEFAULT app_rls.hh(),
    "name" TEXT NOT NULL,
    "target" DECIMAL(12,2) NOT NULL,
    "ownerUserId" TEXT,

    CONSTRAINT "Goal_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Goal_householdId_idx" ON "Goal"("householdId");

-- CreateIndex
CREATE INDEX "Goal_ownerUserId_idx" ON "Goal"("ownerUserId");

-- AddForeignKey
ALTER TABLE "Goal" ADD CONSTRAINT "Goal_householdId_fkey" FOREIGN KEY ("householdId") REFERENCES "Household"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Goal" ADD CONSTRAINT "Goal_ownerUserId_fkey" FOREIGN KEY ("ownerUserId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;


-- Goal (household)
ALTER TABLE "Goal" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Goal" FORCE ROW LEVEL SECURITY;
CREATE POLICY rls_household ON "Goal" AS PERMISSIVE FOR ALL TO PUBLIC
  USING (app_rls.visible("householdId"))
  WITH CHECK (app_rls.visible("householdId"));
CREATE CONSTRAINT TRIGGER "rls_same_household_ownerUserId" AFTER INSERT OR UPDATE OF "ownerUserId", "householdId" ON "Goal"
  FOR EACH ROW WHEN (NEW."ownerUserId" IS NOT NULL)
  EXECUTE FUNCTION app_rls.assert_same_household('ownerUserId', 'User');

-- Privilege revokes, as one re-runnable function.
CREATE OR REPLACE FUNCTION app_rls.enforce_app_privileges() RETURNS void
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public
AS $fn$
BEGIN
  -- Migration history is never the runtime role's business.
  IF to_regclass('public._prisma_migrations') IS NOT NULL THEN
    EXECUTE 'REVOKE ALL ON TABLE public._prisma_migrations FROM app_user';
  END IF;
  -- Per-table exceptions (PRIVILEGE_REVOKES).
  EXECUTE 'REVOKE UPDATE, DELETE ON TABLE public."AuditLog" FROM app_user';
  EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON TABLE public."Currency" FROM app_user';
  EXECUTE 'REVOKE DELETE ON TABLE public."Goal" FROM app_user';
  -- Column privileges only bite once the TABLE-level privilege is gone, so each becomes a
  -- column list, computed from information_schema at CALL time: a migration that adds a
  -- User column only has to re-run this function.
  EXECUTE 'REVOKE SELECT ON TABLE public."User" FROM app_user';
  EXECUTE (SELECT format('GRANT SELECT (%s) ON TABLE public."User" TO app_user',
      string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position))
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'User'
      AND column_name <> ALL (ARRAY['hashedPassword', 'failedLoginAttempts', 'lockedUntil']));
  -- The policy's WITH CHECK already pins the household; this is the second lock on the same
  -- door, so a future policy edit cannot re-open it alone. The credential and the lockout
  -- state are written only by definers.
  EXECUTE 'REVOKE UPDATE ON TABLE public."User" FROM app_user';
  EXECUTE (SELECT format('GRANT UPDATE (%s) ON TABLE public."User" TO app_user',
      string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position))
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'User'
      AND column_name <> ALL (ARRAY['householdId', 'hashedPassword', 'failedLoginAttempts', 'lockedUntil']));
END
$fn$;
REVOKE ALL ON FUNCTION app_rls.enforce_app_privileges() FROM PUBLIC;
SELECT app_rls.enforce_app_privileges();
