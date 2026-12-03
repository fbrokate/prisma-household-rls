-- rls_foundation: the scope helpers in TRANSITIONAL mode, the definer schema, the grants.
--
-- app_rls      Invoker helpers the policies call. LANGUAGE sql STABLE, so the planner
--              inlines them. Policy TEXT never varies by mode: the transitional behaviour
--              lives only in these bodies, so the flip to strict is one statement.
--   hh()         the scoped household (transaction-local app.current_household_id), NULL
--                when unscoped. A reverted local setting reads as '' -> NULL: fail-closed.
--   uid()        the scoped user (app.current_user_id), same shape.
--   mode()       'transitional' until the rls_strict migration.
--   visible(h)   h = hh(), OR, in transitional mode only, no household is scoped at all.
--                Transitional: scoped requests are isolated now, unscoped ops behave as
--                before. Strict: exactly `h = hh()`. visible(NULL) is the "unscoped only"
--                predicate: true only in transitional mode with no scope, never after.
-- app_private  The SECURITY DEFINER functions, created in their own migration. The schema
--              is created here so the privilege defaults are in place before any function
--              lands: EXECUTE is never PUBLIC's.
--
-- ROLLBACK (named): DROP FUNCTION app_rls.visible(text), app_rls.mode(), app_rls.uid();
-- DROP SCHEMA app_private; ALTER DEFAULT PRIVILEGES ... REVOKE the grants below. Keep
-- app_rls.hh(): the column defaults name it.

-- A missing role is a provisioning error, not something to skip past: without it every
-- grant below would silently not exist.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    RAISE EXCEPTION 'rls_foundation: role app_user is missing: run docker/postgres-init/01-app-role.sql against this cluster first';
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS app_private;
REVOKE ALL ON SCHEMA app_private FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.uid() RETURNS text
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT nullif(current_setting('app.current_user_id', true), '') $$;

-- STABLE, not IMMUTABLE: an IMMUTABLE body could be constant-folded into a cached plan and
-- survive the CREATE OR REPLACE of the flip. A session may OPT IN to strict before the flip
-- with app.rls_strict = 'on' (a connection string's `options=-c app.rls_strict=on`), so a
-- test lane can prove strict behaviour on the real policies first. It can only TIGHTEN.
CREATE OR REPLACE FUNCTION app_rls.mode() RETURNS text
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT CASE WHEN current_setting('app.rls_strict', true) = 'on' THEN 'strict' ELSE 'transitional' END $$;

CREATE OR REPLACE FUNCTION app_rls.visible(household_id text) RETURNS boolean
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT household_id = app_rls.hh() OR (app_rls.mode() = 'transitional' AND app_rls.hh() IS NULL) $$;

GRANT USAGE ON SCHEMA public, app_rls, app_private TO app_user;
GRANT EXECUTE ON FUNCTION app_rls.hh(), app_rls.uid(), app_rls.mode(), app_rls.visible(text) TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;

-- The same for what a LATER migration creates, so a new table is reachable in every
-- environment and the exceptions are the only thing anyone has to state.
--
-- The FUNCTIONS default is global, not per schema, on purpose. Postgres's PUBLIC EXECUTE on
-- a new function is a built-in default, and a per-schema ALTER DEFAULT PRIVILEGES cannot
-- take a built-in default away: it can only add. Each definer ALSO revokes by name, and the
-- catalog test checks the result.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_user;
