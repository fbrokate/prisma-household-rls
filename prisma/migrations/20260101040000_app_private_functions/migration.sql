-- app_private: the privileged paths (SECURITY DEFINER functions). These are the ONLY way
-- from the runtime role to rows its policies hide: auth reads before a household exists, the
-- scheduled sweep's list of households, shared reference data, and the erasure's
-- anonymisation of every member. There is no bypassing client in `src/`.
--
-- EVERY FUNCTION IS
--   * SECURITY DEFINER, owned by the role that runs migrations. That owner must be able to
--     bypass row-level security (superuser or BYPASSRLS) or these see nothing;
--   * `SET search_path = pg_catalog, public`: pinned, so a caller cannot shadow a table or
--     an operator with an object in a schema it controls;
--   * minimal in what it returns: named columns, never a whole row;
--   * revoked from PUBLIC, then granted to the runtime role by name;
--   * on the closed allowlist DEFINER_FUNCTIONS in src/db-scope.ts, which the catalog test
--     pins against pg_proc (prosecdef, proconfig, arity, ACL).
--
-- TIME. The timestamp columns hold UTC without a zone (Prisma's convention), so "now" is
-- timezone('UTC', now()) and never bare now(), which would follow the session TimeZone.
--
-- HOUSEHOLD ASSERTIONS read the transaction-local setting directly rather than through
-- app_rls: the assertion must be strict in BOTH modes.
--
-- ROLLBACK (named): DROP each function below.

-- Private helpers. Granted to nobody; called only from the definers.
CREATE OR REPLACE FUNCTION app_private._scope_household() RETURNS text
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, public
AS $$ SELECT nullif(current_setting('app.current_household_id', true), '') $$;

CREATE OR REPLACE FUNCTION app_private._scope_user() RETURNS text
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, public
AS $$ SELECT nullif(current_setting('app.current_user_id', true), '') $$;

-- session_scope: the household of a signed-in user. The request resolver calls it through
-- the SCOPE-FREE path, so a cache miss cannot recurse into the resolver. No row = no scope.
CREATE OR REPLACE FUNCTION app_private.session_scope(p_user_id text)
  RETURNS TABLE (household_id text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  SELECT u."householdId"
    FROM "User" u
   WHERE u.id = p_user_id
     AND u."householdId" IS NOT NULL
     AND u."anonymizedAt" IS NULL
$$;

-- auth_user_by_email: the credential row, for login. The only reader of the password hash
-- and the lockout columns once credential_revoke takes them from the runtime role.
CREATE OR REPLACE FUNCTION app_private.auth_user_by_email(p_email text)
  RETURNS TABLE (
    id text,
    email text,
    hashed_password text,
    household_id text,
    failed_login_attempts integer,
    locked_until timestamp
  )
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  SELECT u.id, u.email, u."hashedPassword", u."householdId", u."failedLoginAttempts", u."lockedUntil"
    FROM "User" u
   WHERE u.email = p_email
     AND u."anonymizedAt" IS NULL
$$;

-- auth_record_login_failure: an ATOMIC increment; locks once the count reaches the
-- threshold. The policy numbers stay in the app and are passed in.
CREATE OR REPLACE FUNCTION app_private.auth_record_login_failure(
  p_user_id text, p_max_attempts integer, p_lockout_seconds integer)
  RETURNS TABLE (attempts integer, locked_until timestamp)
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  UPDATE "User" u
     SET "failedLoginAttempts" = u."failedLoginAttempts" + 1,
         "lockedUntil" = CASE
           WHEN u."failedLoginAttempts" + 1 >= p_max_attempts
             THEN timezone('UTC', now()) + make_interval(secs => p_lockout_seconds)
           ELSE NULL END
   WHERE u.id = p_user_id
  RETURNING u."failedLoginAttempts", u."lockedUntil"
$$;

-- password_reset_issue: store the hash of a fresh token. No row = no such member; the
-- caller answers the same either way.
CREATE OR REPLACE FUNCTION app_private.password_reset_issue(
  p_email text, p_token_hash text, p_ttl_seconds integer)
  RETURNS TABLE (user_id text)
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  INSERT INTO "PasswordResetToken" (id, "tokenHash", "userId", "householdId", "expiresAt")
  SELECT gen_random_uuid()::text, p_token_hash, u.id, u."householdId",
         timezone('UTC', now()) + make_interval(secs => p_ttl_seconds)
    FROM "User" u
   WHERE u.email = p_email
     AND u."householdId" IS NOT NULL
     AND u."anonymizedAt" IS NULL
  RETURNING "userId"
$$;

-- password_reset_consume: single use and race-free. The token is marked used and the
-- password set in ONE statement, so two concurrent consumes cannot both succeed.
CREATE OR REPLACE FUNCTION app_private.password_reset_consume(p_token_hash text, p_new_hash text)
  RETURNS TABLE (user_id text)
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  WITH t AS (
    UPDATE "PasswordResetToken"
       SET "usedAt" = timezone('UTC', now())
     WHERE "tokenHash" = p_token_hash
       AND "usedAt" IS NULL
       AND "expiresAt" > timezone('UTC', now())
    RETURNING "userId")
  UPDATE "User" u
     SET "hashedPassword" = p_new_hash,
         "failedLoginAttempts" = 0,
         "lockedUntil" = NULL
    FROM t
   WHERE u.id = t."userId"
  RETURNING u.id
$$;

-- currency_upsert: shared reference data. The runtime role holds no write on the table.
CREATE OR REPLACE FUNCTION app_private.currency_upsert(p_code text, p_name text, p_usd_rate text)
  RETURNS TABLE (code text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
BEGIN
  IF p_usd_rate::numeric <= 0 THEN
    RAISE EXCEPTION 'currency_upsert: a rate must be positive' USING ERRCODE = 'check_violation';
  END IF;
  RETURN QUERY
    INSERT INTO "Currency" (code, name, "usdRate", "updatedAt")
    VALUES (p_code, p_name, p_usd_rate::numeric, timezone('UTC', now()))
    ON CONFLICT (code) DO UPDATE
      SET name = excluded.name, "usdRate" = excluded."usdRate", "updatedAt" = excluded."updatedAt"
    RETURNING "Currency".code;
END
$$;

-- audit_log_insert: a PRE-HOUSEHOLD event (a login attempt). It takes no household, so it
-- cannot forge one; a household's own events are ordinary scoped inserts.
CREATE OR REPLACE FUNCTION app_private.audit_log_insert(p_id text, p_action text, p_metadata text)
  RETURNS TABLE (id text)
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  INSERT INTO "AuditLog" (id, "householdId", action, metadata, "createdAt")
  VALUES (p_id, NULL, p_action, p_metadata::jsonb, timezone('UTC', now()))
  RETURNING "AuditLog".id
$$;

-- households_for_sweep: ids only. A sweep enters each with runAsHousehold.
CREATE OR REPLACE FUNCTION app_private.households_for_sweep()
  RETURNS TABLE (household_id text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$ SELECT h.id FROM "Household" h ORDER BY h.id $$;

-- anonymize_household_users: erasure. The User policy reaches only the caller's own row, so
-- wiping EVERY member is a definer, and it refuses any household but the scope's own.
CREATE OR REPLACE FUNCTION app_private.anonymize_household_users(p_household_id text)
  RETURNS TABLE (user_id text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_household_id IS NULL OR p_household_id IS DISTINCT FROM app_private._scope_household() THEN
    RAISE EXCEPTION 'anonymize_household_users: household % is not the scoped household', p_household_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    UPDATE "User" u
       SET email = 'erased+' || u.id || '@invalid',
           name = NULL,
           "hashedPassword" = '',
           "failedLoginAttempts" = 0,
           "lockedUntil" = NULL,
           "anonymizedAt" = timezone('UTC', now()),
           "householdId" = NULL
     WHERE u."householdId" = p_household_id
    RETURNING u.id;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_private FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  app_private.session_scope(text),
  app_private.auth_user_by_email(text),
  app_private.auth_record_login_failure(text, integer, integer),
  app_private.password_reset_issue(text, text, integer),
  app_private.password_reset_consume(text, text),
  app_private.currency_upsert(text, text, text),
  app_private.audit_log_insert(text, text, text),
  app_private.households_for_sweep(),
  app_private.anonymize_household_users(text)
TO app_user;
