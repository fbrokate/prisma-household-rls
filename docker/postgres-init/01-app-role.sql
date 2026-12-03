-- The runtime role. Roles belong to the cluster, not to a database, so they are
-- provisioned here rather than in a migration. Grants are per database and live in
-- the migrations.
--
-- A plain login role: NOT a superuser, NOT BYPASSRLS, NOT the owner of anything. If any
-- of the three were true, no policy in this repository would apply to it.
DO
$$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    CREATE ROLE app_user LOGIN PASSWORD 'app_local_only'
      NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END
$$;
