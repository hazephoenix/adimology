-- Migration: Restrict SECURITY DEFINER exec_migration_sql RPC strictly to service_role
-- Prevents unauthenticated callers holding NEXT_PUBLIC_SUPABASE_ANON_KEY from
-- executing arbitrary SQL via PostgREST (/rest/v1/rpc/exec_migration_sql).

CREATE OR REPLACE FUNCTION public.exec_migration_sql(sql_query TEXT)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  EXECUTE sql_query;
END;
$$;

REVOKE ALL ON FUNCTION public.exec_migration_sql(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.exec_migration_sql(TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.exec_migration_sql(TEXT) FROM authenticated;
GRANT EXECUTE ON FUNCTION public.exec_migration_sql(TEXT) TO service_role;
