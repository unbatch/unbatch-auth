-- unbatch-auth PostgreSQL schema hardening (0002_audit_append_only_and_indexes.sql)
-- 1. Enforce append-only immutability on `auth_audit_log` at the database level via trigger
--    (defense-in-depth alongside least-privilege INSERT/SELECT-only DB grants).
-- 2. Add partial index on `auth_sessions (revoked_at)` to accelerate revoked-session purges.

CREATE OR REPLACE FUNCTION auth_audit_log_prevent_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'auth_audit_log is append-only; % operations are forbidden', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_auth_audit_log_append_only ON auth_audit_log;

CREATE TRIGGER trg_auth_audit_log_append_only
    BEFORE UPDATE OR DELETE ON auth_audit_log
    FOR EACH ROW
    EXECUTE FUNCTION auth_audit_log_prevent_mutation();

CREATE INDEX IF NOT EXISTS idx_auth_sessions_revoked
    ON auth_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;
