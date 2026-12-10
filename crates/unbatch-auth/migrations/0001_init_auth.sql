-- unbatch-auth reference PostgreSQL schema (0001_init_auth.sql)
-- Country- and product-agnostic: optional product-specific attributes (e.g. tenant_id,
-- department, or regional identifiers such as iin/bin in KZ deployments) live inside
-- `attrs_json` JSONB with a GIN index rather than hardcoded columns.

CREATE TABLE IF NOT EXISTS auth_users (
    id                  TEXT PRIMARY KEY,
    username            TEXT NOT NULL,
    email               TEXT,
    display_name        TEXT,
    password_hash       TEXT,
    external_provider   TEXT,
    external_sub        TEXT,
    groups_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    roles_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    attrs_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    totp_secret_enc     TEXT,
    totp_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    totp_last_step      BIGINT,
    recovery_hashes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    disabled            BOOLEAN NOT NULL DEFAULT FALSE,
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    locked_until        BIGINT,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_username_lower
    ON auth_users (LOWER(username));

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_external_sub
    ON auth_users (external_provider, external_sub)
    WHERE external_provider IS NOT NULL AND external_sub IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_auth_users_attrs_gin
    ON auth_users USING GIN (attrs_json);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id                  TEXT PRIMARY KEY,
    token_hash          TEXT NOT NULL UNIQUE,
    user_id             TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    principal_json      JSONB NOT NULL,
    session_attrs_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    provider_name       TEXT,
    session_secret_enc  TEXT,
    ip_addr             TEXT,
    user_agent          TEXT,
    created_at          BIGINT NOT NULL,
    last_seen_at        BIGINT NOT NULL,
    idle_expires_at     BIGINT NOT NULL,
    absolute_expires_at BIGINT NOT NULL,
    revoked_at          BIGINT
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_idle_expires_at ON auth_sessions (idle_expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_abs_expires_at ON auth_sessions (absolute_expires_at);

CREATE TABLE IF NOT EXISTS auth_challenges (
    id                  TEXT PRIMARY KEY,
    kind                TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT '',
    attempts            INTEGER NOT NULL DEFAULT 0,
    payload_json        JSONB NOT NULL,
    expires_at          BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires_at ON auth_challenges (expires_at);

-- Append-only security audit log. In production deployments, grant ONLY INSERT and SELECT
-- on `auth_audit_log` to the application database role (never UPDATE or DELETE).
CREATE TABLE IF NOT EXISTS auth_audit_log (
    id                  BIGSERIAL PRIMARY KEY,
    ts_ms               BIGINT NOT NULL,
    event_type          TEXT NOT NULL,
    severity            SMALLINT NOT NULL,
    outcome             TEXT NOT NULL,
    actor_user_id       TEXT,
    actor_username      TEXT,
    actor_attrs_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    auth_method         TEXT,
    session_id          TEXT,
    ip_addr             TEXT,
    reason              TEXT,
    details_json        JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_auth_audit_log_ts ON auth_audit_log (ts_ms);
CREATE INDEX IF NOT EXISTS idx_auth_audit_log_actor ON auth_audit_log (actor_user_id, ts_ms);

-- Idempotent additive schema upgrades for pre-existing installations.
ALTER TABLE auth_users
    ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE auth_sessions
    ADD COLUMN IF NOT EXISTS provider_name TEXT,
    ADD COLUMN IF NOT EXISTS session_secret_enc TEXT;

-- Scoped personal / service API tokens (`feature = "api-tokens"`).
-- Stores ONLY `SHA-256(raw_token)` (`token_hash`), never plaintext secrets.
CREATE TABLE IF NOT EXISTS auth_api_tokens (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    token_prefix        TEXT NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE,
    scopes_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_used_at        BIGINT,
    expires_at          BIGINT,
    revoked_at          BIGINT,
    created_at          BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_api_tokens_user_id
    ON auth_api_tokens (user_id)
    WHERE revoked_at IS NULL;
