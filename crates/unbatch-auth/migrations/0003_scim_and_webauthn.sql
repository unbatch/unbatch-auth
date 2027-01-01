-- unbatch-auth PostgreSQL SCIM 2.0 groups & WebAuthn / Passkeys schema (0003_scim_and_webauthn.sql)
-- Country- and product-agnostic, 100% idempotent additive migration.

CREATE TABLE IF NOT EXISTS auth_scim_groups (
    id                  TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    external_id         TEXT,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_scim_groups_display_name_lower
    ON auth_scim_groups (LOWER(display_name));

CREATE INDEX IF NOT EXISTS idx_auth_scim_groups_external_id
    ON auth_scim_groups (external_id)
    WHERE external_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_auth_scim_groups_created_id
    ON auth_scim_groups (created_at ASC, id ASC);

CREATE TABLE IF NOT EXISTS auth_scim_group_members (
    group_id            TEXT NOT NULL REFERENCES auth_scim_groups(id) ON DELETE CASCADE,
    user_id             TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_auth_scim_group_members_user_id
    ON auth_scim_group_members (user_id);

-- WebAuthn / Passkey credentials (`feature = "webauthn"`).
-- `credential_id` is globally unique (PRIMARY KEY) across all users/tenants.
-- `sign_count` uses BIGINT with unsigned 32-bit range constraint to cover the full u32 space.
CREATE TABLE IF NOT EXISTS auth_webauthn_credentials (
    credential_id       TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    label               TEXT,
    cose_public_key     BYTEA NOT NULL,
    algorithm_cose_id   INTEGER NOT NULL,
    sign_count          BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0 AND sign_count <= 4294967295),
    backup_eligible     BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state        BOOLEAN NOT NULL DEFAULT FALSE,
    transports_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          BIGINT NOT NULL,
    last_used_at        BIGINT
);

CREATE INDEX IF NOT EXISTS idx_auth_webauthn_credentials_user_id
    ON auth_webauthn_credentials (user_id, created_at ASC, credential_id ASC);
