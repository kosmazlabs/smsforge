BEGIN;
GRANT USAGE ON SCHEMA platform, auth TO owner_iam;
GRANT REFERENCES ON TABLE platform.tenants TO owner_iam;
GRANT REFERENCES ON TABLE auth.users TO owner_iam;

-- REFERENCES is required only while cross-owner FKs are defined and is revoked
-- at the end. Schema USAGE remains for qualified policy/function names.
SET LOCAL ROLE owner_iam;

CREATE TABLE iam.profiles (
    id uuid PRIMARY KEY,
    display_name_ciphertext jsonb,
    email_masked text,
    phone_masked text,
    locale text NOT NULL DEFAULT 'tr-TR',
    status text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT profiles_auth_user_fk FOREIGN KEY (id)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT profiles_display_ciphertext_object CHECK (
        display_name_ciphertext IS NULL OR jsonb_typeof(display_name_ciphertext) = 'object'
    ),
    CONSTRAINT profiles_locale_format CHECK (locale ~ '^[a-z]{2}(?:-[A-Z]{2})?$'),
    CONSTRAINT profiles_status CHECK (status IN ('active', 'suspended', 'disabled')),
    CONSTRAINT profiles_email_is_masked CHECK (email_masked IS NULL OR email_masked LIKE '%*%'),
    CONSTRAINT profiles_phone_is_masked CHECK (phone_masked IS NULL OR phone_masked LIKE '%*%')
);

CREATE TABLE iam.roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid,
    code text NOT NULL,
    name text NOT NULL,
    scope text NOT NULL,
    description text,
    is_system boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT roles_tenant_fk FOREIGN KEY (tenant_id)
        REFERENCES platform.tenants (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT roles_code_format CHECK (code ~ '^[a-z][a-z0-9_]{2,62}$'),
    CONSTRAINT roles_code_normalized CHECK (code = lower(code)),
    CONSTRAINT roles_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT roles_scope CHECK (scope IN ('tenant', 'platform')),
    CONSTRAINT roles_platform_is_global CHECK (scope <> 'platform' OR tenant_id IS NULL),
    CONSTRAINT roles_system_is_global CHECK (NOT is_system OR tenant_id IS NULL),
    CONSTRAINT roles_id_tenant_uidx UNIQUE (id, tenant_id),
    CONSTRAINT roles_status CHECK (status IN ('active', 'disabled'))
);

CREATE UNIQUE INDEX roles_global_code_uidx ON iam.roles (code) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX roles_tenant_code_uidx ON iam.roles (tenant_id, code) WHERE tenant_id IS NOT NULL;
CREATE INDEX roles_tenant_status_idx ON iam.roles (tenant_id, status, id);

CREATE TABLE iam.permissions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code text NOT NULL,
    name text NOT NULL,
    scope text NOT NULL,
    description text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT permissions_code_uidx UNIQUE (code),
    CONSTRAINT permissions_code_format CHECK (code ~ '^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$'),
    CONSTRAINT permissions_code_normalized CHECK (code = lower(code)),
    CONSTRAINT permissions_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT permissions_scope CHECK (scope IN ('tenant', 'platform'))
);

CREATE TABLE iam.role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT role_permissions_role_fk FOREIGN KEY (role_id)
        REFERENCES iam.roles (id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT role_permissions_permission_fk FOREIGN KEY (permission_id)
        REFERENCES iam.permissions (id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
CREATE INDEX role_permissions_permission_idx ON iam.role_permissions (permission_id, role_id);

CREATE TABLE iam.memberships (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    role_id uuid NOT NULL,
    role_tenant_id uuid,
    status text NOT NULL DEFAULT 'invited',
    valid_from timestamptz NOT NULL DEFAULT statement_timestamp(),
    valid_until timestamptz,
    invited_by uuid,
    modified_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT memberships_user_fk FOREIGN KEY (user_id)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT memberships_tenant_fk FOREIGN KEY (tenant_id)
        REFERENCES platform.tenants (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT memberships_role_fk FOREIGN KEY (role_id)
        REFERENCES iam.roles (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT memberships_custom_role_same_tenant_fk FOREIGN KEY (role_id, role_tenant_id)
        REFERENCES iam.roles (id, tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT memberships_custom_role_tenant_check CHECK (
        role_tenant_id IS NULL OR role_tenant_id = tenant_id
    ),
    CONSTRAINT memberships_invited_by_fk FOREIGN KEY (invited_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT memberships_modified_by_fk FOREIGN KEY (modified_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT memberships_user_tenant_role_uidx UNIQUE (user_id, tenant_id, role_id),
    CONSTRAINT memberships_status CHECK (status IN ('invited', 'active', 'suspended', 'expired', 'revoked')),
    CONSTRAINT memberships_valid_window CHECK (valid_until IS NULL OR valid_until > valid_from)
);
CREATE INDEX memberships_active_user_tenant_idx
    ON iam.memberships (user_id, tenant_id, role_id)
    WHERE status = 'active';
CREATE INDEX memberships_tenant_status_idx ON iam.memberships (tenant_id, status, user_id);
CREATE INDEX memberships_role_idx ON iam.memberships (role_id, tenant_id);

CREATE TABLE iam.service_accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    status text NOT NULL DEFAULT 'active',
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT service_accounts_tenant_fk FOREIGN KEY (tenant_id)
        REFERENCES platform.tenants (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT service_accounts_creator_fk FOREIGN KEY (created_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT service_accounts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT service_accounts_tenant_name_uidx UNIQUE (tenant_id, name),
    CONSTRAINT service_accounts_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT service_accounts_status CHECK (status IN ('active', 'suspended', 'revoked'))
);
CREATE INDEX service_accounts_status_idx ON iam.service_accounts (tenant_id, status, id);

CREATE TABLE iam.api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    service_account_id uuid NOT NULL,
    visible_prefix text NOT NULL,
    secret_hash bytea NOT NULL,
    hash_algorithm text NOT NULL DEFAULT 'hmac-sha256',
    hash_key_version integer NOT NULL,
    scopes text[] NOT NULL,
    ip_allowlist cidr[] NOT NULL DEFAULT ARRAY[]::cidr[],
    send_authorization_expires_at timestamptz,
    expires_at timestamptz,
    last_used_at timestamptz,
    last_used_ip inet,
    revoked_at timestamptz,
    revoked_by uuid,
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT api_keys_service_account_same_tenant_fk FOREIGN KEY (tenant_id, service_account_id)
        REFERENCES iam.service_accounts (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT api_keys_revoked_by_fk FOREIGN KEY (revoked_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT api_keys_created_by_fk FOREIGN KEY (created_by)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE SET NULL,
    CONSTRAINT api_keys_prefix_uidx UNIQUE (visible_prefix),
    CONSTRAINT api_keys_prefix_format CHECK (visible_prefix ~ '^[A-Za-z0-9_-]{8,32}$'),
    CONSTRAINT api_keys_hash_length CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT api_keys_hash_algorithm CHECK (hash_algorithm = 'hmac-sha256'),
    CONSTRAINT api_keys_hash_key_version CHECK (hash_key_version > 0),
    CONSTRAINT api_keys_scopes_nonempty CHECK (cardinality(scopes) > 0 AND array_position(scopes, NULL) IS NULL),
    CONSTRAINT api_keys_ip_allowlist_no_nulls CHECK (array_position(ip_allowlist, NULL) IS NULL),
    CONSTRAINT api_keys_expiry_after_creation CHECK (expires_at IS NULL OR expires_at > created_at),
    CONSTRAINT api_keys_send_auth_after_creation CHECK (
        send_authorization_expires_at IS NULL OR send_authorization_expires_at > created_at
    ),
    CONSTRAINT api_keys_revocation_after_creation CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE INDEX api_keys_active_service_idx
    ON iam.api_keys (tenant_id, service_account_id, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX api_keys_tenant_created_idx ON iam.api_keys (tenant_id, created_at DESC, id);

ALTER TABLE iam.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.roles FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.permissions FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.role_permissions FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.service_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.api_keys FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE iam.profiles IS 'Application profile keyed directly to auth.users; authorization never reads user metadata';
COMMENT ON COLUMN iam.roles.id IS 'Application should supply UUIDv7; gen_random_uuid() is an unordered fallback';
COMMENT ON TABLE iam.api_keys IS 'Only a keyed HMAC digest and visible prefix are stored; the API key plaintext is shown once and never persisted';
COMMENT ON COLUMN iam.api_keys.secret_hash IS 'HMAC-SHA256 digest produced by the application with a versioned Vault/KMS pepper; never a raw API key';
COMMENT ON COLUMN iam.api_keys.scopes IS 'Permission codes validated by a protected trigger and rechecked during authentication';

RESET ROLE;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_iam;
REVOKE REFERENCES ON TABLE auth.users FROM owner_iam;
COMMIT;
