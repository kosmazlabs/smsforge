BEGIN;

-- Customer SMPP credentials are deliberately separate from browser/API keys.
-- Runtime roles never receive table access; bind, lease and delivery work is
-- available only through the fixed-search-path functions below.
GRANT USAGE ON SCHEMA extensions, platform, compliance, private TO owner_iam;
GRANT EXECUTE ON FUNCTION extensions.crypt(text, text), extensions.gen_salt(text, integer),
    extensions.gen_random_bytes(integer), extensions.digest(bytea, text) TO owner_iam;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(),
    private.current_tenant_id(), private.current_actor_id(),
    private.current_request_id() TO owner_iam;
GRANT REFERENCES ON TABLE platform.deployments, platform.tenants TO owner_iam;
GRANT REFERENCES ON TABLE compliance.sender_headers TO owner_iam;
GRANT SELECT (id, deployment_id, tenant_id, normalized_value, status)
    ON compliance.sender_headers TO owner_iam;

SET LOCAL ROLE owner_iam;

CREATE FUNCTION iam.smpp_classes_valid(input text[])
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = ''
AS $$
    SELECT input IS NOT NULL
       AND cardinality(input) BETWEEN 1 AND 3
       AND array_position(input, NULL) IS NULL
       AND input <@ ARRAY['commercial', 'transactional', 'otp']::text[]
       AND cardinality(input) = (
            SELECT count(DISTINCT current_class)::integer
              FROM pg_catalog.unnest(input) AS current_class
       )
$$;

CREATE TABLE iam.smpp_systems (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    service_account_id uuid NOT NULL,
    system_id text NOT NULL,
    password_hash text NOT NULL,
    brand_id uuid NOT NULL,
    ip_allowlist cidr[] NOT NULL,
    allowed_classes text[] NOT NULL,
    max_tps integer NOT NULL,
    max_binds integer NOT NULL,
    window_size integer NOT NULL,
    status text NOT NULL DEFAULT 'active',
    expires_at timestamptz,
    password_rotated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_used_at timestamptz,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT smpp_systems_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_systems_service_account_same_tenant_fk FOREIGN KEY (tenant_id, service_account_id)
        REFERENCES iam.service_accounts (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_systems_deployment_tenant_id_uidx UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT smpp_systems_deployment_system_uidx UNIQUE (deployment_id, system_id),
    CONSTRAINT smpp_systems_system_id CHECK (
        system_id = lower(system_id)
        AND system_id ~ '^[a-z0-9][a-z0-9._-]{2,15}$'
    ),
    CONSTRAINT smpp_systems_password_hash CHECK (
        octet_length(password_hash) = 60
        AND password_hash ~ '^[$]2[aby][$]1[012][$][./A-Za-z0-9]{53}$'
    ),
    CONSTRAINT smpp_systems_allowlist CHECK (
        cardinality(ip_allowlist) BETWEEN 1 AND 32
        AND array_position(ip_allowlist, NULL) IS NULL
        AND NOT ('0.0.0.0/0'::cidr = ANY(ip_allowlist))
        AND NOT ('::/0'::cidr = ANY(ip_allowlist))
    ),
    CONSTRAINT smpp_systems_classes CHECK (iam.smpp_classes_valid(allowed_classes)),
    CONSTRAINT smpp_systems_limits CHECK (
        max_tps BETWEEN 1 AND 100000
        AND max_binds BETWEEN 1 AND 100
        AND max_tps >= max_binds
        AND window_size BETWEEN 1 AND 1000
    ),
    CONSTRAINT smpp_systems_status CHECK (status IN ('active', 'suspended', 'revoked')),
    CONSTRAINT smpp_systems_expiry CHECK (expires_at IS NULL OR expires_at > created_at),
    CONSTRAINT smpp_systems_times CHECK (
        password_rotated_at >= created_at
        AND (last_used_at IS NULL OR last_used_at >= created_at)
        AND updated_at >= created_at
    )
);
CREATE INDEX smpp_systems_active_tenant_idx
    ON iam.smpp_systems (deployment_id, tenant_id, status, expires_at, id);

CREATE TABLE iam.smpp_system_headers (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    smpp_system_id uuid NOT NULL,
    sender_header_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, smpp_system_id, sender_header_id),
    CONSTRAINT smpp_system_headers_system_fk FOREIGN KEY (deployment_id, tenant_id, smpp_system_id)
        REFERENCES iam.smpp_systems (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT smpp_system_headers_header_fk FOREIGN KEY (tenant_id, sender_header_id)
        REFERENCES compliance.sender_headers (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
CREATE INDEX smpp_system_headers_header_idx
    ON iam.smpp_system_headers (tenant_id, sender_header_id, smpp_system_id);

CREATE TABLE iam.smpp_bind_leases (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    smpp_system_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    bind_mode text NOT NULL,
    remote_ip inet NOT NULL,
    leased_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, connection_id),
    CONSTRAINT smpp_bind_leases_system_fk FOREIGN KEY (deployment_id, tenant_id, smpp_system_id)
        REFERENCES iam.smpp_systems (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT smpp_bind_leases_tenant_connection_uidx UNIQUE (tenant_id, connection_id),
    CONSTRAINT smpp_bind_leases_mode CHECK (bind_mode IN ('transmitter', 'transceiver')),
    CONSTRAINT smpp_bind_leases_remote_ip CHECK (family(remote_ip) IN (4, 6)),
    CONSTRAINT smpp_bind_leases_window CHECK (
        leased_until > created_at
        AND updated_at >= created_at
    )
);
CREATE INDEX smpp_bind_leases_active_system_idx
    ON iam.smpp_bind_leases (deployment_id, smpp_system_id, leased_until, connection_id);

CREATE TABLE iam.smpp_auth_failures (
    deployment_id uuid NOT NULL,
    system_id_digest bytea NOT NULL,
    remote_ip inet NOT NULL,
    failure_count integer NOT NULL,
    window_started_at timestamptz NOT NULL,
    locked_until timestamptz,
    last_failed_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, system_id_digest, remote_ip),
    CONSTRAINT smpp_auth_failures_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT smpp_auth_failures_digest CHECK (octet_length(system_id_digest) = 32),
    CONSTRAINT smpp_auth_failures_remote_ip CHECK (family(remote_ip) IN (4, 6)),
    CONSTRAINT smpp_auth_failures_count CHECK (failure_count BETWEEN 1 AND 1000000),
    CONSTRAINT smpp_auth_failures_times CHECK (
        last_failed_at >= window_started_at
        AND (locked_until IS NULL OR locked_until > window_started_at)
    )
);
CREATE INDEX smpp_auth_failures_cleanup_idx
    ON iam.smpp_auth_failures (deployment_id, last_failed_at);

CREATE TABLE iam.smpp_auth_sentinels (
    deployment_id uuid PRIMARY KEY,
    password_hash text NOT NULL,
    rotated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT smpp_auth_sentinels_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT smpp_auth_sentinels_hash CHECK (
        octet_length(password_hash) = 60
        AND password_hash ~ '^[$]2[aby][$]1[012][$][./A-Za-z0-9]{53}$'
    )
);

ALTER TABLE iam.smpp_systems ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_systems FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_system_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_system_headers FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_bind_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_bind_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_auth_failures ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_auth_failures FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_auth_sentinels ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.smpp_auth_sentinels FORCE ROW LEVEL SECURITY;

CREATE POLICY smpp_systems_owner_deployment ON iam.smpp_systems FOR ALL TO owner_iam
USING (deployment_id = private.current_deployment_id())
WITH CHECK (deployment_id = private.current_deployment_id());
CREATE POLICY smpp_system_headers_owner_deployment ON iam.smpp_system_headers FOR ALL TO owner_iam
USING (deployment_id = private.current_deployment_id())
WITH CHECK (deployment_id = private.current_deployment_id());
CREATE POLICY smpp_bind_leases_owner_deployment ON iam.smpp_bind_leases FOR ALL TO owner_iam
USING (deployment_id = private.current_deployment_id())
WITH CHECK (deployment_id = private.current_deployment_id());
CREATE POLICY smpp_auth_failures_owner_deployment ON iam.smpp_auth_failures FOR ALL TO owner_iam
USING (deployment_id = private.current_deployment_id())
WITH CHECK (deployment_id = private.current_deployment_id());
CREATE POLICY smpp_auth_sentinels_owner_deployment ON iam.smpp_auth_sentinels FOR ALL TO owner_iam
USING (deployment_id = private.current_deployment_id())
WITH CHECK (deployment_id = private.current_deployment_id());

CREATE FUNCTION iam.reject_smpp_system_identity_mutation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.service_account_id IS DISTINCT FROM OLD.service_account_id
       OR NEW.system_id IS DISTINCT FROM OLD.system_id
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'SMPP credential identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER smpp_systems_reject_identity_mutation
BEFORE UPDATE ON iam.smpp_systems
FOR EACH ROW EXECUTE FUNCTION iam.reject_smpp_system_identity_mutation();

COMMENT ON TABLE iam.smpp_systems IS 'Tenant SMPP principals; only adaptive bcrypt hashes are stored, never bind passwords';
COMMENT ON COLUMN iam.smpp_systems.password_hash IS 'PostgreSQL pgcrypto bcrypt hash (cost 10-12); plaintext is never persisted or returned';
COMMENT ON TABLE iam.smpp_auth_failures IS 'Enumeration-resistant rate evidence keyed by SHA-256 system-id digest and source IP';
COMMENT ON TABLE iam.smpp_bind_leases IS 'Short-lived authoritative bind leases enforcing deployment, tenant and global max-bind limits';

-- Existing, reviewed BYPASSRLS authz definer performs only the exact active
-- principal and management checks needed by owner_iam. No new BYPASS role is
-- created and no runtime role can call these helpers.
CREATE FUNCTION iam.smpp_principal_active(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_principal_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM platform.tenants AS tenant
          JOIN iam.service_accounts AS account
            ON account.tenant_id = tenant.id
           AND account.id = p_principal_id
           AND account.status = 'active'
         WHERE tenant.deployment_id = p_deployment_id
           AND tenant.id = p_tenant_id
           AND tenant.status = 'active'
    )
$$;

CREATE FUNCTION iam.smpp_actor_can_manage(
    p_deployment_id uuid,
    p_tenant_id uuid,
    p_actor_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM platform.tenants AS tenant
          JOIN iam.memberships AS membership
            ON membership.tenant_id = tenant.id
           AND membership.user_id = p_actor_id
           AND membership.status = 'active'
           AND membership.valid_from <= statement_timestamp()
           AND (membership.valid_until IS NULL OR membership.valid_until > statement_timestamp())
          JOIN iam.profiles AS profile
            ON profile.id = membership.user_id
           AND profile.status = 'active'
          JOIN iam.roles AS role
            ON role.id = membership.role_id
           AND role.status = 'active'
           AND role.scope = 'tenant'
           AND (role.tenant_id IS NULL OR role.tenant_id = tenant.id)
          JOIN iam.role_permissions AS role_permission ON role_permission.role_id = role.id
          JOIN iam.permissions AS permission
            ON permission.id = role_permission.permission_id
           AND permission.code = 'iam.service_account.manage'
         WHERE tenant.deployment_id = p_deployment_id
           AND tenant.id = p_tenant_id
           AND tenant.status = 'active'
    )
$$;

RESET ROLE;
ALTER FUNCTION iam.smpp_principal_active(uuid, uuid, uuid) OWNER TO app_authz_definer;
ALTER FUNCTION iam.smpp_actor_can_manage(uuid, uuid, uuid) OWNER TO app_authz_definer;
REVOKE ALL ON FUNCTION iam.smpp_principal_active(uuid, uuid, uuid),
    iam.smpp_actor_can_manage(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.smpp_principal_active(uuid, uuid, uuid),
    iam.smpp_actor_can_manage(uuid, uuid, uuid) TO owner_iam;

-- owner_iam is NOLOGIN. This policy permits only its context-bound definer
-- functions to verify an approved header; browser and service roles gain no
-- additional compliance-table privileges.
SET LOCAL ROLE owner_compliance;
CREATE POLICY sender_headers_smpp_owner_select ON compliance.sender_headers
FOR SELECT TO owner_iam, owner_messaging
USING (
    deployment_id = private.current_deployment_id()
    AND tenant_id = private.current_tenant_id()
);
RESET ROLE;
GRANT USAGE ON SCHEMA compliance TO owner_messaging;
GRANT SELECT (id, deployment_id, tenant_id, normalized_value, status)
    ON compliance.sender_headers TO owner_messaging;

SET LOCAL ROLE owner_iam;

CREATE FUNCTION iam.control_smpp_system_create(
    p_tenant_id uuid,
    p_id uuid,
    p_service_account_id uuid,
    p_system_id text,
    p_password bytea,
    p_brand_id uuid,
    p_ip_allowlist cidr[],
    p_allowed_classes text[],
    p_max_tps integer,
    p_max_binds integer,
    p_window_size integer,
    p_expires_at timestamptz,
    p_sender_header_ids uuid[]
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    password_text text;
    header_count integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM context_tenant
       OR NOT iam.smpp_actor_can_manage(context_deployment, p_tenant_id, context_actor)
       OR p_system_id IS NULL OR p_system_id <> lower(p_system_id)
       OR p_system_id !~ '^[a-z0-9][a-z0-9._-]{2,15}$'
       OR p_password IS NULL OR octet_length(p_password) NOT BETWEEN 12 AND 72
       OR position(pg_catalog.decode('00', 'hex') IN p_password) <> 0
       OR p_sender_header_ids IS NULL OR cardinality(p_sender_header_ids) NOT BETWEEN 1 AND 32
       OR array_position(p_sender_header_ids, NULL) IS NOT NULL THEN
        RETURN false;
    END IF;
    BEGIN
        password_text := pg_catalog.convert_from(p_password, 'UTF8');
    EXCEPTION WHEN character_not_in_repertoire THEN
        RETURN false;
    END;
    IF password_text ~ '[[:cntrl:]]' THEN
        RETURN false;
    END IF;
    SELECT count(DISTINCT header.id)::integer
      INTO header_count
      FROM compliance.sender_headers AS header
     WHERE header.deployment_id = context_deployment
       AND header.tenant_id = p_tenant_id
       AND header.status = 'approved'
       AND header.id = ANY(p_sender_header_ids);
    IF header_count IS DISTINCT FROM cardinality(p_sender_header_ids)
       OR NOT iam.smpp_principal_active(context_deployment, p_tenant_id, p_service_account_id) THEN
        RETURN false;
    END IF;
    INSERT INTO iam.smpp_systems (
        deployment_id, tenant_id, id, service_account_id, system_id,
        password_hash, brand_id, ip_allowlist, allowed_classes,
        max_tps, max_binds, window_size, expires_at, created_by
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_service_account_id, p_system_id,
        extensions.crypt(password_text, extensions.gen_salt('bf', 12)),
        p_brand_id, p_ip_allowlist, p_allowed_classes,
        p_max_tps, p_max_binds, p_window_size, p_expires_at, context_actor
    );
    INSERT INTO iam.smpp_system_headers (
        deployment_id, tenant_id, smpp_system_id, sender_header_id
    )
    SELECT context_deployment, p_tenant_id, p_id, header_id
      FROM pg_catalog.unnest(p_sender_header_ids) AS header_id;
    password_text := NULL;
    RETURN true;
EXCEPTION WHEN unique_violation OR check_violation OR foreign_key_violation THEN
    password_text := NULL;
    RETURN false;
END;
$$;

CREATE FUNCTION iam.control_smpp_rotate_password(
    p_tenant_id uuid,
    p_id uuid,
    p_password bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    password_text text;
    changed integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM context_tenant
       OR NOT iam.smpp_actor_can_manage(context_deployment, p_tenant_id, context_actor)
       OR p_password IS NULL OR octet_length(p_password) NOT BETWEEN 12 AND 72
       OR position(pg_catalog.decode('00', 'hex') IN p_password) <> 0 THEN
        RETURN false;
    END IF;
    BEGIN
        password_text := pg_catalog.convert_from(p_password, 'UTF8');
    EXCEPTION WHEN character_not_in_repertoire THEN
        RETURN false;
    END;
    IF password_text ~ '[[:cntrl:]]' THEN
        RETURN false;
    END IF;
    UPDATE iam.smpp_systems
       SET password_hash = extensions.crypt(password_text, extensions.gen_salt('bf', 12)),
           password_rotated_at = statement_timestamp(),
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id
       AND id = p_id
       AND status <> 'revoked';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed = 1 THEN
        DELETE FROM iam.smpp_bind_leases
         WHERE deployment_id = context_deployment
           AND tenant_id = p_tenant_id
           AND smpp_system_id = p_id;
    END IF;
    password_text := NULL;
    RETURN changed = 1;
END;
$$;

CREATE FUNCTION iam.smpp_bind(
    p_system_id text,
    p_password bytea,
    p_remote_ip inet,
    p_connection_id uuid,
    p_bind_mode text
)
RETURNS TABLE (
    authenticated boolean,
    tenant_id uuid,
    principal_id uuid,
    credential_id uuid,
    brand_id uuid,
    bind_mode text,
    max_tps integer,
    window_size integer,
    allowed_classes text[],
    lease_until timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    normalized_remote_ip inet := COALESCE(p_remote_ip, '0.0.0.0'::inet);
    system_record iam.smpp_systems%ROWTYPE;
    sentinel_hash text;
    candidate_hash text;
    password_text text;
    supplied_matches boolean := false;
    system_digest bytea;
    failure_record iam.smpp_auth_failures%ROWTYPE;
    now_at timestamptz := statement_timestamp();
    active_bind_count integer;
    new_lease_until timestamptz := statement_timestamp() + interval '90 seconds';
    failure_count_next integer;
BEGIN
    SELECT system.* INTO system_record
      FROM iam.smpp_systems AS system
     WHERE system.deployment_id = context_deployment
       AND system.system_id = lower(p_system_id)
     FOR UPDATE;
    SELECT sentinel.password_hash INTO sentinel_hash
      FROM iam.smpp_auth_sentinels AS sentinel
     WHERE sentinel.deployment_id = context_deployment;
    IF sentinel_hash IS NULL THEN
        INSERT INTO iam.smpp_auth_sentinels (deployment_id, password_hash)
        VALUES (
            context_deployment,
            extensions.crypt(
                pg_catalog.encode(extensions.gen_random_bytes(32), 'hex'),
                extensions.gen_salt('bf', 12)
            )
        )
        ON CONFLICT (deployment_id) DO NOTHING;
        SELECT sentinel.password_hash INTO sentinel_hash
          FROM iam.smpp_auth_sentinels AS sentinel
         WHERE sentinel.deployment_id = context_deployment;
    END IF;
    candidate_hash := COALESCE(system_record.password_hash, sentinel_hash);
    BEGIN
        IF p_password IS NOT NULL AND octet_length(p_password) BETWEEN 8 AND 72
           AND position(pg_catalog.decode('00', 'hex') IN p_password) = 0 THEN
            password_text := pg_catalog.convert_from(p_password, 'UTF8');
            supplied_matches := extensions.crypt(password_text, candidate_hash) = candidate_hash;
        ELSE
            supplied_matches := extensions.crypt('', candidate_hash) = candidate_hash;
        END IF;
    EXCEPTION WHEN OTHERS THEN
        supplied_matches := false;
    END;
    password_text := NULL;
    system_digest := extensions.digest(
        pg_catalog.convert_to(lower(COALESCE(p_system_id, '')), 'UTF8'), 'sha256'
    );
    SELECT failure.* INTO failure_record
      FROM iam.smpp_auth_failures AS failure
     WHERE failure.deployment_id = context_deployment
       AND failure.system_id_digest = system_digest
       AND failure.remote_ip = normalized_remote_ip
     FOR UPDATE;

    IF NOT supplied_matches
       OR system_record.id IS NULL
       OR p_system_id IS NULL OR p_system_id <> lower(p_system_id)
       OR p_system_id !~ '^[a-z0-9][a-z0-9._-]{2,15}$'
       OR p_bind_mode NOT IN ('transmitter', 'transceiver')
       OR p_remote_ip IS NULL
       OR p_connection_id IS DISTINCT FROM private.current_request_id()
       OR system_record.status <> 'active'
       OR (system_record.expires_at IS NOT NULL AND system_record.expires_at <= now_at)
       OR NOT (normalized_remote_ip <<= ANY(system_record.ip_allowlist))
       OR NOT iam.smpp_principal_active(
            context_deployment, system_record.tenant_id, system_record.service_account_id
       )
       OR (failure_record.locked_until IS NOT NULL AND failure_record.locked_until > now_at) THEN
        IF failure_record.deployment_id IS NULL THEN
            INSERT INTO iam.smpp_auth_failures (
                deployment_id, system_id_digest, remote_ip, failure_count,
                window_started_at, locked_until, last_failed_at
            ) VALUES (
                context_deployment, system_digest, normalized_remote_ip, 1,
                now_at, NULL, now_at
            )
            ON CONFLICT (deployment_id, system_id_digest, remote_ip) DO UPDATE
            SET failure_count = iam.smpp_auth_failures.failure_count + 1,
                last_failed_at = EXCLUDED.last_failed_at;
        ELSE
            failure_count_next := CASE
                WHEN failure_record.window_started_at < now_at - interval '15 minutes' THEN 1
                ELSE failure_record.failure_count + 1
            END;
            UPDATE iam.smpp_auth_failures
               SET failure_count = failure_count_next,
                   window_started_at = CASE
                       WHEN failure_record.window_started_at < now_at - interval '15 minutes' THEN now_at
                       ELSE failure_record.window_started_at
                   END,
                   locked_until = CASE
                       WHEN failure_count_next >= 5 THEN now_at + interval '15 minutes'
                       ELSE failure_record.locked_until
                   END,
                   last_failed_at = now_at
             WHERE deployment_id = context_deployment
               AND system_id_digest = system_digest
               AND remote_ip = normalized_remote_ip;
        END IF;
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::text, NULL::integer, NULL::integer, NULL::text[], NULL::timestamptz;
        RETURN;
    END IF;

    DELETE FROM iam.smpp_bind_leases AS lease
     WHERE lease.deployment_id = context_deployment
       AND lease.smpp_system_id = system_record.id
       AND lease.leased_until <= now_at;
    SELECT count(*)::integer INTO active_bind_count
      FROM iam.smpp_bind_leases AS lease
     WHERE lease.deployment_id = context_deployment
       AND lease.smpp_system_id = system_record.id
       AND lease.leased_until > now_at;
    IF active_bind_count >= system_record.max_binds THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::text, NULL::integer, NULL::integer, NULL::text[], NULL::timestamptz;
        RETURN;
    END IF;
    INSERT INTO iam.smpp_bind_leases (
        deployment_id, tenant_id, smpp_system_id, connection_id,
        bind_mode, remote_ip, leased_until
    ) VALUES (
        context_deployment, system_record.tenant_id, system_record.id, p_connection_id,
        p_bind_mode, p_remote_ip, new_lease_until
    );
    DELETE FROM iam.smpp_auth_failures
     WHERE deployment_id = context_deployment
       AND system_id_digest = system_digest
       AND remote_ip = p_remote_ip;
    UPDATE iam.smpp_systems AS system
       SET last_used_at = now_at, updated_at = now_at
     WHERE system.deployment_id = context_deployment
       AND system.tenant_id = system_record.tenant_id
       AND system.id = system_record.id;
    RETURN QUERY SELECT true, system_record.tenant_id, system_record.service_account_id,
        system_record.id, system_record.brand_id, p_bind_mode,
        (system_record.max_tps / system_record.max_binds)::integer,
        system_record.window_size, system_record.allowed_classes, new_lease_until;
END;
$$;

CREATE FUNCTION iam.smpp_bind_is_live(
    p_tenant_id uuid,
    p_principal_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_require_transceiver boolean
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT p_tenant_id = private.current_tenant_id()
       AND p_principal_id = private.current_actor_id()
       AND EXISTS (
            SELECT 1
              FROM iam.smpp_bind_leases AS lease
              JOIN iam.smpp_systems AS system
                ON system.deployment_id = lease.deployment_id
               AND system.tenant_id = lease.tenant_id
               AND system.id = lease.smpp_system_id
             WHERE lease.deployment_id = private.current_deployment_id()
               AND lease.tenant_id = p_tenant_id
               AND lease.connection_id = p_connection_id
               AND lease.smpp_system_id = p_credential_id
               AND lease.leased_until > statement_timestamp()
               AND (NOT p_require_transceiver OR lease.bind_mode = 'transceiver')
               AND system.service_account_id = p_principal_id
               AND system.status = 'active'
               AND (system.expires_at IS NULL OR system.expires_at > statement_timestamp())
               AND iam.smpp_principal_active(
                    system.deployment_id, system.tenant_id, system.service_account_id
               )
       )
$$;

CREATE FUNCTION iam.smpp_renew_bind(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    changed integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id() THEN
        RETURN false;
    END IF;
    UPDATE iam.smpp_bind_leases AS lease
       SET leased_until = statement_timestamp() + interval '90 seconds',
           updated_at = statement_timestamp()
      FROM iam.smpp_systems AS system
     WHERE lease.deployment_id = private.current_deployment_id()
       AND lease.tenant_id = p_tenant_id
       AND lease.smpp_system_id = p_credential_id
       AND lease.connection_id = p_connection_id
       AND lease.leased_until > statement_timestamp() - interval '5 seconds'
       AND system.deployment_id = lease.deployment_id
       AND system.tenant_id = lease.tenant_id
       AND system.id = lease.smpp_system_id
       AND system.service_account_id = private.current_actor_id()
       AND system.status = 'active'
       AND (system.expires_at IS NULL OR system.expires_at > statement_timestamp())
       AND iam.smpp_principal_active(
            system.deployment_id, system.tenant_id, system.service_account_id
       );
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$$;

CREATE FUNCTION iam.smpp_close_bind(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    changed integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id() THEN
        RETURN false;
    END IF;
    DELETE FROM iam.smpp_bind_leases AS lease
     USING iam.smpp_systems AS system
     WHERE lease.deployment_id = private.current_deployment_id()
       AND lease.tenant_id = p_tenant_id
       AND lease.smpp_system_id = p_credential_id
       AND lease.connection_id = p_connection_id
       AND system.deployment_id = lease.deployment_id
       AND system.tenant_id = lease.tenant_id
       AND system.id = lease.smpp_system_id
       AND system.service_account_id = private.current_actor_id();
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$$;

CREATE FUNCTION iam.smpp_authorize_submit(
    p_tenant_id uuid,
    p_principal_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_source_address text,
    p_message_class text
)
RETURNS TABLE (authorized boolean, header_id uuid, brand_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    result_header_id uuid;
    result_brand_id uuid;
BEGIN
    SELECT header.id, system.brand_id
      INTO result_header_id, result_brand_id
      FROM iam.smpp_systems AS system
      JOIN iam.smpp_system_headers AS mapping
        ON mapping.deployment_id = system.deployment_id
       AND mapping.tenant_id = system.tenant_id
       AND mapping.smpp_system_id = system.id
      JOIN compliance.sender_headers AS header
        ON header.deployment_id = mapping.deployment_id
       AND header.tenant_id = mapping.tenant_id
       AND header.id = mapping.sender_header_id
       AND header.status = 'approved'
     WHERE system.deployment_id = private.current_deployment_id()
       AND system.tenant_id = p_tenant_id
       AND system.id = p_credential_id
       AND system.service_account_id = p_principal_id
       AND header.normalized_value = p_source_address
       AND p_message_class = ANY(system.allowed_classes)
       AND iam.smpp_bind_is_live(
            p_tenant_id, p_principal_id, p_credential_id, p_connection_id, false
       );
    IF result_header_id IS NULL THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid;
    ELSE
        RETURN QUERY SELECT true, result_header_id, result_brand_id;
    END IF;
END;
$$;

RESET ROLE;

-- Delivery receipts remain in the messaging owner boundary. The SMPP adapter
-- stores only platform identifiers/header metadata; destination MSISDN and body
-- plaintext never enter these tables or delivery receipt PDUs.
GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.smpp_submissions (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    message_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    source_address text NOT NULL,
    registered_delivery boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, message_id),
    CONSTRAINT smpp_submissions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_submissions_message_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_submissions_deployment_tenant_message_uidx UNIQUE (deployment_id, tenant_id, message_id),
    CONSTRAINT smpp_submissions_source CHECK (source_address ~ '^[A-Z0-9]{3,11}$')
);
CREATE INDEX smpp_submissions_delivery_idx
    ON messaging.smpp_submissions (deployment_id, tenant_id, credential_id, registered_delivery, message_id);

CREATE TABLE messaging.smpp_delivery_state (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    message_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    connection_id uuid,
    sequence_number integer,
    attempt_count integer NOT NULL DEFAULT 0,
    leased_until timestamptz,
    retry_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, event_id),
    CONSTRAINT smpp_delivery_state_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_delivery_state_receipt_fk FOREIGN KEY (deployment_id, event_id)
        REFERENCES messaging.delivery_receipts (deployment_id, event_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_delivery_state_submission_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.smpp_submissions (deployment_id, tenant_id, message_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT smpp_delivery_state_tenant_event_uidx UNIQUE (tenant_id, event_id),
    CONSTRAINT smpp_delivery_state_status CHECK (state IN ('pending', 'in_flight', 'delivered', 'dead')),
    CONSTRAINT smpp_delivery_state_attempts CHECK (attempt_count BETWEEN 0 AND 20),
    CONSTRAINT smpp_delivery_state_sequence CHECK (sequence_number IS NULL OR sequence_number BETWEEN 1 AND 2147483647),
    CONSTRAINT smpp_delivery_state_shape CHECK (
        (state = 'pending' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NULL)
        OR (state = 'in_flight' AND connection_id IS NOT NULL AND sequence_number IS NOT NULL AND leased_until > updated_at AND delivered_at IS NULL)
        OR (state = 'delivered' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NOT NULL)
        OR (state = 'dead' AND connection_id IS NULL AND sequence_number IS NULL AND leased_until IS NULL AND delivered_at IS NULL)
    ),
    CONSTRAINT smpp_delivery_state_times CHECK (
        retry_at >= created_at - interval '1 second'
        AND updated_at >= created_at
        AND (delivered_at IS NULL OR delivered_at >= created_at)
    )
);
CREATE INDEX smpp_delivery_state_claim_idx
    ON messaging.smpp_delivery_state (deployment_id, tenant_id, credential_id, retry_at, event_id)
    WHERE state IN ('pending', 'in_flight');

ALTER TABLE messaging.smpp_submissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.smpp_submissions FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.smpp_delivery_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.smpp_delivery_state FORCE ROW LEVEL SECURITY;
CREATE POLICY smpp_submissions_owner_context ON messaging.smpp_submissions FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE POLICY smpp_delivery_state_owner_context ON messaging.smpp_delivery_state FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

COMMENT ON TABLE messaging.smpp_submissions IS 'Durable binding between an SMPP acceptance and its platform message identifier';
COMMENT ON TABLE messaging.smpp_delivery_state IS 'Lease/retry/dedup state for terminal SMPP delivery receipts; no destination plaintext';

CREATE FUNCTION messaging.smpp_record_submission(
    p_tenant_id uuid,
    p_principal_id uuid,
    p_credential_id uuid,
    p_message_id uuid,
    p_registered_delivery boolean
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    source_value text;
    inserted integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_principal_id IS DISTINCT FROM private.current_actor_id()
       OR NOT iam.smpp_bind_is_live(
            p_tenant_id, p_principal_id, p_credential_id,
            private.current_request_id(), false
       ) THEN
        RETURN false;
    END IF;
    SELECT header.normalized_value INTO source_value
      FROM messaging.messages AS message
      JOIN messaging.batches AS batch
        ON batch.deployment_id = message.deployment_id
       AND batch.tenant_id = message.tenant_id
       AND batch.id = message.batch_id
       AND batch.endpoint = '/smpp/submit_sm'
       AND batch.principal_id = p_principal_id
      JOIN compliance.sender_headers AS header
        ON header.deployment_id = message.deployment_id
       AND header.tenant_id = message.tenant_id
       AND header.id = message.sender_header_id
       AND header.status = 'approved'
     WHERE message.deployment_id = context_deployment
       AND message.tenant_id = p_tenant_id
       AND message.id = p_message_id;
    IF source_value IS NULL THEN
        RETURN false;
    END IF;
    INSERT INTO messaging.smpp_submissions (
        deployment_id, tenant_id, message_id, principal_id,
        credential_id, source_address, registered_delivery
    ) VALUES (
        context_deployment, p_tenant_id, p_message_id, p_principal_id,
        p_credential_id, source_value, p_registered_delivery
    ) ON CONFLICT (tenant_id, message_id) DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted = 1 THEN
        RETURN true;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM messaging.smpp_submissions AS submission
         WHERE submission.deployment_id = context_deployment
           AND submission.tenant_id = p_tenant_id
           AND submission.message_id = p_message_id
           AND submission.principal_id = p_principal_id
           AND submission.credential_id = p_credential_id
           AND submission.source_address = source_value
           AND submission.registered_delivery = p_registered_delivery
    );
END;
$$;

CREATE FUNCTION messaging.smpp_claim_delivery(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_sequence_number integer
)
RETURNS TABLE (
    found boolean,
    event_id uuid,
    message_id uuid,
    source_address text,
    canonical_status text,
    provider_occurred_at timestamptz,
    sequence_number integer,
    attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    principal_id uuid := private.current_actor_id();
    candidate record;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_sequence_number NOT BETWEEN 1 AND 2147483647
       OR NOT iam.smpp_bind_is_live(
            p_tenant_id, principal_id, p_credential_id, p_connection_id, true
       ) THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::text, NULL::text,
            NULL::timestamptz, NULL::integer, NULL::integer;
        RETURN;
    END IF;
    INSERT INTO messaging.smpp_delivery_state (
        deployment_id, tenant_id, event_id, message_id, credential_id
    )
    SELECT receipt.deployment_id, receipt.tenant_id, receipt.event_id,
           receipt.message_id, submission.credential_id
      FROM messaging.delivery_receipts AS receipt
      JOIN messaging.smpp_submissions AS submission
        ON submission.deployment_id = receipt.deployment_id
       AND submission.tenant_id = receipt.tenant_id
       AND submission.message_id = receipt.message_id
       AND submission.registered_delivery
       AND submission.credential_id = p_credential_id
     WHERE receipt.deployment_id = context_deployment
       AND receipt.tenant_id = p_tenant_id
       AND receipt.applied
       AND receipt.canonical_status IN (
            'DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER'
       )
    ON CONFLICT ON CONSTRAINT smpp_delivery_state_pkey DO NOTHING;

    UPDATE messaging.smpp_delivery_state AS delivery
       SET state = 'dead', connection_id = NULL, sequence_number = NULL,
           leased_until = NULL, updated_at = statement_timestamp()
     WHERE delivery.deployment_id = context_deployment
       AND delivery.tenant_id = p_tenant_id
       AND delivery.credential_id = p_credential_id
       AND delivery.state = 'in_flight'
       AND delivery.leased_until <= statement_timestamp()
       AND delivery.attempt_count >= 20;

    SELECT delivery.event_id, delivery.message_id, submission.source_address,
           receipt.canonical_status, receipt.provider_occurred_at,
           delivery.attempt_count
      INTO candidate
      FROM messaging.smpp_delivery_state AS delivery
      JOIN messaging.smpp_submissions AS submission
        ON submission.deployment_id = delivery.deployment_id
       AND submission.tenant_id = delivery.tenant_id
       AND submission.message_id = delivery.message_id
      JOIN messaging.delivery_receipts AS receipt
        ON receipt.deployment_id = delivery.deployment_id
       AND receipt.event_id = delivery.event_id
     WHERE delivery.deployment_id = context_deployment
       AND delivery.tenant_id = p_tenant_id
       AND delivery.credential_id = p_credential_id
       AND delivery.attempt_count < 20
       AND (
            (delivery.state = 'pending' AND delivery.retry_at <= statement_timestamp())
            OR (delivery.state = 'in_flight' AND delivery.leased_until <= statement_timestamp())
       )
     ORDER BY delivery.retry_at, delivery.event_id
     LIMIT 1
     FOR UPDATE OF delivery SKIP LOCKED;
    IF candidate.event_id IS NULL THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::uuid, NULL::text, NULL::text,
            NULL::timestamptz, NULL::integer, NULL::integer;
        RETURN;
    END IF;
    UPDATE messaging.smpp_delivery_state AS delivery
       SET state = 'in_flight', connection_id = p_connection_id,
           sequence_number = p_sequence_number,
           attempt_count = delivery.attempt_count + 1,
           leased_until = statement_timestamp() + interval '60 seconds',
           updated_at = statement_timestamp()
     WHERE delivery.deployment_id = context_deployment
       AND delivery.event_id = candidate.event_id;
    RETURN QUERY SELECT true, candidate.event_id, candidate.message_id,
        candidate.source_address, candidate.canonical_status,
        candidate.provider_occurred_at, p_sequence_number,
        candidate.attempt_count + 1;
END;
$$;

CREATE FUNCTION messaging.smpp_settle_delivery(
    p_tenant_id uuid,
    p_credential_id uuid,
    p_connection_id uuid,
    p_event_id uuid,
    p_sequence_number integer,
    p_acknowledged boolean
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    changed integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_sequence_number NOT BETWEEN 1 AND 2147483647
       OR NOT iam.smpp_bind_is_live(
            p_tenant_id, private.current_actor_id(), p_credential_id,
            p_connection_id, true
       ) THEN
        RETURN false;
    END IF;
    IF p_acknowledged THEN
        UPDATE messaging.smpp_delivery_state AS delivery
           SET state = 'delivered', connection_id = NULL, sequence_number = NULL,
               leased_until = NULL, delivered_at = statement_timestamp(),
               updated_at = statement_timestamp()
         WHERE delivery.deployment_id = context_deployment
           AND delivery.tenant_id = p_tenant_id
           AND delivery.event_id = p_event_id
           AND delivery.credential_id = p_credential_id
           AND delivery.state = 'in_flight'
           AND delivery.connection_id = p_connection_id
           AND delivery.sequence_number = p_sequence_number;
    ELSE
        UPDATE messaging.smpp_delivery_state AS delivery
           SET state = CASE WHEN delivery.attempt_count >= 20 THEN 'dead' ELSE 'pending' END,
               connection_id = NULL, sequence_number = NULL, leased_until = NULL,
               retry_at = statement_timestamp() + LEAST(
                    interval '1 hour',
                    interval '5 seconds' * pg_catalog.power(2::double precision, LEAST(delivery.attempt_count, 10))
               ),
               updated_at = statement_timestamp()
         WHERE delivery.deployment_id = context_deployment
           AND delivery.tenant_id = p_tenant_id
           AND delivery.event_id = p_event_id
           AND delivery.credential_id = p_credential_id
           AND delivery.state = 'in_flight'
           AND delivery.connection_id = p_connection_id
           AND delivery.sequence_number = p_sequence_number;
    END IF;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$$;

RESET ROLE;

-- The control RPCs cross FORCE-RLS ownership boundaries and therefore use the
-- existing constrained NOLOGIN definer. It receives only the columns and
-- helpers required by these two bounded operations.
GRANT USAGE ON SCHEMA extensions, compliance TO app_authz_definer;
GRANT EXECUTE ON FUNCTION extensions.crypt(text, text),
    extensions.gen_salt(text, integer), iam.smpp_classes_valid(text[])
    TO app_authz_definer;
GRANT SELECT (id, deployment_id, tenant_id, status)
    ON compliance.sender_headers TO app_authz_definer;
GRANT SELECT (deployment_id, tenant_id, id, status)
    ON iam.smpp_systems TO app_authz_definer;
GRANT INSERT (
    deployment_id, tenant_id, id, service_account_id, system_id,
    password_hash, brand_id, ip_allowlist, allowed_classes, max_tps,
    max_binds, window_size, expires_at, created_by
) ON iam.smpp_systems TO app_authz_definer;
GRANT UPDATE (password_hash, password_rotated_at, updated_at)
    ON iam.smpp_systems TO app_authz_definer;
GRANT INSERT (deployment_id, tenant_id, smpp_system_id, sender_header_id)
    ON iam.smpp_system_headers TO app_authz_definer;
GRANT SELECT (deployment_id, tenant_id, smpp_system_id)
    ON iam.smpp_bind_leases TO app_authz_definer;
GRANT DELETE ON iam.smpp_bind_leases TO app_authz_definer;

GRANT CREATE ON SCHEMA iam TO app_authz_definer;
ALTER FUNCTION iam.control_smpp_system_create(
    uuid, uuid, uuid, text, bytea, uuid, cidr[], text[],
    integer, integer, integer, timestamptz, uuid[]
) OWNER TO app_authz_definer;
ALTER FUNCTION iam.control_smpp_rotate_password(uuid, uuid, bytea)
    OWNER TO app_authz_definer;
REVOKE CREATE ON SCHEMA iam FROM app_authz_definer;

REVOKE REFERENCES ON TABLE platform.deployments, platform.tenants FROM owner_iam;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE REFERENCES ON TABLE compliance.sender_headers FROM owner_iam;

REVOKE ALL ON FUNCTION iam.smpp_classes_valid(text[]),
    iam.reject_smpp_system_identity_mutation(),
    iam.control_smpp_system_create(uuid, uuid, uuid, text, bytea, uuid, cidr[], text[], integer, integer, integer, timestamptz, uuid[]),
    iam.control_smpp_rotate_password(uuid, uuid, bytea),
    iam.smpp_bind(text, bytea, inet, uuid, text),
    iam.smpp_bind_is_live(uuid, uuid, uuid, uuid, boolean),
    iam.smpp_renew_bind(uuid, uuid, uuid),
    iam.smpp_close_bind(uuid, uuid, uuid),
    iam.smpp_authorize_submit(uuid, uuid, uuid, uuid, text, text),
    messaging.smpp_record_submission(uuid, uuid, uuid, uuid, boolean),
    messaging.smpp_claim_delivery(uuid, uuid, uuid, integer),
    messaging.smpp_settle_delivery(uuid, uuid, uuid, uuid, integer, boolean)
    FROM PUBLIC, anon, authenticated, service_role,
         svc_control_api, svc_ingest, svc_compliance, svc_billing,
         svc_routing, svc_dlr, svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION iam.smpp_classes_valid(text[]),
    iam.reject_smpp_system_identity_mutation() TO owner_iam;
GRANT EXECUTE ON FUNCTION iam.control_smpp_system_create(uuid, uuid, uuid, text, bytea, uuid, cidr[], text[], integer, integer, integer, timestamptz, uuid[]),
    iam.control_smpp_rotate_password(uuid, uuid, bytea)
    TO svc_control_api;
GRANT USAGE ON SCHEMA iam TO svc_ingest, owner_messaging;
GRANT EXECUTE ON FUNCTION iam.smpp_bind(text, bytea, inet, uuid, text),
    iam.smpp_renew_bind(uuid, uuid, uuid),
    iam.smpp_close_bind(uuid, uuid, uuid),
    iam.smpp_authorize_submit(uuid, uuid, uuid, uuid, text, text)
    TO svc_ingest;
GRANT EXECUTE ON FUNCTION iam.smpp_bind_is_live(uuid, uuid, uuid, uuid, boolean)
    TO owner_messaging;
GRANT EXECUTE ON FUNCTION messaging.smpp_record_submission(uuid, uuid, uuid, uuid, boolean),
    messaging.smpp_claim_delivery(uuid, uuid, uuid, integer),
    messaging.smpp_settle_delivery(uuid, uuid, uuid, uuid, integer, boolean)
    TO svc_ingest;

REVOKE ALL ON iam.smpp_systems, iam.smpp_system_headers,
    iam.smpp_bind_leases, iam.smpp_auth_failures, iam.smpp_auth_sentinels,
    messaging.smpp_submissions, messaging.smpp_delivery_state
    FROM PUBLIC, anon, authenticated, service_role,
         svc_control_api, svc_ingest, svc_compliance, svc_billing,
         svc_routing, svc_dlr, svc_archive, svc_audit_writer;

COMMIT;
