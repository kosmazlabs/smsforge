BEGIN;

-- F1b, approved completion plan / ADR 0007. Forward-only IAM scope, not a
-- renumbered media-parent 078. No e-sign evidence writer, credential plaintext,
-- runtime table grants, admin fixture, or synthetic production authority.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

GRANT CREATE ON SCHEMA iam TO owner_iam;
SET LOCAL ROLE owner_iam;
ALTER TABLE iam.api_keys ADD COLUMN authorized_by_esign_session_id uuid;
ALTER TABLE iam.api_keys ADD CONSTRAINT api_keys_esign_same_tenant_fk
    FOREIGN KEY (tenant_id, authorized_by_esign_session_id)
    REFERENCES iam.esign_sessions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT;
ALTER TABLE iam.api_keys ADD CONSTRAINT api_keys_esign_binding_shape CHECK (
    authorized_by_esign_session_id IS NULL OR (
        created_by IS NOT NULL AND send_authorization_expires_at IS NOT NULL
        AND expires_at IS NOT NULL AND 'message.send' = ANY(scopes)
        AND send_authorization_expires_at <= expires_at
    )
);
CREATE UNIQUE INDEX api_keys_one_key_per_esign_session_idx
    ON iam.api_keys (tenant_id, authorized_by_esign_session_id)
    WHERE authorized_by_esign_session_id IS NOT NULL;
COMMENT ON COLUMN iam.api_keys.authorized_by_esign_session_id IS
    'Exact verified API-key-send authorization; legacy unbound send keys remain stored but v2 authentication rejects them';

CREATE FUNCTION iam.reject_bound_api_key_authority_mutation_v2()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $$
BEGIN
    IF OLD.authorized_by_esign_session_id IS NOT NULL AND
       ROW(NEW.id, NEW.tenant_id, NEW.service_account_id, NEW.visible_prefix,
           NEW.secret_hash, NEW.hash_algorithm, NEW.hash_key_version, NEW.scopes,
           NEW.ip_allowlist, NEW.send_authorization_expires_at, NEW.expires_at,
           NEW.created_by, NEW.created_at, NEW.authorized_by_esign_session_id)
       IS DISTINCT FROM
       ROW(OLD.id, OLD.tenant_id, OLD.service_account_id, OLD.visible_prefix,
           OLD.secret_hash, OLD.hash_algorithm, OLD.hash_key_version, OLD.scopes,
           OLD.ip_allowlist, OLD.send_authorization_expires_at, OLD.expires_at,
           OLD.created_by, OLD.created_at, OLD.authorized_by_esign_session_id) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'bound API key authority is immutable; revoke and issue a new key';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION iam.reject_bound_api_key_authority_mutation_v2() FROM PUBLIC;
CREATE TRIGGER api_keys_bound_authority_immutable
BEFORE UPDATE ON iam.api_keys FOR EACH ROW
EXECUTE FUNCTION iam.reject_bound_api_key_authority_mutation_v2();
RESET ROLE;
REVOKE CREATE ON SCHEMA iam FROM owner_iam;

-- Only the existing NOLOGIN definer can inspect the stored verification.
-- No write access to e-sign evidence is introduced by this migration.
GRANT SELECT (authorized_by_esign_session_id, created_by)
    ON iam.api_keys TO app_authz_definer;
GRANT INSERT (authorized_by_esign_session_id) ON iam.api_keys TO app_authz_definer;
GRANT UPDATE (last_used_ip) ON iam.api_keys TO app_authz_definer;
GRANT SELECT (id, deployment_id, tenant_id, user_id, purpose, payload_scope_hash,
              ocsp_status, verified_at, expires_at, revoked_at)
    ON iam.esign_sessions TO app_authz_definer;
GRANT CREATE ON SCHEMA private, iam TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

-- Closed, non-secret challenge bytes; see docs/contracts/api-key-send-scope-v1.md.
-- Inputs are validated by the caller. UUID/enum/CIDR/decimal fields cannot
-- contain the newline/comma delimiters. Scope and CIDR ordering is bytewise.
CREATE FUNCTION private.api_key_send_scope_hash_v1(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_key_id uuid,
    p_service_account_id uuid, p_scopes text[], p_cidrs cidr[],
    p_send_expires_at timestamptz, p_key_expires_at timestamptz
)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path = '' AS $$
    SELECT sha256(convert_to(concat_ws(E'\n', 'sms-platform/api-key-send/v1',
        p_deployment_id::text, p_tenant_id::text, p_actor_id::text,
        p_key_id::text, p_service_account_id::text,
        (SELECT string_agg(s, ',' ORDER BY s COLLATE "C") FROM unnest(p_scopes) s),
        (SELECT string_agg(c::text, ',' ORDER BY c::text COLLATE "C") FROM unnest(p_cidrs) c),
        ((extract(epoch FROM p_send_expires_at) * 1000000)::bigint)::text,
        ((extract(epoch FROM p_key_expires_at) * 1000000)::bigint)::text), 'UTF8'))
$$;
REVOKE ALL ON FUNCTION private.api_key_send_scope_hash_v1(uuid,uuid,uuid,uuid,uuid,text[],cidr[],timestamptz,timestamptz)
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

CREATE FUNCTION iam.control_api_key_create_v2(
    p_id uuid, p_tenant_id uuid, p_service_account_id uuid, p_visible_prefix text,
    p_secret_hash bytea, p_hash_key_version integer, p_scopes text[],
    p_ip_allowlist text[], p_esign_session_id uuid,
    p_send_authorization_expires_at timestamptz, p_expires_at timestamptz,
    p_created_at timestamptz
)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    actor uuid := private.current_actor_id();
    cidrs cidr[];
    needs_send boolean;
BEGIN
    IF deployment IS NULL OR actor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid auth runtime context';
    END IF;
    IF (p_id IS NOT NULL AND p_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND p_tenant_id IS NOT NULL AND p_service_account_id IS NOT NULL
        AND p_visible_prefix ~ '^[A-Za-z0-9_-]{8,32}$'
        AND octet_length(p_secret_hash) = 32
        AND p_secret_hash <> decode(repeat('00',32),'hex')
        AND p_hash_key_version > 0
        AND cardinality(p_scopes) BETWEEN 1 AND 3 AND array_ndims(p_scopes) = 1
        AND p_scopes <@ ARRAY['tenant.read','message.read','message.send']::text[]
        AND array_position(p_scopes,NULL) IS NULL
        AND cardinality(p_scopes) = (SELECT count(DISTINCT s) FROM unnest(p_scopes) s)
        AND cardinality(p_ip_allowlist) BETWEEN 1 AND 64 AND array_ndims(p_ip_allowlist) = 1
        AND array_position(p_ip_allowlist,NULL) IS NULL
        AND isfinite(p_created_at) AND isfinite(p_expires_at)
        AND p_created_at BETWEEN statement_timestamp()-interval '5 minutes'
                             AND statement_timestamp()+interval '30 seconds'
        AND p_expires_at > greatest(p_created_at,statement_timestamp())
        AND p_expires_at <= p_created_at+interval '90 days') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key input';
    END IF;
    BEGIN cidrs := p_ip_allowlist::cidr[];
    EXCEPTION WHEN invalid_text_representation THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key network restriction';
    END;
    IF EXISTS (SELECT 1 FROM unnest(cidrs) c
               WHERE masklen(c) = 0 OR c <<= '::ffff:0:0/96'::cidr)
       OR cardinality(cidrs) <> (SELECT count(DISTINCT c) FROM unnest(cidrs) c) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key network restriction';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM platform.tenants t
        JOIN platform.deployments d ON d.id=t.deployment_id AND d.status='active'
        JOIN iam.service_accounts a ON a.tenant_id=t.id AND a.id=p_service_account_id AND a.status='active'
        WHERE t.id=p_tenant_id AND t.deployment_id=deployment AND t.status='active'
    ) OR NOT private.control_developer_actor_has_permission(deployment,p_tenant_id,actor,'iam.api_key.manage')
      OR EXISTS (SELECT 1 FROM unnest(p_scopes) s WHERE NOT
          private.control_developer_actor_has_permission(deployment,p_tenant_id,actor,s)) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized API key issuance';
    END IF;
    needs_send := 'message.send' = ANY(p_scopes);
    IF needs_send THEN
        IF (p_esign_session_id IS NOT NULL AND isfinite(p_send_authorization_expires_at)
            AND p_send_authorization_expires_at > greatest(p_created_at,statement_timestamp())
            AND p_send_authorization_expires_at <= p_expires_at) IS DISTINCT FROM true THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'missing API key send authorization';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM iam.esign_sessions e
            WHERE e.id=p_esign_session_id AND e.deployment_id=deployment
              AND e.tenant_id=p_tenant_id AND e.user_id=actor
              AND e.purpose='api_key_send_authorization' AND e.ocsp_status='good'
              AND e.revoked_at IS NULL AND isfinite(e.verified_at) AND isfinite(e.expires_at)
              AND e.verified_at <= least(p_created_at,statement_timestamp())
              AND e.expires_at >= p_send_authorization_expires_at
              AND e.payload_scope_hash=private.api_key_send_scope_hash_v1(
                  deployment,p_tenant_id,actor,p_id,p_service_account_id,p_scopes,cidrs,
                  p_send_authorization_expires_at,p_expires_at)
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid API key send authorization';
        END IF;
    ELSIF p_esign_session_id IS NOT NULL OR p_send_authorization_expires_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unexpected API key send authorization';
    END IF;
    INSERT INTO iam.api_keys (
        id,tenant_id,service_account_id,visible_prefix,secret_hash,hash_algorithm,
        hash_key_version,scopes,ip_allowlist,authorized_by_esign_session_id,
        send_authorization_expires_at,expires_at,created_by,created_at
    ) VALUES (p_id,p_tenant_id,p_service_account_id,p_visible_prefix,p_secret_hash,
        'hmac-sha256',p_hash_key_version,p_scopes,cidrs,p_esign_session_id,
        p_send_authorization_expires_at,p_expires_at,actor,p_created_at);
    RETURN true;
END;
$$;

CREATE FUNCTION iam.control_api_key_find_v2(p_visible_prefix text)
RETURNS TABLE (
    id uuid,tenant_id uuid,service_account_id uuid,visible_prefix text,secret_hash bytea,
    hash_key_version integer,scopes text[],ip_allowlist text[],authorized_by_esign_session_id uuid,
    created_at timestamptz,expires_at timestamptz,send_authorization_expires_at timestamptz,revoked_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $$
DECLARE deployment uuid := private.current_deployment_id();
        actor uuid := private.current_actor_id();
BEGIN
    IF deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    IF (p_visible_prefix ~ '^[A-Za-z0-9_-]{8,32}$') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key prefix';
    END IF;
    RETURN QUERY
    SELECT k.id,k.tenant_id,k.service_account_id,k.visible_prefix,k.secret_hash,k.hash_key_version,
           k.scopes,k.ip_allowlist::text[],k.authorized_by_esign_session_id,k.created_at,k.expires_at,
           k.send_authorization_expires_at,k.revoked_at
    FROM iam.api_keys k
    JOIN iam.service_accounts a ON a.id=k.service_account_id AND a.tenant_id=k.tenant_id AND a.status='active'
    JOIN platform.tenants t ON t.id=k.tenant_id AND t.deployment_id=deployment AND t.status='active'
    JOIN platform.deployments d ON d.id=t.deployment_id AND d.status='active'
    WHERE k.visible_prefix=p_visible_prefix AND (actor IS NULL OR actor=k.service_account_id)
      AND k.revoked_at IS NULL AND isfinite(k.created_at) AND isfinite(k.expires_at)
      AND k.created_at <= statement_timestamp()+interval '30 seconds'
      AND k.expires_at > statement_timestamp() AND k.expires_at <= k.created_at+interval '90 days'
      AND k.secret_hash <> decode(repeat('00',32),'hex')
      AND cardinality(k.scopes) BETWEEN 1 AND 3
      AND k.scopes <@ ARRAY['tenant.read','message.read','message.send']::text[]
      AND cardinality(k.ip_allowlist) BETWEEN 1 AND 64
      AND NOT EXISTS (SELECT 1 FROM unnest(k.ip_allowlist) c WHERE masklen(c)=0 OR c <<= '::ffff:0:0/96'::cidr)
      AND (
        (NOT ('message.send'=ANY(k.scopes)) AND k.authorized_by_esign_session_id IS NULL
            AND k.send_authorization_expires_at IS NULL)
        OR ('message.send'=ANY(k.scopes) AND k.authorized_by_esign_session_id IS NOT NULL
          AND isfinite(k.send_authorization_expires_at)
          AND k.send_authorization_expires_at > statement_timestamp()
          AND k.send_authorization_expires_at <= k.expires_at
          AND private.control_developer_actor_has_permission(deployment,k.tenant_id,k.created_by,'iam.api_key.manage')
          AND NOT EXISTS (SELECT 1 FROM unnest(k.scopes) s WHERE NOT
              private.control_developer_actor_has_permission(deployment,k.tenant_id,k.created_by,s))
          AND EXISTS (
            SELECT 1 FROM iam.esign_sessions e WHERE e.id=k.authorized_by_esign_session_id
              AND e.deployment_id=deployment AND e.tenant_id=k.tenant_id AND e.user_id=k.created_by
              AND e.purpose='api_key_send_authorization' AND e.ocsp_status='good' AND e.revoked_at IS NULL
              AND isfinite(e.verified_at) AND isfinite(e.expires_at)
              AND e.verified_at <= least(k.created_at,statement_timestamp())
              AND e.expires_at >= k.send_authorization_expires_at
              AND e.payload_scope_hash=private.api_key_send_scope_hash_v1(
                  deployment,k.tenant_id,k.created_by,k.id,k.service_account_id,k.scopes,k.ip_allowlist,
                  k.send_authorization_expires_at,k.expires_at)
          ))
      ) LIMIT 1;
END;
$$;

CREATE FUNCTION iam.control_api_key_mark_last_used_v2(p_id uuid,p_used_at timestamptz,p_remote_address inet)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '' AS $$
DECLARE deployment uuid := private.current_deployment_id();
        prefix text;
BEGIN
    IF deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'missing deployment context';
    END IF;
    IF (p_id IS NOT NULL AND isfinite(p_used_at)
        AND p_used_at BETWEEN statement_timestamp()-interval '5 minutes' AND statement_timestamp()+interval '30 seconds'
        AND p_remote_address IS NOT NULL
        AND masklen(p_remote_address)=CASE family(p_remote_address) WHEN 4 THEN 32 ELSE 128 END
        AND NOT (p_remote_address <<= '::ffff:0:0/96'::inet)) IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key usage input';
    END IF;
    -- Serialize with key revocation and concurrent usage; stale arrivals must
    -- neither regress the timestamp nor replace the IP of the latest usage.
    SELECT k.visible_prefix INTO prefix FROM iam.api_keys k
    JOIN platform.tenants t ON t.id=k.tenant_id AND t.deployment_id=deployment
    WHERE k.id=p_id FOR UPDATE OF k;
    IF NOT FOUND THEN RETURN false; END IF;
    IF NOT EXISTS (
        SELECT 1 FROM iam.control_api_key_find_v2(prefix) k
        WHERE k.id=p_id AND k.created_at <= p_used_at
          AND k.expires_at > greatest(p_used_at,statement_timestamp())
          AND (k.send_authorization_expires_at IS NULL OR
               k.send_authorization_expires_at > greatest(p_used_at,statement_timestamp()))
          AND EXISTS (SELECT 1 FROM unnest(k.ip_allowlist::cidr[]) c WHERE p_remote_address <<= c)
    ) THEN RETURN false; END IF;
    UPDATE iam.api_keys k SET
        last_used_ip=CASE WHEN k.last_used_at IS NULL OR p_used_at > k.last_used_at
                         THEN p_remote_address ELSE k.last_used_ip END,
        last_used_at=greatest(k.last_used_at,p_used_at)
    WHERE k.id=p_id;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION
    iam.control_api_key_create_v2(uuid,uuid,uuid,text,bytea,integer,text[],text[],uuid,timestamptz,timestamptz,timestamptz),
    iam.control_api_key_find_v2(text),iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)
    FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION
    iam.control_api_key_create_v2(uuid,uuid,uuid,text,bytea,integer,text[],text[],uuid,timestamptz,timestamptz,timestamptz),
    iam.control_api_key_find_v2(text),iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)
    TO svc_control_api;
RESET ROLE;
REVOKE CREATE ON SCHEMA private,iam FROM app_authz_definer;
COMMIT;
