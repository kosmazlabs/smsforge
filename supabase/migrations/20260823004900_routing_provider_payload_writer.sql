BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;
SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.protected_payload_material (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    message_id uuid NOT NULL,
    encrypted_destination_ref text NOT NULL,
    encrypted_body_ref text NOT NULL,
    payload_format text NOT NULL,
    key_ref text NOT NULL,
    nonce bytea NOT NULL,
    ciphertext bytea NOT NULL,
    ciphertext_hash bytea NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, message_id),
    CONSTRAINT protected_payload_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT protected_payload_message_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT protected_payload_destination_ref CHECK (
        octet_length(encrypted_destination_ref) BETWEEN 9 AND 512
        AND encrypted_destination_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'),
    CONSTRAINT protected_payload_body_ref CHECK (
        octet_length(encrypted_body_ref) BETWEEN 9 AND 512
        AND encrypted_body_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'),
    CONSTRAINT protected_payload_format CHECK (payload_format = 'message_source_v1'),
    CONSTRAINT protected_payload_key_ref CHECK (
        octet_length(key_ref) BETWEEN 9 AND 512
        AND key_ref ~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'),
    CONSTRAINT protected_payload_nonce CHECK (octet_length(nonce) = 12),
    CONSTRAINT protected_payload_ciphertext CHECK (octet_length(ciphertext) BETWEEN 18 AND 262144),
    CONSTRAINT protected_payload_hash CHECK (octet_length(ciphertext_hash) = 32)
);

ALTER TABLE messaging.protected_payload_material ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.protected_payload_material FORCE ROW LEVEL SECURITY;
CREATE POLICY protected_payload_owner_context ON messaging.protected_payload_material
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));
CREATE TRIGGER protected_payload_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.protected_payload_material
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

CREATE FUNCTION messaging.store_protected_payload_v1(
    p_tenant_id uuid, p_message_id uuid, p_payload_format text, p_key_ref text,
    p_nonce bytea, p_ciphertext bytea, p_ciphertext_hash bytea, p_actor_id uuid
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target messaging.messages%ROWTYPE;
    existing messaging.protected_payload_material%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_actor <> p_actor_id OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_ingest', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid protected payload context';
    END IF;
    IF p_message_id IS NULL OR p_payload_format IS DISTINCT FROM 'message_source_v1'
       OR p_key_ref IS NULL OR octet_length(p_key_ref) > 512
       OR p_key_ref !~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 18 AND 262144
       OR p_ciphertext_hash IS NULL OR octet_length(p_ciphertext_hash) <> 32
       OR p_ciphertext_hash <> extensions.digest(p_ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid protected payload';
    END IF;
    SELECT candidate.* INTO target FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id FOR UPDATE OF candidate;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'protected payload message unavailable';
    END IF;
    SELECT candidate.* INTO existing FROM messaging.protected_payload_material AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.message_id = p_message_id;
    IF FOUND THEN
        IF existing.encrypted_destination_ref = target.encrypted_destination_ref
           AND existing.encrypted_body_ref = target.encrypted_body_ref
           AND existing.payload_format = p_payload_format AND existing.key_ref = p_key_ref
           AND existing.nonce = p_nonce AND existing.ciphertext = p_ciphertext
           AND existing.ciphertext_hash = p_ciphertext_hash AND existing.created_by = p_actor_id THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'protected payload replay conflict';
    END IF;
    INSERT INTO messaging.protected_payload_material (
        deployment_id,tenant_id,message_id,encrypted_destination_ref,encrypted_body_ref,
        payload_format,key_ref,nonce,ciphertext,ciphertext_hash,created_by
    ) VALUES (
        context_deployment,p_tenant_id,p_message_id,target.encrypted_destination_ref,target.encrypted_body_ref,
        p_payload_format,p_key_ref,p_nonce,p_ciphertext,p_ciphertext_hash,p_actor_id
    );
    RETURN 'stored';
END;
$function$;

CREATE FUNCTION messaging.resolve_protected_payload_v1(
    p_tenant_id uuid, p_message_id uuid, p_provider_id text,
    p_encrypted_destination_ref text, p_encrypted_body_ref text, p_actor_id uuid
) RETURNS TABLE (
    payload_format text, key_ref text, nonce bytea, ciphertext bytea,
    source_address text, encoding text, encoded_units integer, segments integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target messaging.messages%ROWTYPE;
    material messaging.protected_payload_material%ROWTYPE;
    header_value text;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_actor <> p_actor_id OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid protected payload context';
    END IF;
    IF p_message_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_encrypted_destination_ref IS NULL OR octet_length(p_encrypted_destination_ref) > 512
       OR p_encrypted_destination_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_encrypted_body_ref IS NULL OR octet_length(p_encrypted_body_ref) > 512
       OR p_encrypted_body_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid protected payload lookup';
    END IF;
    SELECT candidate.* INTO target FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id;
    IF NOT FOUND OR target.state <> 'FUNDED' OR target.provider_id IS DISTINCT FROM p_provider_id
       OR target.encrypted_destination_ref IS DISTINCT FROM p_encrypted_destination_ref
       OR target.encrypted_body_ref IS DISTINCT FROM p_encrypted_body_ref
       OR target.sender_header_id IS NULL OR target.encoding IS NULL OR target.encoded_units IS NULL
       OR target.segments IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'protected payload message conflict';
    END IF;
    SELECT header.normalized_value INTO header_value FROM compliance.sender_headers AS header
     WHERE header.deployment_id = context_deployment AND header.tenant_id = p_tenant_id
       AND header.id = target.sender_header_id AND header.status = 'approved';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'protected payload sender conflict';
    END IF;
    SELECT candidate.* INTO material FROM messaging.protected_payload_material AS candidate
     WHERE candidate.deployment_id = context_deployment AND candidate.tenant_id = p_tenant_id
       AND candidate.message_id = p_message_id;
    IF NOT FOUND OR material.encrypted_destination_ref <> p_encrypted_destination_ref
       OR material.encrypted_body_ref <> p_encrypted_body_ref
       OR material.ciphertext_hash <> extensions.digest(material.ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'protected payload unavailable';
    END IF;
    RETURN QUERY SELECT material.payload_format, material.key_ref, material.nonce, material.ciphertext,
        header_value, target.encoding, target.encoded_units, target.segments;
END;
$function$;

CREATE FUNCTION messaging.apply_pipeline_routing_with_provider_payload_v1(
    p_tenant_id uuid, p_event_id uuid, p_event_type text, p_schema_version integer,
    p_message_id uuid, p_event_payload_hash bytea, p_result jsonb,
    p_outbox_id uuid, p_outbox_topic text, p_outbox_payload bytea,
    p_provider_id text, p_encrypted_destination_ref text, p_encrypted_body_ref text,
    p_payload_format text, p_key_ref text, p_nonce bytea, p_ciphertext bytea,
    p_ciphertext_hash bytea, p_actor_id uuid
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE
    context_actor uuid := private.current_actor_id();
    decision text;
    material_decision text;
    existing messaging.provider_payload_material%ROWTYPE;
BEGIN
    IF context_actor IS NULL OR context_actor <> p_actor_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid routing payload context';
    END IF;
    decision := messaging.apply_pipeline_stage_v1(
        p_tenant_id, 'routing', p_event_id, p_event_type, p_schema_version,
        p_message_id, p_event_payload_hash, p_result,
        p_outbox_id, p_outbox_topic, p_outbox_payload
    );
    IF decision = 'replay' THEN
        SELECT candidate.* INTO existing FROM messaging.provider_payload_material AS candidate
         WHERE candidate.deployment_id = private.current_deployment_id()
           AND candidate.tenant_id = p_tenant_id AND candidate.message_id = p_message_id
           AND candidate.provider_id = p_provider_id;
        IF NOT FOUND OR existing.encrypted_destination_ref IS DISTINCT FROM p_encrypted_destination_ref
           OR existing.encrypted_body_ref IS DISTINCT FROM p_encrypted_body_ref
           OR existing.payload_format IS DISTINCT FROM p_payload_format
           OR existing.key_ref IS DISTINCT FROM p_key_ref OR existing.nonce IS DISTINCT FROM p_nonce
           OR existing.ciphertext IS DISTINCT FROM p_ciphertext
           OR existing.ciphertext_hash IS DISTINCT FROM p_ciphertext_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'routing payload replay conflict';
        END IF;
        RETURN 'replay';
    END IF;
    IF decision <> 'applied' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'routing payload decision conflict';
    END IF;
    material_decision := messaging.store_provider_payload_v1(
        p_tenant_id,p_message_id,p_provider_id,p_encrypted_destination_ref,p_encrypted_body_ref,
        p_payload_format,p_key_ref,p_nonce,p_ciphertext,p_ciphertext_hash
    );
    IF material_decision <> ALL (ARRAY['stored','replay']::text[]) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'routing payload store conflict';
    END IF;
    RETURN decision;
END;
$function$;

RESET ROLE;

REVOKE ALL ON TABLE messaging.protected_payload_material
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
     svc_billing, svc_routing, svc_dlr, svc_archive, svc_audit_writer;
REVOKE ALL ON FUNCTION
    messaging.store_protected_payload_v1(uuid,uuid,text,text,bytea,bytea,bytea,uuid),
    messaging.resolve_protected_payload_v1(uuid,uuid,text,text,text,uuid),
    messaging.apply_pipeline_routing_with_provider_payload_v1(
        uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea,
        text,text,text,text,text,bytea,bytea,bytea,uuid)
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
     svc_billing, svc_routing, svc_dlr, svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION
    messaging.store_protected_payload_v1(uuid,uuid,text,text,bytea,bytea,bytea,uuid)
TO svc_ingest;
GRANT EXECUTE ON FUNCTION
    messaging.resolve_protected_payload_v1(uuid,uuid,text,text,text,uuid),
    messaging.apply_pipeline_routing_with_provider_payload_v1(
        uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea,
        text,text,text,text,text,bytea,bytea,bytea,uuid)
TO svc_routing;

COMMENT ON TABLE messaging.protected_payload_material IS
'Append-only tenant/message-bound AES-256-GCM source ciphertext; plaintext and keys are prohibited';
COMMENT ON FUNCTION messaging.store_protected_payload_v1(uuid,uuid,text,text,bytea,bytea,bytea,uuid) IS
'Stores exact acceptance-bound source ciphertext through svc_ingest only';
COMMENT ON FUNCTION messaging.resolve_protected_payload_v1(uuid,uuid,text,text,text,uuid) IS
'Resolves source ciphertext and approved sender metadata for exact funded routing work only';
COMMENT ON FUNCTION messaging.apply_pipeline_routing_with_provider_payload_v1(
    uuid,uuid,text,integer,uuid,bytea,jsonb,uuid,text,bytea,
    text,text,text,text,text,bytea,bytea,bytea,uuid) IS
'Atomically commits provider-ready ciphertext and dispatch outbox/state through svc_routing';

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

COMMIT;
