BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.provider_payload_material (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    message_id uuid NOT NULL,
    provider_id text NOT NULL,
    encrypted_destination_ref text NOT NULL,
    encrypted_body_ref text NOT NULL,
    payload_format text NOT NULL,
    key_ref text NOT NULL,
    nonce bytea NOT NULL,
    ciphertext bytea NOT NULL,
    ciphertext_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, message_id, provider_id),
    CONSTRAINT provider_payload_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_payload_message_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_payload_provider CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT provider_payload_destination_ref CHECK (
        octet_length(encrypted_destination_ref) BETWEEN 9 AND 512
        AND encrypted_destination_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
    ),
    CONSTRAINT provider_payload_body_ref CHECK (
        octet_length(encrypted_body_ref) BETWEEN 9 AND 512
        AND encrypted_body_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
    ),
    CONSTRAINT provider_payload_format CHECK (payload_format IN ('telnyx_rest_v1', 'smpp_v1')),
    CONSTRAINT provider_payload_key_ref CHECK (
        octet_length(key_ref) BETWEEN 9 AND 512
        AND key_ref ~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
    ),
    CONSTRAINT provider_payload_nonce CHECK (octet_length(nonce) = 12),
    CONSTRAINT provider_payload_ciphertext CHECK (octet_length(ciphertext) BETWEEN 18 AND 262144),
    CONSTRAINT provider_payload_hash CHECK (octet_length(ciphertext_hash) = 32)
);

CREATE TABLE messaging.provider_submit_parts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    message_id uuid NOT NULL,
    provider_id text NOT NULL,
    part_number integer NOT NULL,
    total_parts integer NOT NULL,
    provider_message_id_raw text NOT NULL,
    provider_message_id_normalized text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, tenant_id, attempt_id, part_number),
    CONSTRAINT provider_submit_part_attempt_fk FOREIGN KEY (deployment_id, tenant_id, attempt_id)
        REFERENCES messaging.submit_attempts (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_submit_part_message_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_submit_part_provider_id_uidx UNIQUE (provider_id, provider_message_id_normalized),
    CONSTRAINT provider_submit_part_provider CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT provider_submit_part_number CHECK (
        total_parts BETWEEN 2 AND 255 AND part_number BETWEEN 1 AND total_parts
    ),
    CONSTRAINT provider_submit_part_raw CHECK (
        octet_length(provider_message_id_raw) BETWEEN 1 AND 128
        AND provider_message_id_raw !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT provider_submit_part_normalized CHECK (
        provider_message_id_normalized ~ '^[A-Za-z0-9._:-]{1,128}$'
    )
);

CREATE TABLE messaging.provider_ingest_blobs (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    provider_id text NOT NULL,
    provider_event_key text NOT NULL,
    key_ref text NOT NULL,
    nonce bytea NOT NULL,
    ciphertext bytea NOT NULL,
    ciphertext_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT provider_ingest_blob_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_ingest_blob_event_uidx UNIQUE (deployment_id, tenant_id, provider_id, provider_event_key),
    CONSTRAINT provider_ingest_blob_provider CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT provider_ingest_blob_event CHECK (
        octet_length(provider_event_key) BETWEEN 1 AND 200
        AND provider_event_key !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT provider_ingest_blob_key CHECK (
        octet_length(key_ref) BETWEEN 9 AND 512
        AND key_ref ~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
    ),
    CONSTRAINT provider_ingest_blob_nonce CHECK (octet_length(nonce) = 12),
    CONSTRAINT provider_ingest_blob_ciphertext CHECK (octet_length(ciphertext) BETWEEN 18 AND 262144),
    CONSTRAINT provider_ingest_blob_hash CHECK (octet_length(ciphertext_hash) = 32)
);

ALTER TABLE messaging.provider_payload_material ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_payload_material FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_submit_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_submit_parts FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_ingest_blobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_ingest_blobs FORCE ROW LEVEL SECURITY;

CREATE POLICY provider_payload_owner_context ON messaging.provider_payload_material
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE POLICY provider_parts_owner_context ON messaging.provider_submit_parts
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE POLICY provider_ingest_blobs_owner_context ON messaging.provider_ingest_blobs
FOR ALL TO owner_messaging
USING (messaging.context_matches(deployment_id, tenant_id))
WITH CHECK (messaging.context_matches(deployment_id, tenant_id));

CREATE TRIGGER provider_payload_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.provider_payload_material
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

CREATE TRIGGER provider_parts_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.provider_submit_parts
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

CREATE TRIGGER provider_ingest_blobs_reject_mutation
BEFORE UPDATE OR DELETE ON messaging.provider_ingest_blobs
FOR EACH ROW EXECUTE FUNCTION messaging.reject_append_only_mutation();

CREATE FUNCTION messaging.ignore_exact_provider_message_replay()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
    existing messaging.provider_message_ids%ROWTYPE;
BEGIN
    SELECT candidate.*
      INTO existing
      FROM messaging.provider_message_ids AS candidate
     WHERE candidate.provider_id = NEW.provider_id
       AND candidate.normalized_id = NEW.normalized_id;
    IF FOUND
       AND existing.deployment_id = NEW.deployment_id
       AND existing.tenant_id = NEW.tenant_id
       AND existing.raw_id = NEW.raw_id
       AND existing.message_id = NEW.message_id
       AND existing.attempt_id = NEW.attempt_id THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER provider_message_ids_ignore_exact_replay
BEFORE INSERT ON messaging.provider_message_ids
FOR EACH ROW EXECUTE FUNCTION messaging.ignore_exact_provider_message_replay();

CREATE FUNCTION messaging.store_provider_payload_v1(
    p_tenant_id uuid,
    p_message_id uuid,
    p_provider_id text,
    p_encrypted_destination_ref text,
    p_encrypted_body_ref text,
    p_payload_format text,
    p_key_ref text,
    p_nonce bytea,
    p_ciphertext bytea,
    p_ciphertext_hash bytea
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target messaging.messages%ROWTYPE;
    existing messaging.provider_payload_material%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider payload context';
    END IF;
    IF p_message_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_encrypted_destination_ref IS NULL
       OR p_encrypted_destination_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_encrypted_destination_ref) > 512
       OR p_encrypted_body_ref IS NULL
       OR p_encrypted_body_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_encrypted_body_ref) > 512
       OR p_payload_format IS NULL
       OR p_payload_format <> ALL (ARRAY['telnyx_rest_v1', 'smpp_v1']::text[])
       OR p_key_ref IS NULL
       OR p_key_ref !~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_key_ref) > 512
       OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 18 AND 262144
       OR p_ciphertext_hash IS NULL OR octet_length(p_ciphertext_hash) <> 32
       OR p_ciphertext_hash <> extensions.digest(p_ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider payload';
    END IF;
    SELECT candidate.*
      INTO target
      FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id
     FOR UPDATE OF candidate;
    IF NOT FOUND OR target.provider_id IS DISTINCT FROM p_provider_id
       OR target.encrypted_destination_ref IS DISTINCT FROM p_encrypted_destination_ref
       OR target.encrypted_body_ref IS DISTINCT FROM p_encrypted_body_ref
       OR EXISTS (
            SELECT 1
              FROM messaging.submit_attempts AS attempt
             WHERE attempt.deployment_id = context_deployment
               AND attempt.tenant_id = p_tenant_id
               AND attempt.message_id = p_message_id
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider payload binding conflict';
    END IF;
    SELECT candidate.*
      INTO existing
      FROM messaging.provider_payload_material AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.message_id = p_message_id
       AND candidate.provider_id = p_provider_id;
    IF FOUND THEN
        IF existing.encrypted_destination_ref = p_encrypted_destination_ref
           AND existing.encrypted_body_ref = p_encrypted_body_ref
           AND existing.payload_format = p_payload_format
           AND existing.key_ref = p_key_ref
           AND existing.nonce = p_nonce
           AND existing.ciphertext = p_ciphertext
           AND existing.ciphertext_hash = p_ciphertext_hash THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider payload replay conflict';
    END IF;
    INSERT INTO messaging.provider_payload_material (
        deployment_id, tenant_id, message_id, provider_id,
        encrypted_destination_ref, encrypted_body_ref, payload_format,
        key_ref, nonce, ciphertext, ciphertext_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_message_id, p_provider_id,
        p_encrypted_destination_ref, p_encrypted_body_ref, p_payload_format,
        p_key_ref, p_nonce, p_ciphertext, p_ciphertext_hash
    );
    RETURN 'stored';
END;
$function$;

CREATE FUNCTION messaging.resolve_provider_payload_v1(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_message_id uuid,
    p_provider_id text,
    p_encrypted_destination_ref text,
    p_encrypted_body_ref text
) RETURNS TABLE (payload_format text, key_ref text, nonce bytea, ciphertext bytea)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target_attempt messaging.submit_attempts%ROWTYPE;
    target_message messaging.messages%ROWTYPE;
    material messaging.provider_payload_material%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider payload context';
    END IF;
    IF p_attempt_id IS NULL OR p_message_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_encrypted_destination_ref IS NULL
       OR p_encrypted_destination_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_encrypted_destination_ref) > 512
       OR p_encrypted_body_ref IS NULL
       OR p_encrypted_body_ref !~ '^(enc|vault)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR octet_length(p_encrypted_body_ref) > 512 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider payload lookup';
    END IF;
    SELECT candidate.*
      INTO target_attempt
      FROM messaging.submit_attempts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_attempt_id;
    IF NOT FOUND OR target_attempt.message_id <> p_message_id
       OR target_attempt.provider_id <> p_provider_id
       OR target_attempt.state <> 'SUBMITTING'
       OR NOT target_attempt.in_flight THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider payload attempt conflict';
    END IF;
    SELECT candidate.*
      INTO target_message
      FROM messaging.messages AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_message_id;
    IF NOT FOUND OR target_message.provider_id <> p_provider_id
       OR target_message.encrypted_destination_ref <> p_encrypted_destination_ref
       OR target_message.encrypted_body_ref <> p_encrypted_body_ref THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider payload message conflict';
    END IF;
    SELECT candidate.*
      INTO material
      FROM messaging.provider_payload_material AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.message_id = p_message_id
       AND candidate.provider_id = p_provider_id;
    IF NOT FOUND OR material.encrypted_destination_ref <> p_encrypted_destination_ref
       OR material.encrypted_body_ref <> p_encrypted_body_ref
       OR material.ciphertext_hash <> extensions.digest(material.ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'provider payload unavailable';
    END IF;
    RETURN QUERY SELECT material.payload_format, material.key_ref, material.nonce, material.ciphertext;
END;
$function$;

CREATE FUNCTION messaging.record_provider_part_v1(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_message_id uuid,
    p_provider_id text,
    p_part_number integer,
    p_total_parts integer,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    target_attempt messaging.submit_attempts%ROWTYPE;
    existing messaging.provider_submit_parts%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider part context';
    END IF;
    IF p_attempt_id IS NULL OR p_message_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_total_parts IS NULL OR p_total_parts NOT BETWEEN 2 AND 255
       OR p_part_number IS NULL OR p_part_number NOT BETWEEN 1 AND p_total_parts
       OR p_provider_message_id_raw IS NULL
       OR octet_length(p_provider_message_id_raw) NOT BETWEEN 1 AND 128
       OR p_provider_message_id_raw ~ '[[:space:][:cntrl:]]'
       OR p_provider_message_id_normalized IS NULL
       OR p_provider_message_id_normalized !~ '^[A-Za-z0-9._:-]{1,128}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider part';
    END IF;
    SELECT candidate.*
      INTO target_attempt
      FROM messaging.submit_attempts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.id = p_attempt_id
     FOR UPDATE OF candidate;
    IF NOT FOUND OR target_attempt.message_id <> p_message_id
       OR target_attempt.provider_id <> p_provider_id
       OR target_attempt.state <> 'SUBMITTING'
       OR NOT target_attempt.in_flight THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider part attempt conflict';
    END IF;
    SELECT candidate.*
      INTO existing
      FROM messaging.provider_submit_parts AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.attempt_id = p_attempt_id
       AND candidate.part_number = p_part_number;
    IF FOUND THEN
        IF existing.message_id = p_message_id
           AND existing.provider_id = p_provider_id
           AND existing.total_parts = p_total_parts
           AND existing.provider_message_id_raw = p_provider_message_id_raw
           AND existing.provider_message_id_normalized = p_provider_message_id_normalized THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider part replay conflict';
    END IF;
    INSERT INTO messaging.provider_submit_parts (
        deployment_id, tenant_id, attempt_id, message_id, provider_id,
        part_number, total_parts, provider_message_id_raw, provider_message_id_normalized
    ) VALUES (
        context_deployment, p_tenant_id, p_attempt_id, p_message_id, p_provider_id,
        p_part_number, p_total_parts, p_provider_message_id_raw, p_provider_message_id_normalized
    );
    INSERT INTO messaging.provider_message_ids (
        deployment_id, tenant_id, provider_id, normalized_id, raw_id, message_id, attempt_id
    ) VALUES (
        context_deployment, p_tenant_id, p_provider_id, p_provider_message_id_normalized,
        p_provider_message_id_raw, p_message_id, p_attempt_id
    );
    RETURN 'recorded';
END;
$function$;

CREATE FUNCTION messaging.store_provider_ingest_blob_v1(
    p_tenant_id uuid,
    p_id uuid,
    p_provider_id text,
    p_provider_event_key text,
    p_key_ref text,
    p_nonce bytea,
    p_ciphertext bytea,
    p_ciphertext_hash bytea
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    context_actor uuid := private.current_actor_id();
    context_request uuid := private.current_request_id();
    existing messaging.provider_ingest_blobs%ROWTYPE;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR context_actor IS NULL OR context_request IS NULL
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid provider ingest blob context';
    END IF;
    IF p_id IS NULL OR p_provider_id IS NULL
       OR p_provider_id !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR p_provider_event_key IS NULL
       OR octet_length(p_provider_event_key) NOT BETWEEN 1 AND 200
       OR p_provider_event_key ~ '[[:space:][:cntrl:]]'
       OR p_key_ref IS NULL OR octet_length(p_key_ref) > 512
       OR p_key_ref !~ '^(vault|kms)://[A-Za-z0-9._:/-]{3}[A-Za-z0-9._:/-]*$'
       OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 18 AND 262144
       OR p_ciphertext_hash IS NULL OR octet_length(p_ciphertext_hash) <> 32
       OR p_ciphertext_hash <> extensions.digest(p_ciphertext, 'sha256') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider ingest blob';
    END IF;
    SELECT candidate.*
      INTO existing
      FROM messaging.provider_ingest_blobs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.provider_id = p_provider_id
       AND candidate.provider_event_key = p_provider_event_key;
    IF FOUND THEN
        IF existing.id = p_id
           AND existing.key_ref = p_key_ref
           AND existing.nonce = p_nonce
           AND existing.ciphertext = p_ciphertext
           AND existing.ciphertext_hash = p_ciphertext_hash THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider ingest blob replay conflict';
    END IF;
    INSERT INTO messaging.provider_ingest_blobs (
        deployment_id, tenant_id, id, provider_id, provider_event_key,
        key_ref, nonce, ciphertext, ciphertext_hash
    ) VALUES (
        context_deployment, p_tenant_id, p_id, p_provider_id, p_provider_event_key,
        p_key_ref, p_nonce, p_ciphertext, p_ciphertext_hash
    );
    RETURN 'stored';
END;
$function$;

RESET ROLE;

REVOKE ALL ON TABLE
    messaging.provider_payload_material,
    messaging.provider_submit_parts,
    messaging.provider_ingest_blobs
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
     svc_billing, svc_routing, svc_dlr, svc_archive, svc_audit_writer;

REVOKE ALL ON FUNCTION
    messaging.ignore_exact_provider_message_replay(),
    messaging.store_provider_payload_v1(uuid, uuid, text, text, text, text, text, bytea, bytea, bytea),
    messaging.resolve_provider_payload_v1(uuid, uuid, uuid, text, text, text),
    messaging.record_provider_part_v1(uuid, uuid, uuid, text, integer, integer, text, text),
    messaging.store_provider_ingest_blob_v1(uuid, uuid, text, text, text, bytea, bytea, bytea)
FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest, svc_compliance,
     svc_billing, svc_routing, svc_dlr, svc_archive, svc_audit_writer;

GRANT EXECUTE ON FUNCTION messaging.ignore_exact_provider_message_replay() TO owner_messaging;

GRANT EXECUTE ON FUNCTION
    messaging.store_provider_payload_v1(uuid, uuid, text, text, text, text, text, bytea, bytea, bytea),
    messaging.resolve_provider_payload_v1(uuid, uuid, uuid, text, text, text),
    messaging.record_provider_part_v1(uuid, uuid, uuid, text, integer, integer, text, text),
    messaging.store_provider_ingest_blob_v1(uuid, uuid, text, text, text, bytea, bytea, bytea)
TO svc_routing;

COMMENT ON TABLE messaging.provider_payload_material IS
'Append-only AES-256-GCM provider-ready payload ciphertext; plaintext and keys are prohibited';

COMMENT ON TABLE messaging.provider_submit_parts IS
'Append-only provider message identity for every successfully acknowledged SMPP part';

COMMENT ON TABLE messaging.provider_ingest_blobs IS
'Append-only AES-256-GCM evidence for authenticated provider callbacks and SMPP deliver_sm bodies';

COMMENT ON FUNCTION messaging.resolve_provider_payload_v1(uuid, uuid, uuid, text, text, text) IS
'Returns ciphertext only for the exact tenant-scoped in-flight dispatch attempt';

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

COMMIT;
