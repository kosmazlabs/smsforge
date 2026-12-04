BEGIN;

SET LOCAL ROLE owner_messaging;

-- Fail closed when this migration is applied to anything except the exact
-- global provider-message identity contract that it replaces.
DO $preflight$
DECLARE
    provider_identity_constraint text;
    provider_part_constraint text;
    replay_function oid;
    reconciliation_function oid;
BEGIN
    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
      INTO provider_identity_constraint
      FROM pg_catalog.pg_constraint AS constraint_row
     WHERE constraint_row.conrelid = 'messaging.provider_message_ids'::regclass
       AND constraint_row.conname = 'provider_message_ids_pkey'
       AND constraint_row.contype = 'p';
    IF provider_identity_constraint IS DISTINCT FROM 'PRIMARY KEY (provider_id, normalized_id)' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider_message_ids primary key preflight failed';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(constraint_row.oid, true)
      INTO provider_part_constraint
      FROM pg_catalog.pg_constraint AS constraint_row
     WHERE constraint_row.conrelid = 'messaging.provider_submit_parts'::regclass
       AND constraint_row.conname = 'provider_submit_part_provider_id_uidx'
       AND constraint_row.contype = 'u';
    IF provider_part_constraint IS DISTINCT FROM
       'UNIQUE (provider_id, provider_message_id_normalized)' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider_submit_parts identity constraint preflight failed';
    END IF;

    SELECT procedure.oid
      INTO replay_function
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = procedure.pronamespace
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'ignore_exact_provider_message_replay'
       AND procedure.prokind = 'f'
       AND procedure.pronargs = 0
       AND pg_catalog.pg_get_function_identity_arguments(procedure.oid) = ''
       AND owner_role.rolname = 'owner_messaging'
       AND NOT procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND procedure.proconfig = ARRAY['search_path=""']::text[];
    IF replay_function IS NULL
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = replay_function),
            'WHERE candidate.provider_id = NEW.provider_id'
          ) = 0
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = replay_function),
            'AND candidate.normalized_id = NEW.normalized_id;'
          ) = 0
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = replay_function),
            'AND existing.deployment_id = NEW.deployment_id'
          ) = 0
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = replay_function),
            'AND existing.tenant_id = NEW.tenant_id'
          ) = 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider-message replay function preflight failed';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_trigger AS trigger_row
         WHERE trigger_row.tgrelid = 'messaging.provider_message_ids'::regclass
           AND trigger_row.tgname = 'provider_message_ids_ignore_exact_replay'
           AND trigger_row.tgfoid = replay_function
           AND NOT trigger_row.tgisinternal
           AND pg_catalog.pg_get_triggerdef(trigger_row.oid, true) =
               'CREATE TRIGGER provider_message_ids_ignore_exact_replay BEFORE INSERT ON messaging.provider_message_ids FOR EACH ROW EXECUTE FUNCTION messaging.ignore_exact_provider_message_replay()'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider-message replay trigger preflight failed';
    END IF;

    SELECT procedure.oid
      INTO reconciliation_function
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = procedure.pronamespace
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'resolve_reconciliation'
       AND procedure.prokind = 'f'
       AND pg_catalog.pg_get_function_identity_arguments(procedure.oid) =
           'p_tenant_id uuid, p_attempt_id uuid, p_resolution text, p_provider_message_id_raw text, p_provider_message_id_normalized text, p_delivery_status text, p_provider_occurred_at timestamp with time zone, p_evidence_ref text, p_retry_at timestamp with time zone, p_event_id uuid, p_outbox_id uuid, p_outbox_payload bytea'
       AND owner_role.rolname = 'owner_messaging'
       AND procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND procedure.proconfig = ARRAY['search_path=""']::text[];
    IF reconciliation_function IS NULL
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = reconciliation_function),
            'ON CONFLICT (provider_id, normalized_id) DO NOTHING'
          ) = 0
       OR pg_catalog.strpos(
            (SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = reconciliation_function),
            'deployment_id = context_deployment AND tenant_id = p_tenant_id'
          ) = 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'resolve_reconciliation function preflight failed';
    END IF;
END;
$preflight$;

LOCK TABLE messaging.provider_message_ids IN ACCESS EXCLUSIVE MODE;
LOCK TABLE messaging.provider_submit_parts IN ACCESS EXCLUSIVE MODE;

ALTER TABLE messaging.provider_message_ids
    DROP CONSTRAINT provider_message_ids_pkey,
    ADD CONSTRAINT provider_message_ids_pkey
        PRIMARY KEY (deployment_id, tenant_id, provider_id, normalized_id);

ALTER TABLE messaging.provider_submit_parts
    DROP CONSTRAINT provider_submit_part_provider_id_uidx,
    ADD CONSTRAINT provider_submit_part_provider_id_uidx
        UNIQUE (deployment_id, tenant_id, provider_id, provider_message_id_normalized);

CREATE OR REPLACE FUNCTION messaging.ignore_exact_provider_message_replay()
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
     WHERE candidate.deployment_id = NEW.deployment_id
       AND candidate.tenant_id = NEW.tenant_id
       AND candidate.provider_id = NEW.provider_id
       AND candidate.normalized_id = NEW.normalized_id;
    IF FOUND
       AND existing.raw_id = NEW.raw_id
       AND existing.message_id = NEW.message_id
       AND existing.attempt_id = NEW.attempt_id THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION messaging.resolve_reconciliation(
    p_tenant_id uuid,
    p_attempt_id uuid,
    p_resolution text,
    p_provider_message_id_raw text,
    p_provider_message_id_normalized text,
    p_delivery_status text,
    p_provider_occurred_at timestamptz,
    p_evidence_ref text,
    p_retry_at timestamptz,
    p_event_id uuid,
    p_outbox_id uuid,
    p_outbox_payload bytea
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
    context_deployment uuid := private.current_deployment_id();
    context_tenant uuid := private.current_tenant_id();
    target_case messaging.reconciliation_cases%ROWTYPE;
    target_attempt messaging.submit_attempts%ROWTYPE;
    current_message_state text;
    current_message_version bigint;
    inserted bigint;
BEGIN
    IF context_deployment IS NULL OR context_tenant IS NULL OR context_tenant <> p_tenant_id
       OR NOT pg_catalog.pg_has_role(session_user, 'svc_routing', 'USAGE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid reconciliation context';
    END IF;
    IF p_resolution IS NULL
       OR p_resolution NOT IN ('accepted', 'not_found', 'delivery_observed', 'manual')
       OR p_event_id IS NULL
       OR p_evidence_ref IS NULL
       OR octet_length(p_evidence_ref) NOT BETWEEN 9 AND 512
       OR p_evidence_ref !~ '^(evidence|vault|enc)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
       OR octet_length(COALESCE(p_outbox_payload, ''::bytea)) > 1048576 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid reconciliation resolution';
    END IF;
    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        IF p_provider_message_id_raw IS NULL
           OR p_provider_message_id_normalized IS NULL
           OR octet_length(p_provider_message_id_raw) NOT BETWEEN 1 AND 128
           OR p_provider_message_id_raw ~ '[[:space:][:cntrl:]]'
           OR p_provider_message_id_normalized !~ '^[0-9]{1,128}$' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'provider identity is required';
        END IF;
    ELSIF p_provider_message_id_raw IS NOT NULL OR p_provider_message_id_normalized IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'provider identity is not allowed';
    END IF;
    IF p_resolution = 'delivery_observed' THEN
        IF p_delivery_status NOT IN ('DELIVERED', 'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER')
           OR p_provider_occurred_at IS NULL
           OR p_provider_occurred_at > statement_timestamp() + interval '5 minutes'
           OR p_outbox_id IS NULL OR p_outbox_payload IS NULL
           OR octet_length(p_outbox_payload) NOT BETWEEN 2 AND 1048576 THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery evidence is incomplete';
        END IF;
    ELSIF p_delivery_status IS NOT NULL OR p_provider_occurred_at IS NOT NULL
       OR p_outbox_id IS NOT NULL OR p_outbox_payload IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery evidence is not allowed';
    END IF;
    IF p_resolution = 'not_found' THEN
        IF p_retry_at IS NULL
           OR p_retry_at < statement_timestamp() + interval '1 second'
           OR p_retry_at > statement_timestamp() + interval '15 minutes' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'safe retry time is required';
        END IF;
    ELSIF p_retry_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'retry time is not allowed';
    END IF;

    SELECT * INTO target_case
      FROM messaging.reconciliation_cases
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND attempt_id = p_attempt_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_applied';
    END IF;

    IF target_case.state IN ('resolved', 'manual_review') THEN
        IF target_case.resolution = p_resolution
           AND target_case.resolution_event_id = p_event_id
           AND target_case.evidence_ref = p_evidence_ref
           AND target_case.resolution_provider_message_id_raw IS NOT DISTINCT FROM p_provider_message_id_raw
           AND target_case.resolution_provider_message_id_normalized IS NOT DISTINCT FROM p_provider_message_id_normalized
           AND target_case.resolution_delivery_status IS NOT DISTINCT FROM p_delivery_status
           AND target_case.resolution_provider_occurred_at IS NOT DISTINCT FROM p_provider_occurred_at
           AND target_case.resolution_retry_at IS NOT DISTINCT FROM p_retry_at
           AND target_case.resolution_outbox_id IS NOT DISTINCT FROM p_outbox_id
           AND (
                p_outbox_id IS NULL OR EXISTS (
                    SELECT 1 FROM messaging.outbox
                     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
                       AND id = p_outbox_id AND payload = p_outbox_payload
                )
           ) THEN
            RETURN 'replay';
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'conflicting reconciliation replay';
    END IF;
    IF target_case.state <> 'checking' THEN
        RETURN 'not_applied';
    END IF;

    SELECT * INTO target_attempt
      FROM messaging.submit_attempts
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = p_attempt_id AND message_id = target_case.message_id AND state = 'RECONCILING'
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_applied';
    END IF;
    IF p_resolution = 'delivery_observed'
       AND (
            target_attempt.submitting_at IS NULL
            OR p_provider_occurred_at < target_attempt.submitting_at - interval '5 minutes'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery occurrence predates submit';
    END IF;
    SELECT state, state_version INTO current_message_state, current_message_version
      FROM messaging.messages
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND id = target_case.message_id
     FOR UPDATE;
    IF NOT FOUND OR current_message_state <> 'SUBMITTING' THEN
        RETURN 'not_applied';
    END IF;

    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        INSERT INTO messaging.provider_message_ids (
            deployment_id, tenant_id, provider_id, normalized_id, raw_id, message_id, attempt_id
        ) VALUES (
            context_deployment, p_tenant_id, target_attempt.provider_id,
            p_provider_message_id_normalized, p_provider_message_id_raw,
            target_case.message_id, p_attempt_id
        ) ON CONFLICT (deployment_id, tenant_id, provider_id, normalized_id) DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted = 0 AND NOT EXISTS (
            SELECT 1 FROM messaging.provider_message_ids
             WHERE provider_id = target_attempt.provider_id
               AND normalized_id = p_provider_message_id_normalized
               AND deployment_id = context_deployment AND tenant_id = p_tenant_id
               AND message_id = target_case.message_id AND attempt_id = p_attempt_id
               AND raw_id = p_provider_message_id_raw
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'provider message identity conflict';
        END IF;
    END IF;

    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', 'on', true);
    UPDATE messaging.submit_attempts
       SET state = CASE
               WHEN p_resolution IN ('accepted', 'delivery_observed') THEN 'ACCEPTED'
               WHEN p_resolution = 'not_found' THEN 'RETRY_PENDING'
               ELSE 'RECONCILED'
           END,
           provider_message_id_raw = p_provider_message_id_raw,
           provider_message_id_normalized = p_provider_message_id_normalized,
           canonical_error = CASE
               WHEN p_resolution = 'not_found' THEN 'PROVIDER_CONFIRMED_NOT_FOUND'
               WHEN p_resolution = 'manual' THEN 'MANUAL_REVIEW_REQUIRED'
               ELSE NULL
           END,
           retry_at = p_retry_at,
           reconciled_at = statement_timestamp(),
           updated_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = p_attempt_id;
    PERFORM pg_catalog.set_config('app.messaging_attempt_transition', '', true);

    IF p_resolution IN ('accepted', 'delivery_observed') THEN
        PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
        UPDATE messaging.messages
           SET state = CASE WHEN p_resolution = 'accepted' THEN 'ACCEPTED_BY_PROVIDER' ELSE p_delivery_status END,
               state_version = current_message_version + CASE WHEN p_resolution = 'accepted' THEN 1 ELSE 2 END,
               terminal_at = CASE WHEN p_resolution = 'delivery_observed' THEN statement_timestamp() ELSE NULL END,
               updated_at = statement_timestamp()
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.message_id;
        PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
        INSERT INTO messaging.message_status_history (
            deployment_id, tenant_id, message_id, from_state, to_state,
            state_version, event_id, provider_occurred_at, metadata
        ) VALUES (
            context_deployment, p_tenant_id, target_case.message_id, 'SUBMITTING',
            'ACCEPTED_BY_PROVIDER', current_message_version + 1,
            CASE WHEN p_resolution = 'accepted' THEN p_event_id ELSE NULL END,
            NULL, pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
        );
        IF p_resolution = 'delivery_observed' THEN
            INSERT INTO messaging.message_status_history (
                deployment_id, tenant_id, message_id, from_state, to_state,
                state_version, event_id, provider_occurred_at, metadata
            ) VALUES (
                context_deployment, p_tenant_id, target_case.message_id,
                'ACCEPTED_BY_PROVIDER', p_delivery_status, current_message_version + 2,
                p_event_id, p_provider_occurred_at,
                pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
            );
            INSERT INTO messaging.delivery_receipts (
                deployment_id, tenant_id, event_id, provider_id,
                provider_message_id_raw, provider_message_id_normalized,
                message_id, attempt_id, canonical_status, provider_occurred_at,
                received_at, evidence_ref, applied, stale_reason
            ) VALUES (
                context_deployment, p_tenant_id, p_event_id, target_attempt.provider_id,
                p_provider_message_id_raw, p_provider_message_id_normalized,
                target_case.message_id, p_attempt_id, p_delivery_status,
                p_provider_occurred_at, statement_timestamp(), p_evidence_ref, true, NULL
            );
            INSERT INTO messaging.outbox (
                deployment_id, tenant_id, id, aggregate_type, aggregate_id,
                topic, partition_key, payload
            ) VALUES (
                context_deployment, p_tenant_id, p_outbox_id, 'delivery', target_case.message_id,
                'deliveries.received.v1', p_tenant_id::text || ':' || target_case.message_id::text,
                p_outbox_payload
            );
        END IF;
    ELSIF p_resolution = 'not_found' THEN
        PERFORM pg_catalog.set_config('app.messaging_transition', 'on', true);
        UPDATE messaging.messages
           SET state = 'RETRY_PENDING', state_version = current_message_version + 1,
               updated_at = statement_timestamp()
         WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.message_id;
        PERFORM pg_catalog.set_config('app.messaging_transition', '', true);
        INSERT INTO messaging.message_status_history (
            deployment_id, tenant_id, message_id, from_state, to_state,
            state_version, reason_code, event_id, metadata
        ) VALUES (
            context_deployment, p_tenant_id, target_case.message_id,
            'SUBMITTING', 'RETRY_PENDING', current_message_version + 1,
            'PROVIDER_CONFIRMED_NOT_FOUND', p_event_id,
            pg_catalog.jsonb_build_object('attempt_id', p_attempt_id, 'resolution', p_resolution)
        );
    END IF;

    UPDATE messaging.reconciliation_cases
       SET state = CASE WHEN p_resolution = 'manual' THEN 'manual_review' ELSE 'resolved' END,
           resolution = p_resolution, evidence_ref = p_evidence_ref,
           resolution_event_id = p_event_id,
           resolution_provider_message_id_raw = p_provider_message_id_raw,
           resolution_provider_message_id_normalized = p_provider_message_id_normalized,
           resolution_delivery_status = p_delivery_status,
           resolution_provider_occurred_at = p_provider_occurred_at,
           resolution_retry_at = p_retry_at,
           resolution_outbox_id = p_outbox_id,
           resolved_at = statement_timestamp()
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id AND id = target_case.id;
    RETURN 'applied';
END;
$function$;

REVOKE ALL ON FUNCTION messaging.ignore_exact_provider_message_replay()
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest,
         svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive,
         svc_audit_writer;
GRANT EXECUTE ON FUNCTION messaging.ignore_exact_provider_message_replay()
    TO owner_messaging;

REVOKE ALL ON FUNCTION messaging.resolve_reconciliation(
    uuid, uuid, text, text, text, text, timestamptz, text, timestamptz,
    uuid, uuid, bytea
) FROM PUBLIC, anon, authenticated, service_role, svc_control_api, svc_ingest,
       svc_compliance, svc_billing, svc_routing, svc_dlr, svc_archive,
       svc_audit_writer;
GRANT EXECUTE ON FUNCTION messaging.resolve_reconciliation(
    uuid, uuid, text, text, text, text, timestamptz, text, timestamptz,
    uuid, uuid, bytea
) TO svc_routing;

DO $postcondition$
DECLARE
    provider_identity_columns text[];
    provider_part_columns text[];
    replay_source text;
    reconciliation_source text;
    reconciliation_oid oid := 'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)'::regprocedure;
BEGIN
    SELECT pg_catalog.array_agg(attribute.attname ORDER BY key_column.ordinality)
      INTO provider_identity_columns
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.unnest(constraint_row.conkey)
        WITH ORDINALITY AS key_column(attnum, ordinality)
      JOIN pg_catalog.pg_attribute AS attribute
        ON attribute.attrelid = constraint_row.conrelid
       AND attribute.attnum = key_column.attnum
     WHERE constraint_row.conrelid = 'messaging.provider_message_ids'::regclass
       AND constraint_row.conname = 'provider_message_ids_pkey'
       AND constraint_row.contype = 'p';
    IF provider_identity_columns IS DISTINCT FROM
       ARRAY['deployment_id','tenant_id','provider_id','normalized_id']::text[] THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider_message_ids primary key postcondition failed';
    END IF;

    SELECT pg_catalog.array_agg(attribute.attname ORDER BY key_column.ordinality)
      INTO provider_part_columns
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.unnest(constraint_row.conkey)
        WITH ORDINALITY AS key_column(attnum, ordinality)
      JOIN pg_catalog.pg_attribute AS attribute
        ON attribute.attrelid = constraint_row.conrelid
       AND attribute.attnum = key_column.attnum
     WHERE constraint_row.conrelid = 'messaging.provider_submit_parts'::regclass
       AND constraint_row.conname = 'provider_submit_part_provider_id_uidx'
       AND constraint_row.contype = 'u';
    IF provider_part_columns IS DISTINCT FROM
       ARRAY['deployment_id','tenant_id','provider_id','provider_message_id_normalized']::text[] THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider_submit_parts identity constraint postcondition failed';
    END IF;

    SELECT procedure.prosrc
      INTO replay_source
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'ignore_exact_provider_message_replay'
       AND procedure.pronargs = 0
       AND owner_role.rolname = 'owner_messaging'
       AND NOT procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND procedure.proconfig = ARRAY['search_path=""']::text[];
    IF replay_source IS NULL
       OR pg_catalog.strpos(replay_source, 'candidate.deployment_id = NEW.deployment_id') = 0
       OR pg_catalog.strpos(replay_source, 'candidate.tenant_id = NEW.tenant_id') = 0
       OR pg_catalog.strpos(replay_source, 'candidate.provider_id = NEW.provider_id') = 0
       OR pg_catalog.strpos(replay_source, 'candidate.normalized_id = NEW.normalized_id') = 0
       OR pg_catalog.strpos(replay_source, 'existing.deployment_id = NEW.deployment_id') > 0
       OR pg_catalog.strpos(replay_source, 'existing.tenant_id = NEW.tenant_id') > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider-message replay function postcondition failed';
    END IF;

    SELECT procedure.prosrc
      INTO reconciliation_source
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid = reconciliation_oid
       AND owner_role.rolname = 'owner_messaging'
       AND procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND procedure.proconfig = ARRAY['search_path=""']::text[];
    IF reconciliation_source IS NULL
       OR pg_catalog.strpos(
            reconciliation_source,
            'ON CONFLICT (deployment_id, tenant_id, provider_id, normalized_id) DO NOTHING'
          ) = 0
       OR pg_catalog.strpos(
            reconciliation_source,
            'ON CONFLICT (provider_id, normalized_id) DO NOTHING'
          ) > 0 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'resolve_reconciliation conflict target postcondition failed';
    END IF;

    IF NOT pg_catalog.has_function_privilege(
            'svc_routing', reconciliation_oid, 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'service_role', reconciliation_oid, 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'svc_dlr', reconciliation_oid, 'EXECUTE'
       )
       OR EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc AS procedure
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    procedure.proacl,
                    pg_catalog.acldefault('f', procedure.proowner)
                )
              ) AS acl
             WHERE procedure.oid IN (
                reconciliation_oid,
                'messaging.ignore_exact_provider_message_replay()'::regprocedure
             )
               AND acl.grantee = 0
               AND acl.privilege_type = 'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
            'owner_messaging', 'messaging.ignore_exact_provider_message_replay()'::regprocedure, 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'svc_routing', 'messaging.ignore_exact_provider_message_replay()'::regprocedure, 'EXECUTE'
       )
       THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'provider identity function ACL postcondition failed';
    END IF;
END;
$postcondition$;

RESET ROLE;
COMMIT;
