\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, pg_catalog.coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE
    temp_schema text;
    role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema
      FROM pg_catalog.pg_namespace
     WHERE oid = pg_catalog.pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY['svc_routing', 'owner_messaging'] LOOP
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE pg_catalog.format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true((
    SELECT pg_catalog.array_agg(attribute.attname::text ORDER BY key_column.ordinality) =
           ARRAY['deployment_id','tenant_id','provider_id','normalized_id']::text[]
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.unnest(constraint_row.conkey)
        WITH ORDINALITY AS key_column(attnum, ordinality)
      JOIN pg_catalog.pg_attribute AS attribute
        ON attribute.attrelid = constraint_row.conrelid
       AND attribute.attnum = key_column.attnum
     WHERE constraint_row.conrelid = 'messaging.provider_message_ids'::regclass
       AND constraint_row.conname = 'provider_message_ids_pkey'
       AND constraint_row.contype = 'p'
), 'provider message primary key is ordered deployment, tenant, provider, normalized ID');

SELECT pg_temp.assert_true((
    SELECT pg_catalog.array_agg(attribute.attname::text ORDER BY key_column.ordinality) =
           ARRAY[
             'deployment_id','tenant_id','provider_id','provider_message_id_normalized'
           ]::text[]
      FROM pg_catalog.pg_constraint AS constraint_row
      CROSS JOIN LATERAL pg_catalog.unnest(constraint_row.conkey)
        WITH ORDINALITY AS key_column(attnum, ordinality)
      JOIN pg_catalog.pg_attribute AS attribute
        ON attribute.attrelid = constraint_row.conrelid
       AND attribute.attnum = key_column.attnum
     WHERE constraint_row.conrelid = 'messaging.provider_submit_parts'::regclass
       AND constraint_row.conname = 'provider_submit_part_provider_id_uidx'
       AND constraint_row.contype = 'u'
), 'multipart provider identity uniqueness uses the same tenant/deployment scope');

SELECT pg_temp.assert_true((
    SELECT owner_role.rolname = 'owner_messaging'
       AND NOT procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND EXISTS (
            SELECT 1 FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
       )
       AND pg_catalog.strpos(
            procedure.prosrc, 'candidate.deployment_id = NEW.deployment_id'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc, 'candidate.tenant_id = NEW.tenant_id'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc, 'candidate.provider_id = NEW.provider_id'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc, 'candidate.normalized_id = NEW.normalized_id'
       ) > 0
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE namespace.nspname = 'messaging'
       AND procedure.proname = 'ignore_exact_provider_message_replay'
       AND procedure.pronargs = 0
), 'exact-replay trigger function is invoker-safe and searches the complete scope key');

SELECT pg_temp.assert_true((
    SELECT owner_role.rolname = 'owner_messaging'
       AND procedure.prosecdef
       AND procedure.provolatile = 'v'
       AND EXISTS (
            SELECT 1 FROM pg_catalog.unnest(procedure.proconfig) AS setting
             WHERE setting LIKE 'search_path=%' AND setting NOT LIKE '%public%'
       )
       AND pg_catalog.strpos(
            procedure.prosrc,
            'ON CONFLICT (deployment_id, tenant_id, provider_id, normalized_id) DO NOTHING'
       ) > 0
       AND pg_catalog.strpos(
            procedure.prosrc,
            'ON CONFLICT (provider_id, normalized_id) DO NOTHING'
       ) = 0
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
     WHERE procedure.oid =
       'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)'::regprocedure
), 'reconciliation keeps its hardened owner/security and uses the complete conflict key');

SELECT pg_temp.assert_true(
    has_function_privilege(
        'svc_routing',
        'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'service_role',
        'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_dlr',
        'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_routing', 'messaging.ignore_exact_provider_message_replay()', 'EXECUTE'
    )
    AND NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS procedure
          CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(procedure.proacl, pg_catalog.acldefault('f', procedure.proowner))
          ) AS acl
         WHERE procedure.oid IN (
            'messaging.ignore_exact_provider_message_replay()'::regprocedure,
            'messaging.resolve_reconciliation(uuid,uuid,text,text,text,text,timestamp with time zone,text,timestamp with time zone,uuid,uuid,bytea)'::regprocedure
         )
           AND acl.grantee = 0
           AND acl.privilege_type = 'EXECUTE'
    ),
    'function grants remain least privilege and PUBLIC has no execute path'
);

SELECT pg_temp.assert_true(
    (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
       FROM pg_catalog.pg_class AS relation
      WHERE relation.oid = 'messaging.provider_message_ids'::regclass)
    AND
    (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
       FROM pg_catalog.pg_class AS relation
      WHERE relation.oid = 'messaging.provider_submit_parts'::regclass),
    'both provider identity stores retain ENABLE and FORCE RLS'
);

-- Add an inactive deployment so the same provider account/message ID can be
-- exercised across both tenant and deployment boundaries without violating the
-- one-active-deployment local invariant.
INSERT INTO platform.deployments (
    id, deployment_code, legal_name, trade_name, default_domain, status
) VALUES (
    '30000000-0000-4000-8000-000000000061',
    'scope-test-061', 'Synthetic Scope Test Deployment', 'Scope Test 061',
    'scope-test-061.example.invalid', 'inactive'
);

INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name,
    status, risk_score, jurisdiction_profile, duplicate_risk_policy
) VALUES (
    '40000000-0000-4000-8000-000000000061',
    '30000000-0000-4000-8000-000000000061',
    'tenant-scope-061', 'direct', 'Synthetic Scope Tenant', 'Scope Tenant 061',
    'active', 0, 'TR', 'review'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, state_version, deployment_epoch, duplicate_policy, request_hash,
    route_id, provider_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6100000-0000-4000-8000-000000000011', decode(repeat('a1',32),'hex'),
    'enc://scope-061/destination-a', 'enc://scope-061/body-a', 'transactional',
    'SUBMITTING', 0, 7, 'prefer_no_duplicate', decode(repeat('b1',32),'hex'),
    'route-scope-061', 'carrier-scope-061'
);

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, state_version, deployment_epoch, duplicate_policy, request_hash,
    route_id, provider_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000b',
    'a6100000-0000-4000-8000-000000000021', decode(repeat('a2',32),'hex'),
    'enc://scope-061/destination-b', 'enc://scope-061/body-b', 'transactional',
    'SUBMITTING', 0, 7, 'prefer_no_duplicate', decode(repeat('b2',32),'hex'),
    'route-scope-061', 'carrier-scope-061'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000061', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-000000000061', true);
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    state, state_version, deployment_epoch, duplicate_policy, request_hash,
    route_id, provider_id
) VALUES (
    '30000000-0000-4000-8000-000000000061',
    '40000000-0000-4000-8000-000000000061',
    'a6100000-0000-4000-8000-000000000031', decode(repeat('a3',32),'hex'),
    'enc://scope-061/destination-c', 'enc://scope-061/body-c', 'transactional',
    'SUBMITTING', 0, 7, 'prefer_no_duplicate', decode(repeat('b3',32),'hex'),
    'route-scope-061', 'carrier-scope-061'
);

INSERT INTO messaging.submit_attempts (
    deployment_id, tenant_id, id, message_id, attempt_number, deployment_epoch,
    route_id, provider_id, request_hash, state, in_flight, duplicate_policy,
    submitting_at
) VALUES
(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'a6100000-0000-4000-8000-000000000012',
    'a6100000-0000-4000-8000-000000000011', 1, 7,
    'route-scope-061', 'carrier-scope-061', decode(repeat('c1',32),'hex'),
    'SUBMITTING', true, 'prefer_no_duplicate', statement_timestamp()
),
(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000b',
    'a6100000-0000-4000-8000-000000000022',
    'a6100000-0000-4000-8000-000000000021', 1, 7,
    'route-scope-061', 'carrier-scope-061', decode(repeat('c2',32),'hex'),
    'SUBMITTING', true, 'prefer_no_duplicate', statement_timestamp()
),
(
    '30000000-0000-4000-8000-000000000061',
    '40000000-0000-4000-8000-000000000061',
    'a6100000-0000-4000-8000-000000000032',
    'a6100000-0000-4000-8000-000000000031', 1, 7,
    'route-scope-061', 'carrier-scope-061', decode(repeat('c3',32),'hex'),
    'SUBMITTING', true, 'prefer_no_duplicate', statement_timestamp()
);

INSERT INTO messaging.provider_message_ids (
    deployment_id, tenant_id, provider_id, normalized_id, raw_id,
    message_id, attempt_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'carrier-scope-061', 'shared-provider-id', 'raw-provider-a',
    'a6100000-0000-4000-8000-000000000011',
    'a6100000-0000-4000-8000-000000000012'
);

-- Exact replay in the same scope is consumed by the BEFORE INSERT trigger.
INSERT INTO messaging.provider_message_ids (
    deployment_id, tenant_id, provider_id, normalized_id, raw_id,
    message_id, attempt_id
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'carrier-scope-061', 'shared-provider-id', 'raw-provider-a',
    'a6100000-0000-4000-8000-000000000011',
    'a6100000-0000-4000-8000-000000000012'
);

SELECT pg_temp.assert_true((
    SELECT count(*) = 1
      FROM messaging.provider_message_ids
     WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
       AND tenant_id = '40000000-0000-4000-8000-00000000000a'
       AND provider_id = 'carrier-scope-061'
       AND normalized_id = 'shared-provider-id'
), 'same-scope exact replay remains idempotent');

SELECT pg_temp.assert_sqlstate($sql$
    INSERT INTO messaging.provider_message_ids (
        deployment_id, tenant_id, provider_id, normalized_id, raw_id,
        message_id, attempt_id
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'carrier-scope-061', 'shared-provider-id', 'raw-provider-a-changed',
        'a6100000-0000-4000-8000-000000000011',
        'a6100000-0000-4000-8000-000000000012'
    )
$sql$, '23505', 'same-scope changed replay still fails closed');

-- The same provider account/message ID can legitimately exist in another
-- tenant and another deployment without cross-tenant denial of service.
INSERT INTO messaging.provider_message_ids (
    deployment_id, tenant_id, provider_id, normalized_id, raw_id,
    message_id, attempt_id
) VALUES
(
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000b',
    'carrier-scope-061', 'shared-provider-id', 'raw-provider-b',
    'a6100000-0000-4000-8000-000000000021',
    'a6100000-0000-4000-8000-000000000022'
),
(
    '30000000-0000-4000-8000-000000000061',
    '40000000-0000-4000-8000-000000000061',
    'carrier-scope-061', 'shared-provider-id', 'raw-provider-c',
    'a6100000-0000-4000-8000-000000000031',
    'a6100000-0000-4000-8000-000000000032'
);

SELECT pg_temp.assert_true((
    SELECT count(*) = 3
      FROM messaging.provider_message_ids
     WHERE provider_id = 'carrier-scope-061'
       AND normalized_id = 'shared-provider-id'
), 'three independently scoped bindings coexist for one provider/message ID');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a6100000-0000-4000-8001-000000000001', true);
SET LOCAL ROLE svc_routing;

SELECT pg_temp.assert_true((
    SELECT count(*) = 1
      FROM messaging.provider_message_ids
     WHERE provider_id = 'carrier-scope-061'
       AND normalized_id = 'shared-provider-id'
), 'tenant A runtime sees only its binding through FORCE RLS');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a6100000-0000-4000-8000-000000000012',
    'a6100000-0000-4000-8000-000000000011', 'carrier-scope-061',
    1, 2, 'raw-part-a', 'shared-part-id'
) = 'recorded', 'tenant A records the shared multipart provider identity');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000a',
    'a6100000-0000-4000-8000-000000000012',
    'a6100000-0000-4000-8000-000000000011', 'carrier-scope-061',
    1, 2, 'raw-part-a', 'shared-part-id'
) = 'replay', 'same-scope multipart exact replay remains idempotent');

SELECT pg_temp.assert_sqlstate($sql$
    SELECT messaging.record_provider_part_v1(
        '40000000-0000-4000-8000-00000000000a',
        'a6100000-0000-4000-8000-000000000012',
        'a6100000-0000-4000-8000-000000000011', 'carrier-scope-061',
        1, 2, 'raw-part-a-changed', 'shared-part-id'
    )
$sql$, '23514', 'same-scope multipart changed replay fails closed');

RESET ROLE;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.request_id', 'a6100000-0000-4000-8001-000000000002', true);
SET LOCAL ROLE svc_routing;

SELECT pg_temp.assert_true((
    SELECT count(*) = 1
      FROM messaging.provider_message_ids
     WHERE provider_id = 'carrier-scope-061'
       AND normalized_id = 'shared-provider-id'
), 'tenant B cannot observe tenant A or the second deployment binding');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-00000000000b',
    'a6100000-0000-4000-8000-000000000022',
    'a6100000-0000-4000-8000-000000000021', 'carrier-scope-061',
    1, 2, 'raw-part-b', 'shared-part-id'
) = 'recorded', 'tenant B is not blocked by tenant A multipart identity');

RESET ROLE;
SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000061', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-000000000061', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', 'a6100000-0000-4000-8001-000000000003', true);
SET LOCAL ROLE svc_routing;

SELECT pg_temp.assert_true((
    SELECT count(*) = 1
      FROM messaging.provider_message_ids
     WHERE provider_id = 'carrier-scope-061'
       AND normalized_id = 'shared-provider-id'
), 'second deployment runtime sees only its own binding');

SELECT pg_temp.assert_true(messaging.record_provider_part_v1(
    '40000000-0000-4000-8000-000000000061',
    'a6100000-0000-4000-8000-000000000032',
    'a6100000-0000-4000-8000-000000000031', 'carrier-scope-061',
    1, 2, 'raw-part-c', 'shared-part-id'
) = 'recorded', 'second deployment is not blocked by either first-deployment tenant');

RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 3
       FROM messaging.provider_submit_parts
      WHERE provider_id = 'carrier-scope-061'
        AND provider_message_id_normalized = 'shared-part-id')
    AND
    (SELECT count(*) = 3
       FROM messaging.provider_message_ids
      WHERE provider_id = 'carrier-scope-061'
        AND normalized_id = 'shared-part-id'),
    'multipart rows and their DLR bindings coexist in all three scopes'
);

-- FORCE RLS applies to the table owner too.
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1
       FROM messaging.provider_submit_parts
      WHERE provider_id = 'carrier-scope-061'
        AND provider_message_id_normalized = 'shared-part-id')
    AND
    (SELECT count(*) = 2
       FROM messaging.provider_message_ids
      WHERE provider_id = 'carrier-scope-061'),
    'owner_messaging remains confined to the current deployment/tenant context'
);
RESET ROLE;

ROLLBACK;
