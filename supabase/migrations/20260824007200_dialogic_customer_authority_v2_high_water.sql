BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass('supabase_migrations.sms_project_migrations') IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regclass(
          'media.dialogic_customer_authority_v2_high_water'
        ) IS NOT NULL
     OR pg_catalog.to_regprocedure(
          'media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)'
        ) IS NOT NULL THEN
    RAISE EXCEPTION '072 requires an exact, unused migration 071 predecessor';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007100'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007100'
          AND migration_name='20260824007100_media_protected_object_gateway.sql'
          AND checksum='ff8501d5e28f1ede2e073dc56ceaab71d400a1388399c51f1835b4a6308de7f2'
     ) THEN
    RAISE EXCEPTION '072 requires exact migration 071 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '072 catalog changes require elevated migration session_user';
  END IF;
END
$preflight$;

SET LOCAL ROLE owner_media;

CREATE FUNCTION media.dialogic_customer_authority_deployment_scope_v1(
  p_deployment_id uuid
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path=''
AS $function$
  SELECT extensions.digest(
    pg_catalog.convert_to(
      'sms.dialogic.customer-authority.deployment-scope.v2:'
        || p_deployment_id::text,
      'UTF8'
    ),
    'sha256'
  )
$function$;

-- This table is deliberately opaque. It contains no raw customer,
-- deployment, site or package material and no signature/key bytes. The
-- deployment hash only namespaces an already opaque verifier-owned scope.
CREATE TABLE media.dialogic_customer_authority_v2_high_water(
  deployment_scope_sha256 bytea NOT NULL,
  scope_sha256 bytea NOT NULL,
  record_kind text NOT NULL,
  decision_use text,
  sequence bigint NOT NULL,
  snapshot_id uuid NOT NULL,
  complete_envelope_sha256 bytea NOT NULL,
  first_observed_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY(deployment_scope_sha256,scope_sha256),
  CONSTRAINT dialogic_authority_high_water_hash_shape CHECK(
    pg_catalog.octet_length(deployment_scope_sha256)=32
    AND pg_catalog.octet_length(scope_sha256)=32
    AND pg_catalog.octet_length(complete_envelope_sha256)=32
    AND scope_sha256<>
      pg_catalog.decode(pg_catalog.repeat('00',32),'hex')
    AND complete_envelope_sha256<>
      pg_catalog.decode(pg_catalog.repeat('00',32),'hex')
  ),
  CONSTRAINT dialogic_authority_high_water_sequence_shape CHECK(
    sequence BETWEEN 1 AND 9007199254740991
  ),
  CONSTRAINT dialogic_authority_high_water_kind_shape CHECK(
    (record_kind='revocation' AND decision_use IS NULL)
    OR (record_kind='decision' AND decision_use IN(
      'runtime_binding',
      'endpoint_resolver',
      'effect_profile_authorizer',
      'sdp_policy',
      'media_route_policy',
      'video_only_3pcc_attestor',
      'production_create_safety_attestor',
      'profile_health_attestor'
    ))
  ),
  CONSTRAINT dialogic_authority_high_water_time_shape CHECK(
    pg_catalog.isfinite(first_observed_at)
    AND pg_catalog.isfinite(updated_at)
    AND updated_at>=first_observed_at
  )
);

ALTER TABLE media.dialogic_customer_authority_v2_high_water
  ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.dialogic_customer_authority_v2_high_water
  FORCE ROW LEVEL SECURITY;

CREATE POLICY dialogic_customer_authority_high_water_owner_rpc
ON media.dialogic_customer_authority_v2_high_water
FOR ALL TO owner_media
USING (
  deployment_scope_sha256=
    media.dialogic_customer_authority_deployment_scope_v1(
      private.current_deployment_id()
    )
  AND private.current_actor_id() IS NOT NULL
  AND private.current_request_id() IS NOT NULL
  AND pg_catalog.current_setting(
        'app.dialogic_customer_authority_high_water_writer',true
      )='on'
)
WITH CHECK (
  deployment_scope_sha256=
    media.dialogic_customer_authority_deployment_scope_v1(
      private.current_deployment_id()
    )
  AND private.current_actor_id() IS NOT NULL
  AND private.current_request_id() IS NOT NULL
  AND pg_catalog.current_setting(
        'app.dialogic_customer_authority_high_water_writer',true
      )='on'
);

CREATE FUNCTION media.commit_dialogic_customer_authority_v2_high_water_v1(
  p_deployment_id uuid,
  p_service_actor_id uuid,
  p_transition json
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=''
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  context_tenant uuid := private.current_tenant_id();
  context_actor uuid := private.current_actor_id();
  context_request uuid := private.current_request_id();
  deployment_scope bytea;
  root_keys text[];
  revocation json;
  revocation_keys text[];
  previous_revocation json;
  previous_keys text[];
  decision_item json;
  decision_keys text[];
  decision_uses text[];
  records json[] := ARRAY[]::json[];
  record_item json;
  record_scope bytea;
  record_kind text;
  record_use text;
  record_sequence bigint;
  record_snapshot_id uuid;
  record_digest bytea;
  stored media.dialogic_customer_authority_v2_high_water%ROWTYPE;
  observed_at timestamptz := pg_catalog.statement_timestamp();
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NOT NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_deployment_id IS NULL OR p_service_actor_id IS NULL
     OR context_deployment IS DISTINCT FROM p_deployment_id
     OR context_actor IS DISTINCT FROM p_service_actor_id
     OR context_request IS DISTINCT FROM p_service_actor_id
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='invalid dialogic authority high-water context';
  END IF;

  IF p_transition IS NULL
     OR pg_catalog.octet_length(
          pg_catalog.convert_to(p_transition::text,'UTF8')
        ) NOT BETWEEN 512 AND 16384
     OR pg_catalog.json_typeof(p_transition) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid dialogic authority high-water input';
  END IF;

  SELECT pg_catalog.array_agg(key_name ORDER BY key_name)
    INTO root_keys
    FROM pg_catalog.json_object_keys(p_transition) AS keys(key_name);
  IF root_keys IS DISTINCT FROM ARRAY[
       'decisions','revocation','version'
     ]::text[]
     OR pg_catalog.json_typeof(p_transition->'version')
          IS DISTINCT FROM 'number'
     OR p_transition->>'version' IS DISTINCT FROM '1'
     OR pg_catalog.json_typeof(p_transition->'revocation')
          IS DISTINCT FROM 'object'
     OR pg_catalog.json_typeof(p_transition->'decisions')
          IS DISTINCT FROM 'array'
     OR pg_catalog.json_array_length(p_transition->'decisions')<>8 THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid dialogic authority high-water input';
  END IF;

  revocation:=p_transition->'revocation';
  SELECT pg_catalog.array_agg(key_name ORDER BY key_name)
    INTO revocation_keys
    FROM pg_catalog.json_object_keys(revocation) AS keys(key_name);
  IF revocation_keys IS DISTINCT FROM ARRAY[
       'kind','previous_revocation','scope_sha256','sequence',
       'snapshot_id','snapshot_sha256'
     ]::text[]
     OR pg_catalog.json_typeof(revocation->'kind')
          IS DISTINCT FROM 'string'
     OR revocation->>'kind' IS DISTINCT FROM 'revocation'
     OR pg_catalog.json_typeof(revocation->'scope_sha256')
          IS DISTINCT FROM 'string'
     OR pg_catalog.json_typeof(revocation->'sequence')
          IS DISTINCT FROM 'number'
     OR pg_catalog.json_typeof(revocation->'snapshot_id')
          IS DISTINCT FROM 'string'
     OR pg_catalog.json_typeof(revocation->'snapshot_sha256')
          IS DISTINCT FROM 'string'
     OR revocation->>'scope_sha256' !~ '^[0-9a-f]{64}$'
     OR revocation->>'scope_sha256'=pg_catalog.repeat('0',64)
     OR revocation->>'sequence' !~ '^[1-9][0-9]{0,15}$'
     OR revocation->>'snapshot_id' !~
          '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR revocation->>'snapshot_sha256' !~ '^[0-9a-f]{64}$'
     OR revocation->>'snapshot_sha256'=pg_catalog.repeat('0',64) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid dialogic authority high-water input';
  END IF;

  IF (revocation->>'sequence')::numeric>9007199254740991 THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid dialogic authority high-water input';
  END IF;
  previous_revocation:=revocation->'previous_revocation';
  IF (revocation->>'sequence')::bigint=1 THEN
    IF pg_catalog.json_typeof(previous_revocation) IS DISTINCT FROM 'null' THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
  ELSE
    IF pg_catalog.json_typeof(previous_revocation) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
    SELECT pg_catalog.array_agg(key_name ORDER BY key_name)
      INTO previous_keys
      FROM pg_catalog.json_object_keys(previous_revocation)
           AS keys(key_name);
    IF previous_keys IS DISTINCT FROM ARRAY[
         'scope_sha256','sequence','snapshot_id','snapshot_sha256'
       ]::text[]
       OR pg_catalog.json_typeof(previous_revocation->'scope_sha256')
            IS DISTINCT FROM 'string'
       OR pg_catalog.json_typeof(previous_revocation->'sequence')
            IS DISTINCT FROM 'number'
       OR pg_catalog.json_typeof(previous_revocation->'snapshot_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.json_typeof(previous_revocation->'snapshot_sha256')
            IS DISTINCT FROM 'string'
       OR previous_revocation->>'scope_sha256' !~ '^[0-9a-f]{64}$'
       OR previous_revocation->>'scope_sha256'=pg_catalog.repeat('0',64)
       OR previous_revocation->>'sequence' !~ '^[1-9][0-9]{0,15}$'
       OR previous_revocation->>'snapshot_id' !~
            '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR previous_revocation->>'snapshot_sha256' !~ '^[0-9a-f]{64}$'
       OR previous_revocation->>'snapshot_sha256'=pg_catalog.repeat('0',64) THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
    IF (previous_revocation->>'sequence')::numeric>9007199254740991
       OR (previous_revocation->>'sequence')::bigint+1<>
            (revocation->>'sequence')::bigint
       OR previous_revocation->>'scope_sha256' IS DISTINCT FROM
            revocation->>'scope_sha256' THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
  END IF;

  FOR decision_item IN
    SELECT candidate.value
      FROM pg_catalog.json_array_elements(p_transition->'decisions')
           AS candidate(value)
  LOOP
    IF pg_catalog.json_typeof(decision_item) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
    SELECT pg_catalog.array_agg(key_name ORDER BY key_name)
      INTO decision_keys
      FROM pg_catalog.json_object_keys(decision_item) AS keys(key_name);
    IF decision_keys IS DISTINCT FROM ARRAY[
         'kind','scope_sha256','sequence','snapshot_id','snapshot_sha256','use'
       ]::text[]
       OR pg_catalog.json_typeof(decision_item->'kind')
            IS DISTINCT FROM 'string'
       OR decision_item->>'kind' IS DISTINCT FROM 'decision'
       OR pg_catalog.json_typeof(decision_item->'use')
            IS DISTINCT FROM 'string'
       OR pg_catalog.json_typeof(decision_item->'scope_sha256')
            IS DISTINCT FROM 'string'
       OR pg_catalog.json_typeof(decision_item->'sequence')
            IS DISTINCT FROM 'number'
       OR pg_catalog.json_typeof(decision_item->'snapshot_id')
            IS DISTINCT FROM 'string'
       OR pg_catalog.json_typeof(decision_item->'snapshot_sha256')
            IS DISTINCT FROM 'string'
       OR decision_item->>'scope_sha256' !~ '^[0-9a-f]{64}$'
       OR decision_item->>'scope_sha256'=pg_catalog.repeat('0',64)
       OR decision_item->>'sequence' !~ '^[1-9][0-9]{0,15}$'
       OR decision_item->>'snapshot_id' !~
            '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR decision_item->>'snapshot_sha256' !~ '^[0-9a-f]{64}$'
       OR decision_item->>'snapshot_sha256'=pg_catalog.repeat('0',64) THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
    IF (decision_item->>'sequence')::numeric>9007199254740991 THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;
    records:=pg_catalog.array_append(records,decision_item);
  END LOOP;

  SELECT pg_catalog.array_agg(
           candidate.value->>'use' ORDER BY candidate.value->>'use'
         )
    INTO decision_uses
    FROM pg_catalog.json_array_elements(p_transition->'decisions')
         AS candidate(value);
  IF decision_uses IS DISTINCT FROM ARRAY[
       'effect_profile_authorizer',
       'endpoint_resolver',
       'media_route_policy',
       'production_create_safety_attestor',
       'profile_health_attestor',
       'runtime_binding',
       'sdp_policy',
       'video_only_3pcc_attestor'
     ]::text[]
     OR EXISTS (
       SELECT 1
         FROM (
           SELECT candidate.value->>'scope_sha256' AS scope_sha256
             FROM pg_catalog.json_array_elements(p_transition->'decisions')
                  AS candidate(value)
           UNION ALL
           SELECT revocation->>'scope_sha256'
         ) AS supplied
        GROUP BY supplied.scope_sha256
       HAVING pg_catalog.count(*)<>1
     ) THEN
    RAISE EXCEPTION USING ERRCODE='22023',
      MESSAGE='invalid dialogic authority high-water input';
  END IF;

  records:=pg_catalog.array_append(records,revocation);
  deployment_scope:=
    media.dialogic_customer_authority_deployment_scope_v1(context_deployment);
  PERFORM pg_catalog.set_config(
    'app.dialogic_customer_authority_high_water_writer','on',true
  );

  -- Opaque scopes are locked and processed in byte order. This avoids both
  -- absent-row races and multi-scope lock-order deadlocks.
  FOR record_item IN
    SELECT candidate.value
      FROM pg_catalog.unnest(records) AS candidate(value)
     ORDER BY pg_catalog.decode(candidate.value->>'scope_sha256','hex'),
              candidate.value->>'kind',
              COALESCE(candidate.value->>'use','')
  LOOP
    record_scope:=pg_catalog.decode(record_item->>'scope_sha256','hex');
    record_kind:=record_item->>'kind';
    record_use:=CASE WHEN record_kind='decision'
      THEN record_item->>'use' ELSE NULL END;
    record_sequence:=(record_item->>'sequence')::bigint;
    record_snapshot_id:=(record_item->>'snapshot_id')::uuid;
    record_digest:=pg_catalog.decode(
      record_item->>'snapshot_sha256','hex'
    );
    IF record_scope=pg_catalog.decode(pg_catalog.repeat('00',32),'hex')
       OR record_digest=pg_catalog.decode(pg_catalog.repeat('00',32),'hex') THEN
      RAISE EXCEPTION USING ERRCODE='22023',
        MESSAGE='invalid dialogic authority high-water input';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
      pg_catalog.hashtextextended(
        pg_catalog.encode(deployment_scope,'hex')||':'||
          pg_catalog.encode(record_scope,'hex'),
        720072
      )
    );
    SELECT candidate.*
      INTO stored
      FROM media.dialogic_customer_authority_v2_high_water AS candidate
     WHERE candidate.deployment_scope_sha256=deployment_scope
       AND candidate.scope_sha256=record_scope
     FOR UPDATE;

    IF NOT FOUND THEN
      IF record_kind='revocation' AND (
        record_sequence<>1
        OR pg_catalog.json_typeof(record_item->'previous_revocation')
             IS DISTINCT FROM 'null'
      ) THEN
        RAISE EXCEPTION USING ERRCODE='23514',
          MESSAGE='dialogic authority high-water conflict';
      END IF;
      INSERT INTO media.dialogic_customer_authority_v2_high_water(
        deployment_scope_sha256,scope_sha256,record_kind,decision_use,
        sequence,snapshot_id,complete_envelope_sha256,
        first_observed_at,updated_at
      ) VALUES(
        deployment_scope,record_scope,record_kind,record_use,
        record_sequence,record_snapshot_id,record_digest,
        observed_at,observed_at
      );
      CONTINUE;
    END IF;

    IF stored.record_kind IS DISTINCT FROM record_kind
       OR stored.decision_use IS DISTINCT FROM record_use THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='dialogic authority high-water conflict';
    END IF;
    IF record_sequence=stored.sequence THEN
      IF record_snapshot_id IS DISTINCT FROM stored.snapshot_id
         OR record_digest IS DISTINCT FROM
              stored.complete_envelope_sha256 THEN
        RAISE EXCEPTION USING ERRCODE='23514',
          MESSAGE='dialogic authority high-water conflict';
      END IF;
      CONTINUE;
    END IF;
    IF record_sequence<stored.sequence THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='dialogic authority high-water conflict';
    END IF;

    IF record_kind='revocation' AND (
      record_sequence<>stored.sequence+1
      OR pg_catalog.json_typeof(record_item->'previous_revocation')
           IS DISTINCT FROM 'object'
      OR record_item#>>'{previous_revocation,scope_sha256}'
           IS DISTINCT FROM pg_catalog.encode(stored.scope_sha256,'hex')
      OR (record_item#>>'{previous_revocation,sequence}')::bigint
           IS DISTINCT FROM stored.sequence
      OR (record_item#>>'{previous_revocation,snapshot_id}')::uuid
           IS DISTINCT FROM stored.snapshot_id
      OR pg_catalog.decode(
           record_item#>>'{previous_revocation,snapshot_sha256}','hex'
         ) IS DISTINCT FROM stored.complete_envelope_sha256
    ) THEN
      RAISE EXCEPTION USING ERRCODE='23514',
        MESSAGE='dialogic authority high-water conflict';
    END IF;

    UPDATE media.dialogic_customer_authority_v2_high_water
       SET sequence=record_sequence,
           snapshot_id=record_snapshot_id,
           complete_envelope_sha256=record_digest,
           updated_at=observed_at
     WHERE deployment_scope_sha256=deployment_scope
       AND scope_sha256=record_scope;
  END LOOP;

  PERFORM pg_catalog.set_config(
    'app.dialogic_customer_authority_high_water_writer','',true
  );
  RETURN true;
END
$function$;

RESET ROLE;

REVOKE ALL ON TABLE media.dialogic_customer_authority_v2_high_water
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway,svc_media_object_gateway;

REVOKE ALL ON FUNCTION
  media.dialogic_customer_authority_deployment_scope_v1(uuid),
  media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway,svc_media_object_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)
TO svc_media_gateway;

DO $contract$
DECLARE
  runtime_roles text[]:=ARRAY[
    'anon','authenticated','service_role','svc_control_api','svc_ingest',
    'svc_compliance','svc_billing','svc_routing','svc_scheduler','svc_dlr',
    'svc_archive','svc_audit_writer','svc_media_gateway',
    'svc_media_object_gateway'
  ];
  role_name text;
  privilege_name text;
  high_water_table regclass:=
    'media.dialogic_customer_authority_v2_high_water'::regclass;
  commit_function regprocedure:=
    'media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)'::regprocedure;
  scope_function regprocedure:=
    'media.dialogic_customer_authority_deployment_scope_v1(uuid)'::regprocedure;
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=relation.relowner
     WHERE relation.oid=high_water_table
       AND relation.relrowsecurity AND relation.relforcerowsecurity
       AND owner_role.rolname='owner_media'
  ) OR (
    SELECT pg_catalog.count(*)
      FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='dialogic_customer_authority_v2_high_water'
       AND policy.cmd='ALL'
       AND policy.roles=ARRAY['owner_media']::name[]
       AND policy.qual LIKE '%deployment_scope%'
       AND policy.qual LIKE '%current_actor_id%'
       AND policy.qual LIKE '%high_water_writer%'
       AND policy.with_check LIKE '%deployment_scope%'
       AND policy.with_check LIKE '%current_actor_id%'
       AND policy.with_check LIKE '%high_water_writer%'
  )<>1 OR (
    SELECT pg_catalog.count(*)
      FROM pg_catalog.pg_policies AS policy
     WHERE policy.schemaname='media'
       AND policy.tablename='dialogic_customer_authority_v2_high_water'
  )<>1 THEN
    RAISE EXCEPTION '072 high-water owner/FORCE-RLS policy contract failed';
  END IF;

  FOREACH role_name IN ARRAY runtime_roles LOOP
    FOREACH privilege_name IN ARRAY ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
    ] LOOP
      IF pg_catalog.has_table_privilege(
        role_name,high_water_table,privilege_name
      ) THEN
        RAISE EXCEPTION '072 direct high-water % leaked to %',
          privilege_name,role_name;
      END IF;
    END LOOP;
  END LOOP;

  IF EXISTS (
    SELECT 1
      FROM information_schema.columns AS column_row
     WHERE column_row.table_schema='media'
       AND column_row.table_name=
            'dialogic_customer_authority_v2_high_water'
       AND column_row.column_name~
         '(customer|deployment_id|site_id|package|signature|public_key|private_key|endpoint|credential|secret|payload|document)'
  ) OR (
    SELECT pg_catalog.array_agg(column_row.column_name::text
             ORDER BY column_row.ordinal_position)
      FROM information_schema.columns AS column_row
     WHERE column_row.table_schema='media'
       AND column_row.table_name=
            'dialogic_customer_authority_v2_high_water'
  ) IS DISTINCT FROM ARRAY[
    'deployment_scope_sha256','scope_sha256','record_kind','decision_use',
    'sequence','snapshot_id','complete_envelope_sha256','first_observed_at',
    'updated_at'
  ]::text[] THEN
    RAISE EXCEPTION '072 high-water safe-column contract failed';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid=commit_function
       AND procedure.prosecdef
       AND procedure.provolatile='v'
       AND procedure.proconfig=ARRAY['search_path=""']::text[]
       AND owner_role.rolname='owner_media'
  ) OR NOT pg_catalog.has_function_privilege(
    'svc_media_gateway',commit_function,'EXECUTE'
  ) OR pg_catalog.has_function_privilege(
    'svc_media_gateway',scope_function,'EXECUTE'
  ) OR EXISTS (
    SELECT 1
      FROM pg_catalog.unnest(runtime_roles) AS blocked(role_name)
     WHERE blocked.role_name<>'svc_media_gateway'
       AND pg_catalog.has_function_privilege(
         blocked.role_name,commit_function,'EXECUTE'
       )
  ) THEN
    RAISE EXCEPTION '072 high-water RPC least-privilege contract failed';
  END IF;
END
$contract$;

COMMIT;
