\set ON_ERROR_STOP on

BEGIN;

CREATE FUNCTION pg_temp.assert_true(value boolean,description text)
RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  IF value IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.assert_sqlstate(
  statement text,expected text,description text
) RETURNS void LANGUAGE plpgsql AS $function$
DECLARE actual text;
BEGIN
  BEGIN EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS actual=RETURNED_SQLSTATE;
  END;
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'assertion failed: % expected %, got %',
      description,expected,COALESCE(actual,'none');
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.m72_uuid(generation integer,ordinality integer)
RETURNS uuid
LANGUAGE sql IMMUTABLE STRICT SECURITY DEFINER SET search_path=''
AS $function$
  SELECT ('72000000-0000-4000-8000-'
    ||pg_catalog.lpad((generation*100+ordinality)::text,12,'0'))::uuid
$function$;

CREATE FUNCTION pg_temp.m72_digest(value text)
RETURNS text
LANGUAGE sql IMMUTABLE STRICT SECURITY DEFINER SET search_path=''
AS $function$
  SELECT pg_catalog.encode(
    extensions.digest(pg_catalog.convert_to(value,'UTF8'),'sha256'),'hex'
  )
$function$;

CREATE FUNCTION pg_temp.m72_transition(
  revocation_sequence bigint,
  revocation_generation integer,
  previous_sequence bigint,
  previous_generation integer,
  decision_sequence bigint,
  decision_generation integer
) RETURNS json
LANGUAGE sql IMMUTABLE SECURITY DEFINER SET search_path=''
AS $function$
  SELECT pg_catalog.json_build_object(
    'version',1,
    'revocation',pg_catalog.json_build_object(
      'kind','revocation',
      'scope_sha256',pg_temp.m72_digest('revocation-scope'),
      'sequence',revocation_sequence,
      'snapshot_id',pg_temp.m72_uuid(revocation_generation,99)::text,
      'snapshot_sha256',pg_temp.m72_digest(
        'revocation-'||revocation_generation::text
      ),
      'previous_revocation',CASE WHEN previous_sequence IS NULL THEN
        'null'::json
      ELSE pg_catalog.json_build_object(
        'scope_sha256',pg_temp.m72_digest('revocation-scope'),
        'sequence',previous_sequence,
        'snapshot_id',pg_temp.m72_uuid(previous_generation,99)::text,
        'snapshot_sha256',pg_temp.m72_digest(
          'revocation-'||previous_generation::text
        )
      ) END
    ),
    'decisions',(
      SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
        'kind','decision','use',candidate.use_name,
        'scope_sha256',pg_temp.m72_digest(
          'decision-scope-'||candidate.use_name
        ),
        'sequence',decision_sequence,
        'snapshot_id',pg_temp.m72_uuid(
          decision_generation,candidate.ordinality
        )::text,
        'snapshot_sha256',pg_temp.m72_digest(
          'decision-'||decision_generation::text||'-'||candidate.use_name
        )
      ) ORDER BY candidate.ordinality)
      FROM (VALUES
        (1,'runtime_binding'),
        (2,'endpoint_resolver'),
        (3,'effect_profile_authorizer'),
        (4,'sdp_policy'),
        (5,'media_route_policy'),
        (6,'video_only_3pcc_attestor'),
        (7,'production_create_safety_attestor'),
        (8,'profile_health_attestor')
      ) AS candidate(ordinality,use_name)
    )
  )
$function$;

DO $grant_temp$
DECLARE temp_schema text; role_name text;
BEGIN
  SELECT nspname INTO STRICT temp_schema
    FROM pg_catalog.pg_namespace
   WHERE oid=pg_catalog.pg_my_temp_schema();
  FOREACH role_name IN ARRAY ARRAY['svc_media_gateway','svc_routing'] LOOP
    EXECUTE pg_catalog.format(
      'GRANT USAGE ON SCHEMA %I TO %I',temp_schema,role_name
    );
    EXECUTE pg_catalog.format(
      'GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO %I',
      temp_schema,role_name
    );
  END LOOP;
END
$grant_temp$;

SELECT pg_temp.assert_true(
  (SELECT relation.relrowsecurity AND relation.relforcerowsecurity
          AND owner_role.rolname='owner_media'
     FROM pg_catalog.pg_class AS relation
     JOIN pg_catalog.pg_roles AS owner_role
       ON owner_role.oid=relation.relowner
    WHERE relation.oid=
      'media.dialogic_customer_authority_v2_high_water'::regclass)
  AND NOT pg_catalog.has_table_privilege(
    'svc_media_gateway',
    'media.dialogic_customer_authority_v2_high_water','SELECT'
  )
  AND NOT pg_catalog.has_table_privilege(
    'svc_media_gateway',
    'media.dialogic_customer_authority_v2_high_water','INSERT'
  )
  AND pg_catalog.has_function_privilege(
    'svc_media_gateway',
    'media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)',
    'EXECUTE'
  )
  AND NOT pg_catalog.has_function_privilege(
    'svc_routing',
    'media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)',
    'EXECUTE'
  ),'high-water table is owner_media FORCE-RLS and RPC-only');

SELECT pg_temp.assert_true(
  NOT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema='media'
       AND table_name='dialogic_customer_authority_v2_high_water'
       AND column_name~
         '(customer|deployment_id|site_id|package|signature|key|endpoint|credential|secret|payload|document)'
  ),'high-water table has no raw identity, package or secret columns');

SELECT pg_catalog.set_config(
         'app.deployment_id','30000000-0000-4000-8000-000000000001',true
       ),
       pg_catalog.set_config('app.tenant_id','',true),
       pg_catalog.set_config(
         'app.actor_id','95000000-0000-4000-8000-00000000000a',true
       ),
       pg_catalog.set_config(
         'app.request_id','95000000-0000-4000-8000-00000000000a',true
       );

SET LOCAL ROLE svc_routing;
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(1,1,NULL,NULL,5,1)
  )$sql$,'42501','non-media role cannot execute high-water RPC');
RESET ROLE;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT count(*)
    FROM media.dialogic_customer_authority_v2_high_water$sql$,
  '42501','media gateway has no direct high-water SELECT');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000002',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(1,1,NULL,NULL,5,1)
  )$sql$,'42501','RPC rejects mismatched deployment argument');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000b',
    pg_temp.m72_transition(1,1,NULL,NULL,5,1)
  )$sql$,'42501','RPC rejects mismatched service actor argument');

SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_catalog.jsonb_set(
      pg_temp.m72_transition(1,1,NULL,NULL,5,1)::jsonb,
      ARRAY['revocation','scope_sha256'],
      pg_catalog.to_jsonb(pg_catalog.repeat('0',64)),false
    )::json
  )$sql$,'22023','RPC rejects all-zero revocation scope digest');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_catalog.jsonb_set(
      pg_temp.m72_transition(1,1,NULL,NULL,5,1)::jsonb,
      ARRAY['revocation','snapshot_sha256'],
      pg_catalog.to_jsonb(pg_catalog.repeat('0',64)),false
    )::json
  )$sql$,'22023','RPC rejects all-zero revocation envelope digest');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_catalog.jsonb_set(
      pg_temp.m72_transition(1,1,NULL,NULL,5,1)::jsonb,
      ARRAY['decisions','0','scope_sha256'],
      pg_catalog.to_jsonb(pg_catalog.repeat('0',64)),false
    )::json
  )$sql$,'22023','RPC rejects all-zero decision scope digest');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_catalog.jsonb_set(
      pg_temp.m72_transition(1,1,NULL,NULL,5,1)::jsonb,
      ARRAY['decisions','0','snapshot_sha256'],
      pg_catalog.to_jsonb(pg_catalog.repeat('0',64)),false
    )::json
  )$sql$,'22023','RPC rejects all-zero decision envelope digest');

SELECT pg_temp.assert_true(
  media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(1,1,NULL,NULL,5,1)
  ),'revocation genesis and eight decisions commit together');
RESET ROLE;

SELECT pg_temp.assert_true(
  (SELECT pg_catalog.count(*)=9
          AND pg_catalog.count(*) FILTER(WHERE record_kind='revocation')=1
          AND pg_catalog.count(*) FILTER(WHERE record_kind='decision')=8
          AND pg_catalog.min(sequence) FILTER(WHERE record_kind='revocation')=1
     FROM media.dialogic_customer_authority_v2_high_water),
  'genesis creates exactly one revocation and eight decision rows');

CREATE TEMP TABLE m72_before_replay AS
SELECT deployment_scope_sha256,scope_sha256,record_kind,decision_use,
       sequence,snapshot_id,complete_envelope_sha256,
       first_observed_at,updated_at
  FROM media.dialogic_customer_authority_v2_high_water;

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
  media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(1,1,NULL,NULL,5,1)
  ),'exact nine-record replay is idempotent');
RESET ROLE;

SELECT pg_temp.assert_true(
  NOT EXISTS(
    (SELECT * FROM media.dialogic_customer_authority_v2_high_water
      EXCEPT SELECT * FROM m72_before_replay)
    UNION ALL
    (SELECT * FROM m72_before_replay
      EXCEPT SELECT * FROM media.dialogic_customer_authority_v2_high_water)
  ),'exact replay preserves IDs, digests and timestamps');

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
  media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(2,2,1,1,9,2)
  ),'linked revocation plus strictly greater decisions advance atomically');
SELECT pg_temp.assert_true(
  media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(2,2,1,1,20,3)
  ),'decision sequence may advance by a safe positive gap');

SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(1,1,NULL,NULL,20,3)
  )$sql$,'23514','lower revocation rollback is rejected');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(2,9,1,1,20,3)
  )$sql$,'23514','equal-sequence revocation substitution is rejected');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(4,4,3,3,20,3)
  )$sql$,'23514','revocation sequence gap is rejected');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(3,3,2,9,20,3)
  )$sql$,'23514','revocation previous-link mismatch is rejected');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(2,2,1,1,19,3)
  )$sql$,'23514','lower decision rollback is rejected');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    pg_temp.m72_transition(2,2,1,1,20,9)
  )$sql$,'23514','equal-sequence decision substitution is rejected');

SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    (pg_catalog.regexp_replace(
      pg_temp.m72_transition(2,2,1,1,20,3)::text,
      '^\{','{"version":1,'
    ))::json
  )$sql$,'22023','duplicate JSON key is rejected before persistence');
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',
    (pg_temp.m72_transition(2,2,1,1,20,3)::jsonb
      ||'{"unknown":true}'::jsonb)::json
  )$sql$,'22023','unknown JSON key is rejected before persistence');
RESET ROLE;

CREATE TEMP TABLE m72_before_atomic_failure AS
SELECT deployment_scope_sha256,scope_sha256,record_kind,decision_use,
       sequence,snapshot_id,complete_envelope_sha256,
       first_observed_at,updated_at
  FROM media.dialogic_customer_authority_v2_high_water;

CREATE TEMP TABLE m72_partial_candidate(payload json);
INSERT INTO m72_partial_candidate(payload)
SELECT pg_catalog.jsonb_set(
  pg_temp.m72_transition(3,3,2,2,21,4)::jsonb,
  ARRAY['decisions',(
    SELECT (candidate.ordinality-1)::text
      FROM pg_catalog.jsonb_array_elements(
             pg_temp.m72_transition(3,3,2,2,21,4)::jsonb->'decisions'
           ) WITH ORDINALITY AS candidate(value,ordinality)
     ORDER BY pg_catalog.decode(candidate.value->>'scope_sha256','hex') DESC
     LIMIT 1
  ),'sequence'],
  '20'::jsonb,
  false
)::json;

GRANT SELECT ON m72_partial_candidate TO svc_media_gateway;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_sqlstate(
  $sql$SELECT media.commit_dialogic_customer_authority_v2_high_water_v1(
    '30000000-0000-4000-8000-000000000001',
    '95000000-0000-4000-8000-00000000000a',payload
  ) FROM m72_partial_candidate$sql$,
  '23514','late ninth-record conflict rolls back all earlier advances');
RESET ROLE;

SELECT pg_temp.assert_true(
  NOT EXISTS(
    (SELECT * FROM media.dialogic_customer_authority_v2_high_water
      EXCEPT SELECT * FROM m72_before_atomic_failure)
    UNION ALL
    (SELECT * FROM m72_before_atomic_failure
      EXCEPT SELECT * FROM media.dialogic_customer_authority_v2_high_water)
  ),'revocation and all eight decisions commit all-or-none');

ROLLBACK;
