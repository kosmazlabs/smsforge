\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(value boolean,description text)
RETURNS void
LANGUAGE plpgsql
AS $function$
BEGIN
  IF value IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.t76_binding(media_kind text)
RETURNS jsonb
LANGUAGE sql
IMMUTABLE
SET search_path=''
AS $function$
  SELECT pg_catalog.jsonb_build_object(
    'schema_version',1,
    'profile_id','dialogic_xms_2_public_call_resource',
    'profile_evidence_sha256',
      'e38b8fa82ea754c1e15490dcab2736be7d5cc9e532a3de13b67bfba6ebbf55b1',
    'video_only_3pcc_profile_id',CASE
      WHEN media_kind='video' THEN 'local_video_only_3pcc_t67'
      ELSE ''
    END,
    'video_only_3pcc_evidence_sha256',CASE
      WHEN media_kind='video' THEN
        '3eecf13f95eaf8e6568bd7cac824cb0d093448a1668655b55e032400f3d7814c'
      ELSE ''
    END,
    'production_create_safety_profile_id','',
    'production_create_safety_evidence_sha256','',
    'control_route_sha256',
      '8944f4992dc2de4826acd43de77ccd6eb17e77509493eb7e0cdf3170ce7ecd69',
    'app_id','dmd-local-t67-xms',
    'request_hash',pg_catalog.repeat('81',32),
    'vendor_call_id','xms-local-t67-attack-test',
    'version',1,
    'last_confirmed_state','establishing',
    'session',pg_catalog.jsonb_build_object(
      'tenant_id','4000a000-0000-4000-8000-00000000000a',
      'deployment_id','30000000-0000-4000-8000-000000000001',
      'deployment_epoch',7,
      'site_id','site-primary',
      'provider_id','dialogic_xms',
      'profile_id','dialogic_xms_2_public_call_resource',
      'attempt_id','6711a005-0000-4000-8000-a00000000000',
      'max_duration_seconds',300,
      'session_id','6711a004-0000-4000-8000-a00000000000',
      'state','establishing',
      'media_kind',media_kind,
      'signaling',CASE WHEN media_kind='video'
        THEN 'sip_3pcc' ELSE 'sip_1pcc' END,
      'transport','rtp_rtcp',
      'security','srtp_sdes',
      'audio_codec',CASE WHEN media_kind='video' THEN '' ELSE 'pcmu' END,
      'video_codec',CASE WHEN media_kind='audio' THEN '' ELSE 'h264' END,
      'node_token','node-t67-a',
      'failover_count',0,
      'created_at','2026-08-31T10:00:00Z',
      'updated_at','2026-08-31T10:00:00Z',
      'ended_at','0001-01-01T00:00:00Z',
      'observed_duration_seconds',0,
      'termination_code','',
      'reconciliation_required',false
    )
  )
  WHERE media_kind IN ('audio','video','audio_video')
$function$;

CREATE FUNCTION pg_temp.t76_end_target(binding_document jsonb)
RETURNS jsonb
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path=''
AS $function$
  SELECT (binding_document-ARRAY[
      'schema_version','version','last_confirmed_state'
    ])||pg_catalog.jsonb_build_object(
      'session',(binding_document->'session')-ARRAY[
        'deployment_epoch','site_id','state','node_token','failover_count',
        'updated_at','ended_at','observed_duration_seconds',
        'termination_code','reconciliation_required'
      ]
    )
$function$;

CREATE FUNCTION pg_temp.t76_strict_binding(binding_document jsonb)
RETURNS jsonb
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path=''
AS $function$
  SELECT (binding_document||pg_catalog.jsonb_build_object(
      'profile_evidence_sha256',pg_catalog.repeat('82',32),
      'production_create_safety_profile_id','reviewed-create-safety',
      'production_create_safety_evidence_sha256',
        pg_catalog.repeat('83',32),
      'control_route_sha256',pg_catalog.repeat('84',32),
      'app_id','reviewed-production-app'
    ))||pg_catalog.jsonb_build_object(
      'session',(binding_document->'session')||
        pg_catalog.jsonb_build_object(
          'deployment_epoch',8,
          'site_id','site-secondary',
          'provider_id','dialogic_xms_reviewed'
        )
    )
$function$;

SELECT pg_temp.assert_true(
  EXISTS (
    SELECT 1
      FROM supabase_migrations.sms_project_migrations
     WHERE version='20260824007600'
       AND migration_name=
         '20260824007600_local_t67_xms_binding_safety.sql'
       AND checksum=
         'a662fc9d5f41d696d444641e4082893a8c7c5f7b8d0dd8bc630145925c413d63'
  ),
  'the exact append-only 076 migration is recorded'
);

SELECT pg_temp.assert_true(
  NOT EXISTS (
    SELECT 1
      FROM (VALUES
        ('media.xms_valid_binding_payload(jsonb)'),
        ('media.xms_valid_end_target(jsonb)')
      ) AS expected(signature)
      LEFT JOIN pg_catalog.pg_proc AS procedure
        ON procedure.oid=pg_catalog.to_regprocedure(expected.signature)
      LEFT JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid IS NULL
        OR owner_role.rolname IS DISTINCT FROM 'owner_media'
        OR procedure.prokind IS DISTINCT FROM 'f'
        OR procedure.provolatile IS DISTINCT FROM 's'
        OR procedure.prosecdef
        OR procedure.proconfig IS DISTINCT FROM
             ARRAY['search_path=""']::text[]
        OR EXISTS (
          SELECT 1
            FROM pg_catalog.aclexplode(COALESCE(
              procedure.proacl,
              pg_catalog.acldefault('f',procedure.proowner)
            )) AS privilege
           WHERE privilege.privilege_type='EXECUTE'
             AND privilege.grantee<>procedure.proowner
        )
  ),
  'both replaced validators preserve owner_media STABLE invoker authority'
);

SELECT pg_temp.assert_true(
  (
    SELECT pg_catalog.bool_and(
      media.xms_valid_binding_payload(
        pg_temp.t76_binding(candidate.media_kind)-'schema_version'
      )
      AND media.xms_valid_document_v1(
        pg_temp.t76_binding(candidate.media_kind),'binding'
      )
      AND media.xms_valid_end_target(
        pg_temp.t76_end_target(pg_temp.t76_binding(candidate.media_kind))
      )
    )
      FROM (VALUES ('audio'),('video'),('audio_video'))
        AS candidate(media_kind)
  ),
  'exact T67 empty safety is accepted for RTP audio, video and audio-video'
);

SELECT pg_temp.assert_true(
  media.xms_valid_document_v1(
    pg_catalog.jsonb_build_object(
      'schema_version',1,
      'result',pg_catalog.jsonb_build_object(
        'outcome','accepted',
        'session',pg_temp.t76_binding('audio')->'session',
        'canonical_error','',
        'retry_after_nanoseconds',0
      ),
      'binding',pg_temp.t76_binding('audio')-'schema_version',
      'adapter_error',NULL
    ),
    'create_completion'
  ),
  'accepted create completion admits the exact local T67 binding'
);

SELECT pg_temp.assert_true(
  media.xms_valid_document_v1(
    pg_catalog.jsonb_build_object(
      'schema_version',1,
      'tenant_id','4000a000-0000-4000-8000-00000000000a',
      'aggregate_id','6711a004-0000-4000-8000-a00000000000',
      'idempotency_key','end-local-t67',
      'request_hash',pg_catalog.repeat('86',32),
      'deployment_id','30000000-0000-4000-8000-000000000001',
      'deployment_epoch',7,
      'site_id','site-primary',
      'provider_id','dialogic_xms',
      'profile_id','dialogic_xms_2_public_call_resource',
      'session_id','6711a004-0000-4000-8000-a00000000000',
      'termination_reason','normal',
      'binding',pg_temp.t76_end_target(pg_temp.t76_binding('audio'))
    ),
    'end_request'
  ),
  'end request admits the exact fields retained by the local T67 end target'
);

SELECT pg_temp.assert_true(
  media.xms_valid_document_v1(
    pg_catalog.jsonb_set(
      pg_temp.t76_binding('audio'),'{session,node_token}',
      '"node-t67-promoted"'::jsonb
    ),'binding'
  ),
  'T67 safety authority does not bind mutable node token lifecycle state'
);

SELECT pg_temp.assert_true(
  media.xms_valid_document_v1(
    pg_temp.t76_strict_binding(pg_temp.t76_binding('audio')),'binding'
  )
  AND media.xms_valid_end_target(pg_temp.t76_end_target(
    pg_temp.t76_strict_binding(pg_temp.t76_binding('audio'))
  )),
  'nonempty reviewed safety retains the pre-076 globally strict path'
);

CREATE TEMP TABLE t76_binding_attacks(
  attack_name text PRIMARY KEY,
  document jsonb NOT NULL
) ON COMMIT DROP;

INSERT INTO t76_binding_attacks(attack_name,document) VALUES
  ('profile-only',pg_temp.t76_binding('audio')||
    pg_catalog.jsonb_build_object(
      'production_create_safety_profile_id','forged-safety'
    )),
  ('evidence-only',pg_temp.t76_binding('audio')||
    pg_catalog.jsonb_build_object(
      'production_create_safety_evidence_sha256',pg_catalog.repeat('91',32)
    )),
  ('profile-null',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),
    '{production_create_safety_profile_id}','null'::jsonb
  )),
  ('evidence-null',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),
    '{production_create_safety_evidence_sha256}','null'::jsonb
  )),
  ('profile-missing',pg_temp.t76_binding('audio')-
    'production_create_safety_profile_id'),
  ('evidence-missing',pg_temp.t76_binding('audio')-
    'production_create_safety_evidence_sha256'),
  ('app-mismatch',pg_temp.t76_binding('audio')||
    pg_catalog.jsonb_build_object('app_id','dmd-local-t67-xms-forged')),
  ('profile-evidence-mismatch',pg_temp.t76_binding('audio')||
    pg_catalog.jsonb_build_object(
      'profile_evidence_sha256',pg_catalog.repeat('92',32)
    )),
  ('control-route-mismatch',pg_temp.t76_binding('audio')||
    pg_catalog.jsonb_build_object(
      'control_route_sha256',pg_catalog.repeat('93',32)
    )),
  ('tenant-mismatch',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),'{session,tenant_id}',
    '"4000b000-0000-4000-8000-00000000000b"'::jsonb
  )),
  ('deployment-mismatch',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),'{session,deployment_id}',
    '"3000a000-0000-4000-8000-00000000000a"'::jsonb
  )),
  ('epoch-mismatch',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),'{session,deployment_epoch}','8'::jsonb
  )),
  ('site-mismatch',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),'{session,site_id}',
    '"site-secondary"'::jsonb
  )),
  ('provider-mismatch',pg_catalog.jsonb_set(
    pg_temp.t76_binding('audio'),'{session,provider_id}',
    '"dialogic_xms_reviewed"'::jsonb
  ));

SELECT pg_temp.assert_true(
  media.valid_uuid_token('4000b000-0000-4000-8000-00000000000b')
  AND media.valid_uuid_token('3000a000-0000-4000-8000-00000000000a')
  AND (
    SELECT pg_catalog.bool_and(
      media.xms_valid_document_v1(attack.document,'binding') IS FALSE
    )
      FROM t76_binding_attacks AS attack
  ),
  'half, null, missing and valid-shaped non-T67 binding attacks fail closed'
);

CREATE TEMP TABLE t76_end_target_attacks(
  attack_name text PRIMARY KEY,
  document jsonb NOT NULL
) ON COMMIT DROP;

INSERT INTO t76_end_target_attacks(attack_name,document)
SELECT attack.attack_name,
       pg_temp.t76_end_target(attack.document)
  FROM t76_binding_attacks AS attack
 WHERE attack.attack_name NOT IN ('epoch-mismatch','site-mismatch');

SELECT pg_temp.assert_true(
  NOT (
    (pg_temp.t76_end_target(pg_temp.t76_binding('audio'))->'session')
      ?| ARRAY['deployment_epoch','site_id','node_token']::text[]
  )
  AND (
    SELECT pg_catalog.bool_and(
      media.xms_valid_end_target(attack.document) IS FALSE
    )
      FROM t76_end_target_attacks AS attack
  ),
  'end-target attacks fail on every exact authority field that target carries'
);

ROLLBACK;
