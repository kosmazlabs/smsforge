BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regprocedure(
          'media.xms_valid_binding_payload(jsonb)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.xms_valid_end_target(jsonb)'
        ) IS NULL THEN
    RAISE EXCEPTION
      '076 requires the exact Dialogic XMS validator authority';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007500'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007500'
          AND migration_name=
            '20260824007500_playback_final_cdr_authority.sql'
          AND checksum=
            '2450654ffd658cd860ea36b2712f8bdfdae02035af4a4dc4353798183e6d2cbc'
     ) THEN
    RAISE EXCEPTION '076 requires exact migration 075 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION
      '076 catalog changes require elevated migration session_user';
  END IF;

  IF EXISTS (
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
  ) THEN
    RAISE EXCEPTION '076 refuses drifted XMS validator ownership';
  END IF;
END
$preflight$;

SET LOCAL ROLE owner_media;

CREATE OR REPLACE FUNCTION media.xms_valid_binding_payload(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(media.xms_json_keys_exact(document, ARRAY[
            'profile_id', 'profile_evidence_sha256',
            'video_only_3pcc_profile_id', 'video_only_3pcc_evidence_sha256',
            'production_create_safety_profile_id',
            'production_create_safety_evidence_sha256', 'control_route_sha256',
            'app_id', 'request_hash', 'vendor_call_id', 'version',
            'last_confirmed_state', 'session'
       ]::text[])
       AND media.xms_document_keys_safe(document)
       AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
       AND media.xms_valid_sha256_text(document ->> 'profile_evidence_sha256')
       AND (
            (document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
            OR
            (media.xms_valid_opaque_text(document ->> 'video_only_3pcc_profile_id')
             AND media.xms_valid_sha256_text(document ->> 'video_only_3pcc_evidence_sha256'))
       )
       AND (
            (
                media.xms_valid_opaque_text(
                    document ->> 'production_create_safety_profile_id'
                )
                AND media.xms_valid_sha256_text(
                    document ->> 'production_create_safety_evidence_sha256'
                )
            )
            OR
            (
                document ->> 'production_create_safety_profile_id' = ''
                AND document ->> 'production_create_safety_evidence_sha256' = ''
                AND document ->> 'profile_evidence_sha256' =
                    'e38b8fa82ea754c1e15490dcab2736be7d5cc9e532a3de13b67bfba6ebbf55b1'
                AND document ->> 'control_route_sha256' =
                    '8944f4992dc2de4826acd43de77ccd6eb17e77509493eb7e0cdf3170ce7ecd69'
                AND document ->> 'app_id' = 'dmd-local-t67-xms'
                AND document #>> '{session,tenant_id}' =
                    '4000a000-0000-4000-8000-00000000000a'
                AND document #>> '{session,deployment_id}' =
                    '30000000-0000-4000-8000-000000000001'
                AND document #>> '{session,deployment_epoch}' = '7'
                AND document #>> '{session,site_id}' = 'site-primary'
                AND document #>> '{session,provider_id}' = 'dialogic_xms'
                AND document #>> '{session,profile_id}' =
                    'dialogic_xms_2_public_call_resource'
            )
       )
       AND media.xms_valid_sha256_text(document ->> 'control_route_sha256')
       AND media.xms_valid_opaque_text(document ->> 'app_id')
       AND media.xms_valid_sha256_text(document ->> 'request_hash')
       AND (document ->> 'vendor_call_id') ~ '^[A-Za-z0-9-]{1,128}$'
       AND media.xms_json_uint_between(
            document -> 'version', 1, 9223372036854775807
       ) IS TRUE
       AND document ->> 'last_confirmed_state' IN ('establishing', 'active')
       AND media.xms_valid_session_payload(document -> 'session')
       AND (
            ((document #>> '{session,media_kind}') = 'video'
             AND document ->> 'video_only_3pcc_profile_id' <> ''
             AND document ->> 'video_only_3pcc_evidence_sha256' <> '')
            OR
            ((document #>> '{session,media_kind}') <> 'video'
             AND document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
       )
       AND CASE document #>> '{session,state}'
            WHEN 'establishing' THEN document ->> 'last_confirmed_state' = 'establishing'
            WHEN 'active' THEN document ->> 'last_confirmed_state' = 'active'
            ELSE true
       END, false)
$function$;

CREATE OR REPLACE FUNCTION media.xms_valid_end_target(document jsonb)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
    SELECT COALESCE(media.xms_json_keys_exact(document, ARRAY[
            'profile_id', 'profile_evidence_sha256',
            'video_only_3pcc_profile_id', 'video_only_3pcc_evidence_sha256',
            'production_create_safety_profile_id',
            'production_create_safety_evidence_sha256', 'control_route_sha256',
            'app_id', 'request_hash', 'vendor_call_id', 'session'
       ]::text[])
       AND media.xms_document_keys_safe(document)
       AND document ->> 'profile_id' = 'dialogic_xms_2_public_call_resource'
       AND media.xms_valid_sha256_text(document ->> 'profile_evidence_sha256')
       AND (
            (document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
            OR
            (media.xms_valid_opaque_text(document ->> 'video_only_3pcc_profile_id')
             AND media.xms_valid_sha256_text(
                document ->> 'video_only_3pcc_evidence_sha256'
             ))
       )
       AND (
            (
                media.xms_valid_opaque_text(
                    document ->> 'production_create_safety_profile_id'
                )
                AND media.xms_valid_sha256_text(
                    document ->> 'production_create_safety_evidence_sha256'
                )
            )
            OR
            (
                document ->> 'production_create_safety_profile_id' = ''
                AND document ->> 'production_create_safety_evidence_sha256' = ''
                AND document ->> 'profile_evidence_sha256' =
                    'e38b8fa82ea754c1e15490dcab2736be7d5cc9e532a3de13b67bfba6ebbf55b1'
                AND document ->> 'control_route_sha256' =
                    '8944f4992dc2de4826acd43de77ccd6eb17e77509493eb7e0cdf3170ce7ecd69'
                AND document ->> 'app_id' = 'dmd-local-t67-xms'
                AND document #>> '{session,tenant_id}' =
                    '4000a000-0000-4000-8000-00000000000a'
                AND document #>> '{session,deployment_id}' =
                    '30000000-0000-4000-8000-000000000001'
                AND document #>> '{session,provider_id}' = 'dialogic_xms'
                AND document #>> '{session,profile_id}' =
                    'dialogic_xms_2_public_call_resource'
            )
       )
       AND media.xms_valid_sha256_text(document ->> 'control_route_sha256')
       AND media.xms_valid_opaque_text(document ->> 'app_id')
       AND media.xms_valid_sha256_text(document ->> 'request_hash')
       AND (document ->> 'vendor_call_id') ~ '^[A-Za-z0-9-]{1,128}$'
       AND media.xms_valid_end_session_identity(document -> 'session')
       AND (
            ((document #>> '{session,media_kind}') = 'video'
             AND document ->> 'video_only_3pcc_profile_id' <> ''
             AND document ->> 'video_only_3pcc_evidence_sha256' <> '')
            OR
            ((document #>> '{session,media_kind}') <> 'video'
             AND document ->> 'video_only_3pcc_profile_id' = ''
             AND document ->> 'video_only_3pcc_evidence_sha256' = '')
       ), false)
$function$;

REVOKE ALL ON FUNCTION media.xms_valid_binding_payload(jsonb),
  media.xms_valid_end_target(jsonb)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

RESET ROLE;

DO $postflight$
DECLARE
  t67_binding jsonb:=pg_catalog.jsonb_build_object(
    'schema_version',1,
    'profile_id','dialogic_xms_2_public_call_resource',
    'profile_evidence_sha256',
      'e38b8fa82ea754c1e15490dcab2736be7d5cc9e532a3de13b67bfba6ebbf55b1',
    'video_only_3pcc_profile_id','',
    'video_only_3pcc_evidence_sha256','',
    'production_create_safety_profile_id','',
    'production_create_safety_evidence_sha256','',
    'control_route_sha256',
      '8944f4992dc2de4826acd43de77ccd6eb17e77509493eb7e0cdf3170ce7ecd69',
    'app_id','dmd-local-t67-xms',
    'request_hash',pg_catalog.repeat('81',32),
    'vendor_call_id','xms-local-t67-postflight',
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
      'media_kind','audio',
      'signaling','sip_1pcc',
      'transport','rtp_rtcp',
      'security','srtp_sdes',
      'audio_codec','pcmu',
      'video_codec','',
      'node_token','node-t67-a',
      'failover_count',0,
      'created_at','2026-08-31T10:00:00Z',
      'updated_at','2026-08-31T10:00:00Z',
      'ended_at','0001-01-01T00:00:00Z',
      'observed_duration_seconds',0,
      'termination_code','',
      'reconciliation_required',false
    )
  );
  t67_end_target jsonb;
  strict_binding jsonb;
  strict_end_target jsonb;
BEGIN
  t67_end_target:=(t67_binding-ARRAY[
    'schema_version','version','last_confirmed_state'
  ])||pg_catalog.jsonb_build_object(
    'session',(t67_binding->'session')-ARRAY[
      'deployment_epoch','site_id','state','node_token','failover_count',
      'updated_at','ended_at','observed_duration_seconds',
      'termination_code','reconciliation_required'
    ]
  );
  strict_binding:=t67_binding||pg_catalog.jsonb_build_object(
    'profile_evidence_sha256',pg_catalog.repeat('82',32),
    'production_create_safety_profile_id','reviewed-create-safety',
    'production_create_safety_evidence_sha256',pg_catalog.repeat('83',32),
    'control_route_sha256',pg_catalog.repeat('84',32),
    'app_id','reviewed-production-app'
  );
  strict_end_target:=(strict_binding-ARRAY[
    'schema_version','version','last_confirmed_state'
  ])||pg_catalog.jsonb_build_object(
    'session',(strict_binding->'session')-ARRAY[
      'deployment_epoch','site_id','state','node_token','failover_count',
      'updated_at','ended_at','observed_duration_seconds',
      'termination_code','reconciliation_required'
    ]
  );

  IF media.xms_valid_document_v1(t67_binding,'binding') IS NOT TRUE
     OR media.xms_valid_end_target(t67_end_target) IS NOT TRUE
     OR media.xms_valid_document_v1(strict_binding,'binding') IS NOT TRUE
     OR media.xms_valid_end_target(strict_end_target) IS NOT TRUE THEN
    RAISE EXCEPTION
      '076 canonical local or strict XMS validator postcondition failed';
  END IF;

  IF media.xms_valid_document_v1(
       t67_binding||pg_catalog.jsonb_build_object(
         'production_create_safety_profile_id','forged'
       ),'binding'
     ) IS TRUE
     OR media.xms_valid_document_v1(
       t67_binding||pg_catalog.jsonb_build_object(
         'app_id','forged-local-app'
       ),'binding'
     ) IS TRUE
     OR media.xms_valid_end_target(
       t67_end_target||pg_catalog.jsonb_build_object(
         'control_route_sha256',pg_catalog.repeat('85',32)
       )
     ) IS TRUE THEN
    RAISE EXCEPTION '076 narrowed T67 validator postcondition failed';
  END IF;

  IF media.xms_valid_document_v1(
       pg_catalog.jsonb_set(
         t67_binding,'{session,node_token}','"node-t67-promoted"'::jsonb
       ),'binding'
     ) IS NOT TRUE THEN
    RAISE EXCEPTION '076 must not bind mutable XMS node token';
  END IF;

  IF EXISTS (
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
  ) THEN
    RAISE EXCEPTION '076 XMS validator authority postcondition failed';
  END IF;
END
$postflight$;

COMMIT;
