BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

-- Explicitly approved playback-authority change: a vendor-established
-- lifecycle may be active while the durable create result and canonical core
-- projection still both say establishing. This migration admits only that
-- exact parity (or the legacy active/active parity). Pending, rejected,
-- failed, unknown, reconciliation, missing lifecycle and every lifecycle
-- identity/failover fence remain fail-closed.
DO $preflight$
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regprocedure(
          'media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'
        ) IS NULL
     OR pg_catalog.to_regprocedure(
          'media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)'
        ) IS NULL THEN
    RAISE EXCEPTION
      '077 requires the exact playback session authority boundary';
  END IF;

  IF (SELECT pg_catalog.max(version)
        FROM supabase_migrations.sms_project_migrations)
       IS DISTINCT FROM '20260824007600'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations
        WHERE version='20260824007600'
          AND migration_name=
            '20260824007600_local_t67_xms_binding_safety.sql'
          AND checksum=
            'a662fc9d5f41d696d444641e4082893a8c7c5f7b8d0dd8bc630145925c413d63'
     ) THEN
    RAISE EXCEPTION '077 requires exact migration 076 predecessor';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles
     WHERE rolname=session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION
      '077 catalog changes require elevated migration session_user';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM (VALUES
        (
          'media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)',
          false,1,ARRAY['search_path=""']::text[]
        ),
        (
          'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
          true,2,ARRAY['search_path=""','TimeZone=UTC']::text[]
        ),
        (
          'media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)',
          false,1,ARRAY['search_path=""']::text[]
        )
      ) AS expected(signature,is_definer,config_count,required_config)
      LEFT JOIN pg_catalog.pg_proc AS procedure
        ON procedure.oid=pg_catalog.to_regprocedure(expected.signature)
      LEFT JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid IS NULL
        OR owner_role.rolname IS DISTINCT FROM 'owner_media'
        OR procedure.prokind IS DISTINCT FROM 'f'
        OR procedure.provolatile IS DISTINCT FROM 'v'
        OR procedure.prosecdef IS DISTINCT FROM expected.is_definer
        OR pg_catalog.cardinality(procedure.proconfig)
             IS DISTINCT FROM expected.config_count
        OR NOT procedure.proconfig @> expected.required_config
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
    RAISE EXCEPTION '077 refuses drifted playback authority ownership';
  END IF;
END
$preflight$;

SET LOCAL ROLE owner_media;

CREATE OR REPLACE FUNCTION media.assert_playback_session_authority_v1(
  p_tenant_id uuid,p_source_action_id uuid,p_session_id uuid,
  p_site_id text,p_deployment_epoch bigint
) RETURNS TABLE(
  provider_id text,profile_id text,session_media_kind text
)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  source_action media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
BEGIN
  -- Canonical runtime order begins action -> session -> lifecycle.
  SELECT candidate.* INTO source_action
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_source_action_id
   FOR KEY SHARE;
  SELECT candidate.* INTO session_row
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id
   FOR KEY SHARE;
  SELECT candidate.* INTO lifecycle_row
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.session_id=p_session_id
   FOR KEY SHARE;
  IF source_action.id IS NULL OR session_row.id IS NULL
     OR lifecycle_row.session_id IS NULL
     OR source_action.session_id<>p_session_id
     OR session_row.source_action_id<>p_source_action_id
     OR source_action.state<>'completed'
     OR source_action.result_document->>'outcome'
          IS DISTINCT FROM 'accepted'
     OR source_action.result_document->>'reconciliation_required'
          IS DISTINCT FROM 'false'
     OR session_row.state NOT IN ('establishing','active')
     OR session_row.state IS DISTINCT FROM
          source_action.result_document->>'session_state'
     OR session_row.reconciliation_required
     OR lifecycle_row.confirmed_state<>'active'
     OR lifecycle_row.site_id<>p_site_id
     OR lifecycle_row.deployment_epoch<>p_deployment_epoch
     OR lifecycle_row.provider_id<>session_row.provider_id
     OR lifecycle_row.profile_id<>session_row.profile_id THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback session authority fence conflict';
  END IF;
  RETURN QUERY SELECT session_row.provider_id,session_row.profile_id,
    session_row.media_kind;
END
$function$;

-- The 070 JIT helper is intentionally private and large. Rewrite only the two
-- predecessor-pinned authority predicates, and fail closed if their exact
-- multiplicity has drifted. The function identity, body outside these two
-- predicates, SECURITY DEFINER mode, hardened settings and ACL remain intact.
DO $rewrite_jit_authority$
DECLARE
  function_oid pg_catalog.regprocedure:=
    'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure;
  original_source text;
  original_source_sha256 text;
  function_definition text;
  old_fragment constant text:=
    '    OR session_row.state<>''active'' OR session_row.reconciliation_required';
  new_fragment constant text:=
    '    OR source_action_row.result_document->>''reconciliation_required'''||
    E'\n         IS DISTINCT FROM ''false'''||
    E'\n    OR session_row.state NOT IN (''establishing'',''active'')'||
    E'\n    OR session_row.state IS DISTINCT FROM'||
    E'\n         source_action_row.result_document->>''session_state'''||
    E'\n    OR session_row.reconciliation_required';
  occurrence_count integer;
BEGIN
  SELECT procedure.prosrc INTO STRICT original_source
    FROM pg_catalog.pg_proc AS procedure
   WHERE procedure.oid=function_oid;
  original_source_sha256:=pg_catalog.encode(extensions.digest(
    pg_catalog.convert_to(original_source,'UTF8'),'sha256'
  ),'hex');
  IF original_source_sha256<>
       '08cdbcdced1960adff2981beddc7d0b6c59a78db39356aabb340e7d6a01742e3' THEN
    RAISE EXCEPTION
      '077 refuses drifted JIT v2 source digest: %',
      original_source_sha256;
  END IF;
  function_definition:=pg_catalog.pg_get_functiondef(function_oid);
  occurrence_count:=(
    pg_catalog.length(function_definition)-
    pg_catalog.length(pg_catalog.replace(
      function_definition,old_fragment,''
    ))
  )/pg_catalog.length(old_fragment);
  IF occurrence_count<>2 THEN
    RAISE EXCEPTION
      '077 refuses drifted JIT authority predicate count: %',
      occurrence_count;
  END IF;
  function_definition:=pg_catalog.replace(
    function_definition,old_fragment,new_fragment
  );
  EXECUTE function_definition;
END
$rewrite_jit_authority$;

CREATE OR REPLACE FUNCTION media.assert_playback_event_authority_v1(
  p_tenant_id uuid,p_source_action_id uuid,p_session_id uuid,
  p_site_id text,p_deployment_epoch bigint,p_event_type text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=''
AS $function$
DECLARE
  source_action media.session_actions%ROWTYPE;
  session_row media.sessions%ROWTYPE;
  lifecycle_row media.session_lifecycle%ROWTYPE;
BEGIN
  SELECT candidate.* INTO source_action FROM media.session_actions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_source_action_id
   FOR KEY SHARE;
  SELECT candidate.* INTO session_row FROM media.sessions AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.id=p_session_id
   FOR KEY SHARE;
  SELECT candidate.* INTO lifecycle_row FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id=private.current_deployment_id()
     AND candidate.tenant_id=p_tenant_id AND candidate.session_id=p_session_id
   FOR KEY SHARE;
  IF source_action.id IS NULL OR session_row.id IS NULL
     OR lifecycle_row.session_id IS NULL
     OR source_action.session_id<>p_session_id
     OR session_row.source_action_id<>p_source_action_id
     OR source_action.state<>'completed'
     OR source_action.result_document->>'outcome'
          IS DISTINCT FROM 'accepted'
     OR source_action.result_document->>'reconciliation_required'
          IS DISTINCT FROM 'false'
     OR session_row.state NOT IN ('establishing','active')
     OR session_row.state IS DISTINCT FROM
          source_action.result_document->>'session_state'
     OR session_row.reconciliation_required
     OR lifecycle_row.site_id<>p_site_id
     OR lifecycle_row.deployment_epoch<>p_deployment_epoch
     OR lifecycle_row.provider_id<>session_row.provider_id
     OR lifecycle_row.profile_id<>session_row.profile_id
     OR (p_event_type='playback_started'
       AND lifecycle_row.confirmed_state<>'active')
     OR (p_event_type IN ('playback_completed','playback_failed')
       AND lifecycle_row.confirmed_state NOT IN ('active','ended')) THEN
    RAISE EXCEPTION USING ERRCODE='23514',
      MESSAGE='playback event session authority fence conflict';
  END IF;
END
$function$;

REVOKE ALL ON FUNCTION
  media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint),
  media.claim_playback_operation_with_jit_grant_v2(
    uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,
    bytea,text
  ),
  media.assert_playback_event_authority_v1(
    uuid,uuid,uuid,text,bigint,text
  )
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

RESET ROLE;

DO $postflight$
DECLARE
  session_source text;
  jit_source text;
  jit_source_sha256 text;
  event_source text;
  fragment constant text:=
    'session_row.state NOT IN (''establishing'',''active'')';
  equality_fragment constant text:=
    'session_row.state IS DISTINCT FROM';
  occurrence_count integer;
BEGIN
  SELECT procedure.prosrc INTO STRICT session_source
    FROM pg_catalog.pg_proc AS procedure
   WHERE procedure.oid=
    'media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)'::pg_catalog.regprocedure;
  SELECT procedure.prosrc INTO STRICT jit_source
    FROM pg_catalog.pg_proc AS procedure
   WHERE procedure.oid=
    'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)'::pg_catalog.regprocedure;
  SELECT procedure.prosrc INTO STRICT event_source
    FROM pg_catalog.pg_proc AS procedure
   WHERE procedure.oid=
    'media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)'::pg_catalog.regprocedure;
  jit_source_sha256:=pg_catalog.encode(extensions.digest(
    pg_catalog.convert_to(jit_source,'UTF8'),'sha256'
  ),'hex');

  occurrence_count:=(
    pg_catalog.length(jit_source)-
    pg_catalog.length(pg_catalog.replace(jit_source,fragment,''))
  )/pg_catalog.length(fragment);
  IF occurrence_count<>2
     OR jit_source_sha256=
          '08cdbcdced1960adff2981beddc7d0b6c59a78db39356aabb340e7d6a01742e3'
     OR pg_catalog.strpos(
          session_source,'session_row.state<>''active'''
        )<>0
     OR pg_catalog.strpos(jit_source,'session_row.state<>''active''')<>0
     OR pg_catalog.strpos(event_source,'session_row.state<>''active''')<>0
     OR pg_catalog.strpos(session_source,fragment)=0
     OR pg_catalog.strpos(event_source,fragment)=0
     OR pg_catalog.strpos(session_source,equality_fragment)=0
     OR pg_catalog.strpos(jit_source,equality_fragment)=0
     OR pg_catalog.strpos(event_source,equality_fragment)=0
     OR pg_catalog.strpos(
          session_source,
          'result_document->>''reconciliation_required'''
        )=0
     OR pg_catalog.strpos(
          jit_source,
          'result_document->>''reconciliation_required'''
        )=0
     OR pg_catalog.strpos(
          event_source,
          'result_document->>''reconciliation_required'''
        )=0
     OR pg_catalog.strpos(
          event_source,
          'lifecycle_row.provider_id<>session_row.provider_id'
        )=0
     OR pg_catalog.strpos(
          event_source,
          'lifecycle_row.profile_id<>session_row.profile_id'
        )=0 THEN
    RAISE EXCEPTION '077 playback authority source postcondition failed';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM (VALUES
        (
          'media.assert_playback_session_authority_v1(uuid,uuid,uuid,text,bigint)',
          false,1,ARRAY['search_path=""']::text[]
        ),
        (
          'media.claim_playback_operation_with_jit_grant_v2(uuid,text,bigint,uuid,uuid,uuid,uuid,bytea,uuid,bytea,text,integer,bytea,text)',
          true,2,ARRAY['search_path=""','TimeZone=UTC']::text[]
        ),
        (
          'media.assert_playback_event_authority_v1(uuid,uuid,uuid,text,bigint,text)',
          false,1,ARRAY['search_path=""']::text[]
        )
      ) AS expected(signature,is_definer,config_count,required_config)
      LEFT JOIN pg_catalog.pg_proc AS procedure
        ON procedure.oid=pg_catalog.to_regprocedure(expected.signature)
      LEFT JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid=procedure.proowner
     WHERE procedure.oid IS NULL
        OR owner_role.rolname IS DISTINCT FROM 'owner_media'
        OR procedure.prokind IS DISTINCT FROM 'f'
        OR procedure.provolatile IS DISTINCT FROM 'v'
        OR procedure.prosecdef IS DISTINCT FROM expected.is_definer
        OR pg_catalog.cardinality(procedure.proconfig)
             IS DISTINCT FROM expected.config_count
        OR NOT procedure.proconfig @> expected.required_config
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
    RAISE EXCEPTION '077 playback authority postcondition failed';
  END IF;
END
$postflight$;

COMMIT;
