\set ON_ERROR_STOP on
BEGIN;

-- Verify least-privilege boundary for svc_ingest: ONLY the 5 narrow request-auth
-- verification RPCs are executable; all 7 mint/rotate/revoke/list RPCs remain denied.
DO $$
DECLARE
    allowed_fn text;
    denied_fn text;
BEGIN
    FOREACH allowed_fn IN ARRAY ARRAY[
        'iam.control_auth_session_state_v1(uuid,uuid,timestamptz)',
        'iam.control_bff_session_find_v2(bytea)',
        'iam.control_api_key_find_v2(text)',
        'iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)',
        'iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)'
    ] LOOP
        IF NOT pg_catalog.has_function_privilege('svc_ingest', allowed_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'svc_ingest missing required auth verify privilege on %', allowed_fn;
        END IF;
        IF pg_catalog.has_function_privilege('public', allowed_fn, 'EXECUTE')
           OR pg_catalog.has_function_privilege('anon', allowed_fn, 'EXECUTE')
           OR pg_catalog.has_function_privilege('authenticated', allowed_fn, 'EXECUTE')
           OR pg_catalog.has_function_privilege('service_role', allowed_fn, 'EXECUTE')
           OR pg_catalog.has_function_privilege('svc_billing', allowed_fn, 'EXECUTE')
           OR pg_catalog.has_function_privilege('svc_routing', allowed_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'unexpected EXECUTE privilege on %', allowed_fn;
        END IF;
    END LOOP;

    FOREACH denied_fn IN ARRAY ARRAY[
        'iam.control_bff_session_create_v2(bytea,bytea,uuid,uuid,timestamptz,timestamptz)',
        'iam.control_bff_session_rotate_v2(bytea,bytea,bytea,timestamptz,timestamptz)',
        'iam.control_bff_session_revoke_v2(bytea,timestamptz,text)',
        'iam.control_bff_session_revoke_subject_v2(uuid,timestamptz,text)',
        'iam.control_list_active_memberships_v2(uuid,timestamptz)',
        'iam.control_api_key_create_v2(uuid,uuid,uuid,text,bytea,integer,text[],text[],uuid,timestamptz,timestamptz,timestamptz)',
        'iam.control_api_key_revoke(uuid,timestamptz)'
    ] LOOP
        IF pg_catalog.has_function_privilege('svc_ingest', denied_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'svc_ingest must NOT have EXECUTE privilege on mutation/list RPC %', denied_fn;
        END IF;
    END LOOP;
END;
$$;

ROLLBACK;
\echo '083 svc_ingest narrow auth verification privilege boundary: passed'
