BEGIN;
-- F1c: install only after the pinned GoTrue migrations. We do not create
-- substitute auth tables, expose password digests, or grant runtime DML.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
DO $$
BEGIN
    IF to_regclass('auth.sessions') IS NULL OR to_regclass('auth.mfa_factors') IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='run pinned GoTrue migrations before IAM session liveness migration';
    END IF;
END;
$$;

GRANT REFERENCES ON TABLE auth.users TO owner_iam;
GRANT USAGE ON SCHEMA auth TO owner_iam;
GRANT CREATE ON SCHEMA iam TO owner_iam;
SET LOCAL ROLE owner_iam;
CREATE TABLE iam.subject_security_state (
    user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON UPDATE RESTRICT ON DELETE CASCADE,
    credentials_changed_at timestamptz,
    password_change_required boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT subject_security_state_times CHECK (
        (credentials_changed_at IS NULL OR isfinite(credentials_changed_at)) AND isfinite(updated_at)
    )
);
ALTER TABLE iam.subject_security_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.subject_security_state FORCE ROW LEVEL SECURITY;
COMMENT ON TABLE iam.subject_security_state IS
    'Global Auth-subject security epoch and first-password setup gate; no tenant grants, hashes, passwords or tokens';
RESET ROLE;
REVOKE CREATE ON SCHEMA iam FROM owner_iam;
REVOKE REFERENCES ON TABLE auth.users FROM owner_iam;
REVOKE USAGE ON SCHEMA auth FROM owner_iam;

GRANT USAGE ON SCHEMA auth TO app_authz_definer;
GRANT SELECT (id,created_at,banned_until,deleted_at,is_anonymous,aud,role)
    ON auth.users TO app_authz_definer;
GRANT SELECT (id,user_id,created_at,not_after,aal,factor_id)
    ON auth.sessions TO app_authz_definer;
GRANT SELECT (id,user_id,status,factor_type) ON auth.mfa_factors TO app_authz_definer;
GRANT SELECT,INSERT,UPDATE ON iam.subject_security_state TO app_authz_definer;
GRANT UPDATE (revoked_at,revoke_reason) ON iam.esign_sessions TO app_authz_definer;
GRANT CREATE ON SCHEMA private,iam TO app_authz_definer;
SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION private.auth_password_changed_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path='' AS $$
DECLARE changed_at timestamptz := clock_timestamp();
BEGIN
    -- Values are compared inside the trigger only, never copied into app state
    -- or returned. Unrelated user metadata/profile updates have no effect.
    IF NEW.encrypted_password IS NOT DISTINCT FROM OLD.encrypted_password THEN RETURN NEW; END IF;
    INSERT INTO iam.subject_security_state(user_id,credentials_changed_at,password_change_required,updated_at)
    VALUES (NEW.id,changed_at,false,changed_at)
    ON CONFLICT (user_id) DO UPDATE SET
        credentials_changed_at=greatest(iam.subject_security_state.credentials_changed_at,EXCLUDED.credentials_changed_at),
        password_change_required=false,updated_at=EXCLUDED.updated_at;
    UPDATE iam.bff_sessions s SET revoked_at=greatest(changed_at,s.issued_at),revocation_reason='password_changed'
    WHERE s.subject_id=NEW.id AND s.revoked_at IS NULL;
    UPDATE iam.esign_sessions e SET revoked_at=greatest(changed_at,e.verified_at),revoke_reason='password_changed'
    WHERE e.user_id=NEW.id AND e.revoked_at IS NULL;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION private.auth_password_changed_v1() FROM PUBLIC,anon,authenticated,service_role,svc_control_api;

CREATE FUNCTION iam.control_auth_session_state_v1(p_subject_id uuid,p_session_id uuid,p_at timestamptz)
RETURNS TABLE(subject_id uuid,auth_session_id uuid,assurance_level text,password_change_required boolean,valid_until timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path='' AS $$
DECLARE deployment uuid := private.current_deployment_id();
BEGIN
    IF deployment IS NULL OR p_subject_id IS NULL OR p_session_id IS NULL
       OR private.current_actor_id() IS DISTINCT FROM p_subject_id THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='invalid Auth session scope';
    END IF;
    IF (isfinite(p_at) AND p_at BETWEEN statement_timestamp()-interval '5 minutes'
                                  AND statement_timestamp()+interval '30 seconds') IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid Auth session observation';
    END IF;
    RETURN QUERY
    SELECT s.user_id,s.id,coalesce(s.aal::text,'aal1'),coalesce(ss.password_change_required,false),
           least(s.not_after,s.created_at+interval '24 hours')
    FROM auth.sessions s
    JOIN auth.users u ON u.id=s.user_id
    JOIN iam.profiles p ON p.id=u.id AND p.status='active'
    LEFT JOIN iam.subject_security_state ss ON ss.user_id=u.id
    WHERE s.id=p_session_id AND s.user_id=p_subject_id
      AND EXISTS (SELECT 1 FROM platform.deployments d WHERE d.id=deployment AND d.status='active')
      AND u.deleted_at IS NULL AND u.is_anonymous IS DISTINCT FROM true
      AND u.aud='authenticated' AND u.role='authenticated'
      AND (u.banned_until IS NULL OR u.banned_until<=least(p_at,statement_timestamp()))
      AND isfinite(s.created_at) AND s.created_at<=statement_timestamp()+interval '30 seconds'
      AND s.created_at+interval '24 hours'>greatest(p_at,statement_timestamp())
      AND (s.not_after IS NULL OR (isfinite(s.not_after) AND s.not_after>greatest(p_at,statement_timestamp())))
      AND (ss.credentials_changed_at IS NULL OR s.created_at>ss.credentials_changed_at)
      AND (coalesce(s.aal::text,'aal1')='aal1' OR (s.aal::text='aal2' AND EXISTS (
          SELECT 1 FROM auth.mfa_factors f WHERE f.id=s.factor_id AND f.user_id=s.user_id
              AND f.status::text='verified' AND f.factor_type::text IN ('totp','phone')
      )))
    LIMIT 1;
END;
$$;
REVOKE ALL ON FUNCTION iam.control_auth_session_state_v1(uuid,uuid,timestamptz)
    FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION iam.control_auth_session_state_v1(uuid,uuid,timestamptz) TO svc_control_api;
RESET ROLE;
REVOKE CREATE ON SCHEMA private,iam FROM app_authz_definer;

-- GoTrue retains ownership of its schema. Its ordinary UPDATE triggers this
-- narrow epoch bridge; app roles cannot UPDATE auth.users or forge the event.
CREATE TRIGGER sms_auth_password_changed_v1
AFTER UPDATE OF encrypted_password ON auth.users FOR EACH ROW
EXECUTE FUNCTION private.auth_password_changed_v1();

GRANT SELECT(user_id,tenant_id) ON iam.memberships TO app_audit_definer;
GRANT SELECT(user_id,deployment_id) ON iam.platform_memberships TO app_audit_definer;
GRANT SELECT(id,deployment_id) ON platform.tenants TO app_audit_definer;
GRANT USAGE ON SCHEMA iam,platform TO app_audit_definer;
GRANT CREATE ON SCHEMA private TO app_audit_definer;
SET LOCAL ROLE app_audit_definer;
CREATE FUNCTION private.audit_subject_security_state_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path='' AS $$
DECLARE reason text;
BEGIN
    IF TG_OP='UPDATE' AND NEW.credentials_changed_at IS NOT DISTINCT FROM OLD.credentials_changed_at
       AND NEW.password_change_required IS NOT DISTINCT FROM OLD.password_change_required THEN RETURN NEW; END IF;
    reason := CASE WHEN NEW.password_change_required THEN 'first_password_required' ELSE 'password_changed' END;
    INSERT INTO audit.events(deployment_id,tenant_id,actor_type,event_type,target_type,target_id,reason_code,metadata)
    SELECT d.deployment_id,NULL,'system','auth.subject_security_changed','auth_user',NEW.user_id,reason,
           jsonb_build_object('password_change_required',NEW.password_change_required)
    FROM (
        SELECT t.deployment_id FROM iam.memberships m JOIN platform.tenants t ON t.id=m.tenant_id WHERE m.user_id=NEW.user_id
        UNION SELECT pm.deployment_id FROM iam.platform_memberships pm WHERE pm.user_id=NEW.user_id
    ) d;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION private.audit_subject_security_state_v1() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_subject_security_state_v1() TO owner_iam;
RESET ROLE;
REVOKE CREATE ON SCHEMA private FROM app_audit_definer;
SET LOCAL ROLE owner_iam;
CREATE TRIGGER subject_security_state_audit AFTER INSERT OR UPDATE ON iam.subject_security_state
FOR EACH ROW EXECUTE FUNCTION private.audit_subject_security_state_v1();
RESET ROLE;
COMMIT;
