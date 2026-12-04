\set ON_ERROR_STOP on

-- Real N-1 authority chain. Migration 069 deliberately does not synthesize a
-- CDR from XMS lifecycle/quality history; an authority-bound CDR receipt or
-- finality claim remains a new explicit boundary. Concrete source
-- authentication is not established by this fixture.
\ir media-session-telemetry-upgrade-fixture.sql

BEGIN;
DO $fixture_check$
BEGIN
  IF (SELECT count(*) FROM media.sessions
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND id='a6680000-0000-4000-8000-000000000013')<>1
     OR (SELECT count(*) FROM media.session_attempts
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND id='a6680000-0000-4000-8000-000000000014')<>1
     OR (SELECT count(*) FROM media.xms_session_bindings
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND session_id='a6680000-0000-4000-8000-000000000013'
         AND version=5
         AND binding_document#>>'{session,site_id}'='site-primary'
         AND (binding_document#>>'{session,deployment_epoch}')::bigint=7)<>1
     OR (SELECT count(*) FROM media.session_lifecycle
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND session_id='a6680000-0000-4000-8000-000000000013'
         AND confirmed_state='active')<>1 THEN
    RAISE EXCEPTION '069 N-1 authority fixture is not exact';
  END IF;
END
$fixture_check$;
COMMIT;

