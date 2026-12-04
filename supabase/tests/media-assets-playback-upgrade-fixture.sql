\set ON_ERROR_STOP on

-- Real 069 authority state. Migration 070 must preserve this active session
-- and must not infer assets, grants, playback facts, CDRs or financial rows.
\ir media-cdr-finality-upgrade-fixture.sql

BEGIN;
DO $fixture_check$
BEGIN
  IF (SELECT count(*) FROM media.sessions
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND id='a6680000-0000-4000-8000-000000000013'
         AND state='active' AND media_kind='audio')<>1
     OR (SELECT count(*) FROM media.session_actions
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND id='a6680000-0000-4000-8000-000000000012'
         AND state='completed'
         AND result_document->>'outcome'='accepted')<>1
     OR (SELECT count(*) FROM media.session_lifecycle
       WHERE deployment_id='30000000-0000-4000-8000-000000000001'
         AND tenant_id='40000000-0000-4000-8000-00000000000a'
         AND session_id='a6680000-0000-4000-8000-000000000013'
         AND confirmed_state='active' AND site_id='site-primary'
         AND deployment_epoch=7)<>1
     OR (SELECT count(*) FROM media.cdr_records)<>0
     OR (SELECT count(*) FROM media.cdr_lineage_heads)<>0 THEN
    RAISE EXCEPTION '070 N-1 authority fixture is not exact';
  END IF;
END
$fixture_check$;
COMMIT;
