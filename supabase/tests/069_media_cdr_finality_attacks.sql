\set ON_ERROR_STOP on
\ir media-cdr-finality-upgrade-fixture.sql

BEGIN;

SELECT set_config('app.deployment_id','30000000-0000-4000-8000-000000000001',true),
       set_config('app.tenant_id','40000000-0000-4000-8000-00000000000a',true),
       set_config('app.actor_id','95000000-0000-4000-8000-00000000000a',true),
       set_config('app.request_id','a6690000-0000-4000-8000-000000000001',true);

CREATE FUNCTION pg_temp.assert_true(value boolean,description text)
RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  IF value IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'assertion failed: %',description;
  END IF;
END
$function$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text,expected text,description text)
RETURNS void LANGUAGE plpgsql AS $function$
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

CREATE FUNCTION pg_temp.cdr_input(
  event_value uuid,record_value uuid,token_value text,semantic_value text,
  artifact_value text,finality_value text,parent_value uuid,
  occurred_value text,authentication_value uuid,evidence_value uuid
) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $function$
  SELECT jsonb_build_object(
    'schema_version',1,
    'deployment_id','30000000-0000-4000-8000-000000000001',
    'tenant_id','40000000-0000-4000-8000-00000000000a',
    'session_id','a6680000-0000-4000-8000-000000000013',
    'event_id',event_value,'cdr_record_id',record_value,
    'provider_record_identity_token',token_value,
    'vendor_semantic_sha256',semantic_value,
    'source_artifact_sha256',artifact_value,'finality',finality_value,
    'correction_of',to_jsonb(parent_value),
    'provider_occurred_at',occurred_value,
    'authentication_evidence_id',authentication_value,
    'cdr_evidence_id',evidence_value
  )
$function$;

CREATE TEMP TABLE m69_time(value text NOT NULL) ON COMMIT DROP;
INSERT INTO m69_time
SELECT to_char(statement_timestamp()-interval '1 minute',
               'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
GRANT SELECT ON m69_time TO svc_media_gateway,owner_media;

CREATE TEMP TABLE m69_finance_before ON COMMIT DROP AS
SELECT (SELECT count(*) FROM billing.ledger_transactions) AS ledger_count,
       (SELECT count(*) FROM billing.wallet_holds) AS hold_count,
       (SELECT count(*) FROM billing.provider_cdrs) AS provider_cdr_count;

SELECT pg_temp.assert_true(
  (SELECT count(*)=2 AND bool_and(relation.relrowsecurity
       AND relation.relforcerowsecurity AND role.rolname='owner_media')
     FROM pg_class AS relation
     JOIN pg_namespace AS namespace ON namespace.oid=relation.relnamespace
     JOIN pg_roles AS role ON role.oid=relation.relowner
    WHERE namespace.nspname='media'
      AND relation.relname IN ('cdr_records','cdr_lineage_heads')),
  'both CDR tables are owner_media FORCE RLS');

SELECT pg_temp.assert_true(
  NOT has_function_privilege('svc_media_gateway',
    'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
    'EXECUTE')
  AND has_function_privilege('owner_media',
    'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
    'EXECUTE')
  AND has_function_privilege('svc_media_gateway',
    'media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)',
    'EXECUTE')
  AND has_function_privilege('svc_billing',
    'media.lookup_session_cdr_v1(uuid,uuid,uuid)','EXECUTE')
  AND has_function_privilege('svc_archive',
    'media.lookup_session_cdrs_v1(uuid,uuid)','EXECUTE')
  AND NOT has_function_privilege('svc_billing',
    'media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)',
    'EXECUTE')
  AND NOT has_function_privilege('authenticated',
    'media.lookup_session_cdrs_v1(uuid,uuid)','EXECUTE')
  AND NOT has_table_privilege('svc_media_gateway','media.cdr_records','SELECT')
  AND NOT has_table_privilege('svc_billing','media.cdr_records','SELECT')
  AND NOT has_table_privilege('svc_archive','media.cdr_lineage_heads','SELECT'),
  'raw write primitive is owner-only, read RPCs are narrow and tables private');

SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
  (SELECT collection_document=jsonb_build_object(
     'schema_version',1,
     'deployment_id','30000000-0000-4000-8000-000000000001',
     'tenant_id','40000000-0000-4000-8000-00000000000a',
     'session_id','a6680000-0000-4000-8000-000000000013',
     'record_count',0,'root_count',0,'head_count',0,
     'records','[]'::jsonb,'lineages','[]'::jsonb)
   FROM media.lookup_session_cdrs_v1(
     '40000000-0000-4000-8000-00000000000a',
     'a6680000-0000-4000-8000-000000000013')),
  'empty collection is one complete bounded document');

SELECT pg_temp.assert_sqlstate(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a6680000-0000-4000-8000-000000000013',
    'a6690000-0000-4000-8000-000000000008',
    'a6690000-0000-4000-8000-000000000009','{}'::jsonb)$sql$,
  '42501','gateway cannot bypass completed-playback final CDR authority');
RESET ROLE;

SET LOCAL ROLE owner_media;
CREATE TEMP TABLE m69_provisional ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000010',
  'a6690000-0000-4000-8000-000000000011',
  pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000010',
    'a6690000-0000-4000-8000-000000000011',
    'tok_cdr_provisional_069',repeat('11',32),repeat('12',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000012'));

RESET ROLE;
SELECT pg_temp.assert_true(
  (SELECT decision='applied'
       AND media.jsonb_key_count(record_document)=23
       AND record_document->>'event_id'=
             'a6690000-0000-4000-8000-000000000010'
       AND record_document->>'cdr_record_id'=
             'a6690000-0000-4000-8000-000000000011'
       AND record_document->'root_final_record_id'='null'::jsonb
       AND record_document->'correction_sequence'='null'::jsonb
       AND collection_document->>'record_count'='1'
       AND collection_document->>'root_count'='0'
       AND collection_document->>'head_count'='0'
       AND collection_document->'lineages'='[]'::jsonb
   FROM m69_provisional),
  'provisional is durable but outside finality lineages');

SELECT pg_temp.assert_true(
  (SELECT aggregate_type='media_cdr'
       AND aggregate_id='a6680000-0000-4000-8000-000000000013'
       AND topic='media.cdr_received.v1'
       AND partition_key=
         '40000000-0000-4000-8000-00000000000a:a6680000-0000-4000-8000-000000000013'
       AND deployment_epoch=7
       AND media.jsonb_key_count(convert_from(payload,'UTF8')::jsonb)=11
       AND media.jsonb_key_count(
             convert_from(payload,'UTF8')::jsonb->'payload')=17
       AND convert_from(payload,'UTF8')::jsonb->>'event_id'=
             'a6690000-0000-4000-8000-000000000010'
       AND convert_from(payload,'UTF8')::jsonb->>'causation_id'=
             'a6680000-0000-4000-8000-000000000016'
       AND convert_from(payload,'UTF8')::jsonb#>>'{payload,cdr_record_id}'=
             'a6690000-0000-4000-8000-000000000011'
       AND convert_from(payload,'UTF8')::jsonb#>>'{payload,ingestion_site_id}'=
             'site-primary'
       AND convert_from(payload,'UTF8')::jsonb#>>'{payload,ingestion_epoch}'='7'
   FROM messaging.outbox
   WHERE id='a6690000-0000-4000-8000-000000000010'),
  'transactional outbox has exact envelope, payload, partition and causation');

SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_true(
  (SELECT decision='replay'
       AND record_document=(SELECT record_document FROM m69_provisional)
   FROM media.apply_session_cdr_v1(
    '40000000-0000-4000-8000-00000000000a','site-primary',7,
    'a6680000-0000-4000-8000-000000000013',
    'a6690000-0000-4000-8000-000000000010',
    'a6690000-0000-4000-8000-000000000011',
    pg_temp.cdr_input(
      'a6690000-0000-4000-8000-000000000010',
      'a6690000-0000-4000-8000-000000000011',
      'tok_cdr_provisional_069',repeat('11',32),repeat('12',32),
      'provisional',NULL,(SELECT value FROM m69_time),
      'a6680000-0000-4000-8000-000000000045',
      'a6690000-0000-4000-8000-000000000012'))),
  'exact replay preserves first durable record and received time');

RESET ROLE;
SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
 (SELECT record_document->>'cdr_record_id'=
            'a6690000-0000-4000-8000-000000000011'
      AND record_document->>'tenant_id'=
            '40000000-0000-4000-8000-00000000000a'
  FROM media.lookup_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000011')),
 'svc_billing can execute the durable single-record handoff lookup');
RESET ROLE;
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true(
 (SELECT collection_document->>'record_count'='1'
      AND collection_document#>>'{records,0,cdr_record_id}'=
            'a6690000-0000-4000-8000-000000000011'
  FROM media.lookup_session_cdrs_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013')),
 'svc_archive can execute the complete collection handoff lookup');
RESET ROLE;
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000010',
   'a6690000-0000-4000-8000-000000000011',%L::jsonb)$sql$,
  pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000010',
    'a6690000-0000-4000-8000-000000000011',
    'tok_cdr_provisional_069',repeat('13',32),repeat('12',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000012')::text),
  '23514','same event/record candidate with changed content collides');

SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_true(
  (SELECT decision='replay'
       AND record_document->>'event_id'=
             'a6690000-0000-4000-8000-000000000010'
       AND record_document->>'cdr_record_id'=
             'a6690000-0000-4000-8000-000000000011'
       AND record_document->>'source_artifact_sha256'=repeat('12',32)
       AND record_document->>'cdr_evidence_id'=
             'a6690000-0000-4000-8000-000000000012'
   FROM media.apply_session_cdr_v1(
    '40000000-0000-4000-8000-00000000000a','stale-site',999,
    'a6680000-0000-4000-8000-000000000013',
    'a6690000-0000-4000-8000-000000000013',
    'a6690000-0000-4000-8000-000000000014',
    pg_temp.cdr_input(
      'a6690000-0000-4000-8000-000000000013',
      'a6690000-0000-4000-8000-000000000014',
      'tok_cdr_provisional_069',repeat('11',32),repeat('14',32),
      'provisional',NULL,(SELECT value FROM m69_time),
      'a6680000-0000-4000-8000-000000000045',
      'a6690000-0000-4000-8000-000000000015'))),
  'provider semantic replay ignores new receipt provenance and binding fence');

RESET ROLE;
SELECT pg_temp.assert_true(
 NOT EXISTS (SELECT 1 FROM media.cdr_records
   WHERE event_id='a6690000-0000-4000-8000-000000000013'
      OR cdr_record_id='a6690000-0000-4000-8000-000000000014')
 AND NOT EXISTS (SELECT 1 FROM media.identity_registry WHERE identity_id IN(
   'a6690000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000014'))
 AND NOT EXISTS (SELECT 1 FROM messaging.outbox
   WHERE id='a6690000-0000-4000-8000-000000000013'),
 'provider semantic replay does not register candidate provenance identities');
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000016',
   'a6690000-0000-4000-8000-000000000017',%L::jsonb)$sql$,
  pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000016',
    'a6690000-0000-4000-8000-000000000017',
    'tok_cdr_provisional_069',repeat('16',32),repeat('17',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000018')::text),
  '23514','provider identity with changed semantic hash conflicts');

SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000019',
   'a6690000-0000-4000-8000-000000000020',%L::jsonb)$sql$,
  (pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000019',
    'a6690000-0000-4000-8000-000000000020',
    'tok_cdr_sensitive_069',repeat('19',32),repeat('20',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000021')||
      jsonb_build_object('duration_seconds',60))::text),
  '22023','contract-extra duration is rejected before SQL');

SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000022',
   'a6690000-0000-4000-8000-000000000023',%L::jsonb)$sql$,
  jsonb_set(pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000022',
    'a6690000-0000-4000-8000-000000000023',
    'tok_cdr_nanotime_069',repeat('22',32),repeat('23',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000024'),
    '{provider_occurred_at}',
    to_jsonb(replace((SELECT value FROM m69_time),'Z','000Z')))::text),
  '22023','non-microsecond provider timestamp is rejected');

SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-000000000027',
   'a6690000-0000-4000-8000-000000000028',%L::jsonb)$sql$,
  jsonb_set(pg_temp.cdr_input(
    'a6690000-0000-4000-8000-000000000027',
    'a6690000-0000-4000-8000-000000000028',
    'tok_cdr_schema_type_069',repeat('27',32),repeat('28',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-000000000029'),
    '{schema_version}','"1"'::jsonb)::text),
  '22023','string schema_version is rejected before table constraints');

SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-00000000002a',
   'a6690000-0000-4000-8000-00000000002b',%L::jsonb)$sql$,
  jsonb_set(pg_temp.cdr_input(
    'a6690000-0000-4000-8000-00000000002a',
    'a6690000-0000-4000-8000-00000000002b',
    'tok_cdr_null_hash_069',repeat('2a',32),repeat('2b',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6690000-0000-4000-8000-00000000002c'),
    '{source_artifact_sha256}','null'::jsonb)::text),
  '22023','JSON null source artifact hash is rejected fail closed');

SELECT pg_temp.assert_sqlstate(format(
  $sql$SELECT * FROM media.apply_session_cdr_v1(
   '40000000-0000-4000-8000-00000000000a','site-primary',7,
   'a6680000-0000-4000-8000-000000000013',
   'a6690000-0000-4000-8000-00000000002d',
   'a6690000-0000-4000-8000-00000000002e',%L::jsonb)$sql$,
  pg_temp.cdr_input(
    'a6690000-0000-4000-8000-00000000002d',
    'a6690000-0000-4000-8000-00000000002e',
    'tok_cdr_evidence_alias_069',repeat('2d',32),repeat('2e',32),
    'provisional',NULL,(SELECT value FROM m69_time),
    'a6680000-0000-4000-8000-000000000045',
    'a6680000-0000-4000-8000-000000000045')::text),
  '22023','authentication and CDR evidence identities must be distinct');

SAVEPOINT m69_combined_identity;
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_true(
 (SELECT decision='applied' FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000025',
  'a6690000-0000-4000-8000-000000000025',
  pg_temp.cdr_input(
   'a6690000-0000-4000-8000-000000000025',
   'a6690000-0000-4000-8000-000000000025',
   'tok_cdr_combined_uuid_069',repeat('25',32),repeat('26',32),
   'provisional',NULL,(SELECT value FROM m69_time),
   'a6680000-0000-4000-8000-000000000045',
   'a6690000-0000-4000-8000-000000000026'))),
 'event and CDR record UUID may share one combined registered identity');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT identity_kind='cdr_event_record' FROM media.identity_registry
   WHERE identity_id='a6690000-0000-4000-8000-000000000025'),
 'equal event/record UUID is registered once with combined kind');
ROLLBACK TO SAVEPOINT m69_combined_identity;
RELEASE SAVEPOINT m69_combined_identity;

SET LOCAL ROLE owner_media;
CREATE TEMP TABLE m69_final ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000013',
 'a6690000-0000-4000-8000-000000000030',
 'a6690000-0000-4000-8000-000000000031',
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000030',
  'a6690000-0000-4000-8000-000000000031','tok_cdr_final_root_069',
  repeat('30',32),repeat('31',32),'final',NULL,
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000032'));

CREATE TEMP TABLE m69_correction_a ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000013',
 'a6690000-0000-4000-8000-000000000033',
 'a6690000-0000-4000-8000-000000000034',
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000033',
  'a6690000-0000-4000-8000-000000000034','tok_cdr_correction_a_069',
  repeat('33',32),repeat('34',32),'correction',
  'a6690000-0000-4000-8000-000000000031',
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000035'));

CREATE TEMP TABLE m69_correction_b ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000013',
 'a6690000-0000-4000-8000-000000000036',
 'a6690000-0000-4000-8000-000000000037',
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000036',
  'a6690000-0000-4000-8000-000000000037','tok_cdr_correction_b_069',
  repeat('36',32),repeat('37',32),'correction',
  'a6690000-0000-4000-8000-000000000031',
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000038'));

CREATE TEMP TABLE m69_correction_c ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000013',
 'a6690000-0000-4000-8000-000000000039',
 'a6690000-0000-4000-8000-000000000040',
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000039',
  'a6690000-0000-4000-8000-000000000040','tok_cdr_correction_c_069',
  repeat('39',32),repeat('40',32),'correction',
  'a6690000-0000-4000-8000-000000000034',
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000041'));

SELECT pg_temp.assert_true(
  (SELECT collection_document->>'record_count'='5'
       AND collection_document->>'root_count'='1'
       AND collection_document->>'head_count'='2'
       AND collection_document#>>'{lineages,0,root_final_record_id}'=
             'a6690000-0000-4000-8000-000000000031'
       AND collection_document#>'{lineages,0,head_record_ids}'=
         jsonb_build_array(
          'a6690000-0000-4000-8000-000000000037',
          'a6690000-0000-4000-8000-000000000040')
   FROM m69_correction_c),
  'two branches are preserved and no winner is elected');

RESET ROLE;
SELECT pg_temp.assert_true(
  (SELECT record_document->>'root_final_record_id'=
          'a6690000-0000-4000-8000-000000000031'
       AND record_document->>'correction_sequence'='1'
   FROM m69_correction_a)
  AND (SELECT record_document->>'correction_sequence'='1'
   FROM m69_correction_b)
  AND (SELECT record_document->>'correction_sequence'='2'
   FROM m69_correction_c)
  AND (SELECT convert_from(payload,'UTF8')::jsonb->>'causation_id'=
          'a6690000-0000-4000-8000-000000000033'
       FROM messaging.outbox
      WHERE id='a6690000-0000-4000-8000-000000000039'),
  'correction depth and parent event causation are exact');

RESET ROLE;
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(format(
 $sql$SELECT * FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','stale-site',6,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000042',
  'a6690000-0000-4000-8000-000000000043',%L::jsonb)$sql$,
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000042',
  'a6690000-0000-4000-8000-000000000043','tok_cdr_stale_fence_069',
  repeat('42',32),repeat('43',32),'provisional',NULL,
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000044')::text),
 '23514','new CDR is fenced to current binding site and epoch');

SELECT pg_temp.assert_sqlstate(format(
 $sql$SELECT * FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000046',%L::jsonb)$sql$,
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000046','tok_cdr_bad_parent_069',
  repeat('45',32),repeat('46',32),'correction',
  'a6690000-0000-4000-8000-000000000011',
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000047')::text),
 '23514','provisional cannot be a correction parent');

SELECT pg_temp.assert_sqlstate(format(
 $sql$SELECT * FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000048',
  'a6690000-0000-4000-8000-000000000049',%L::jsonb)$sql$,
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000048',
  'a6690000-0000-4000-8000-000000000049','tok_cdr_self_parent_069',
  repeat('48',32),repeat('49',32),'correction',
  'a6690000-0000-4000-8000-000000000049',
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000050')::text),
 '23514','a correction cannot reference its own candidate record');

SET LOCAL ROLE owner_media;
CREATE TEMP TABLE m69_final_two ON COMMIT DROP AS
SELECT * FROM media.apply_session_cdr_v1(
 '40000000-0000-4000-8000-00000000000a','site-primary',7,
 'a6680000-0000-4000-8000-000000000013',
 'a6690000-0000-4000-8000-000000000051',
 'a6690000-0000-4000-8000-000000000052',
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000051',
  'a6690000-0000-4000-8000-000000000052',
  'tok_cdr_final_root_two_069',
  repeat('51',32),repeat('52',32),'final',NULL,
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000053'));
SELECT pg_temp.assert_true(
 (SELECT collection_document->>'record_count'='6'
      AND collection_document->>'root_count'='2'
      AND collection_document->>'head_count'='3'
      AND collection_document->'lineages'=jsonb_build_array(
       jsonb_build_object(
        'root_final_record_id','a6690000-0000-4000-8000-000000000031',
        'head_record_ids',jsonb_build_array(
         'a6690000-0000-4000-8000-000000000037',
         'a6690000-0000-4000-8000-000000000040')),
       jsonb_build_object(
        'root_final_record_id','a6690000-0000-4000-8000-000000000052',
        'head_record_ids',jsonb_build_array(
         'a6690000-0000-4000-8000-000000000052')))
  FROM m69_final_two),
 'independent final roots and every branch-preserving head are returned');
RESET ROLE;

SET LOCAL ROLE owner_messaging;
INSERT INTO messaging.outbox(
 deployment_id,tenant_id,id,aggregate_type,aggregate_id,topic,
 partition_key,payload,deployment_epoch
) VALUES(
 '30000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-00000000000a',
 'a6690000-0000-4000-8000-000000000054','campaign',
 'a6690000-0000-4000-8000-000000000055',
 'campaigns.run.requested.v1',
 '40000000-0000-4000-8000-00000000000a:a6690000-0000-4000-8000-000000000055',
 pg_catalog.convert_to('{}','UTF8'),7);
RESET ROLE;
SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_sqlstate(format(
 $sql$SELECT * FROM media.apply_session_cdr_v1(
  '40000000-0000-4000-8000-00000000000a','site-primary',7,
  'a6680000-0000-4000-8000-000000000013',
  'a6690000-0000-4000-8000-000000000054',
  'a6690000-0000-4000-8000-000000000056',%L::jsonb)$sql$,
 pg_temp.cdr_input(
  'a6690000-0000-4000-8000-000000000054',
  'a6690000-0000-4000-8000-000000000056',
  'tok_cdr_outbox_collision_069',
  repeat('54',32),repeat('56',32),'provisional',NULL,
  (SELECT value FROM m69_time),
  'a6680000-0000-4000-8000-000000000045',
  'a6690000-0000-4000-8000-000000000057')::text),
 '23514','an existing non-CDR outbox UUID collides deterministically');
RESET ROLE;
SELECT pg_temp.assert_true(
 (SELECT count(*)=1 AND bool_and(aggregate_type='campaign')
    FROM messaging.outbox
   WHERE id='a6690000-0000-4000-8000-000000000054')
 AND NOT EXISTS(SELECT 1 FROM media.cdr_records
   WHERE event_id='a6690000-0000-4000-8000-000000000054'
      OR cdr_record_id='a6690000-0000-4000-8000-000000000056')
 AND NOT EXISTS(SELECT 1 FROM media.identity_registry WHERE identity_id IN(
   'a6690000-0000-4000-8000-000000000054',
   'a6690000-0000-4000-8000-000000000056')),
 'outbox collision rolls back CDR and identity registration side effects');

SET LOCAL ROLE owner_media;
SELECT pg_temp.assert_true(
 current_setting('app.media_cdr_writer',true) IS DISTINCT FROM 'on',
 'successful apply resets the internal CDR writer capability');
SELECT set_config('app.media_cdr_writer','',true);

SELECT pg_temp.assert_sqlstate(
 $sql$INSERT INTO media.cdr_records DEFAULT VALUES$sql$,
 '42501','direct CDR insert is trigger-fenced');
SELECT pg_temp.assert_sqlstate(
 $sql$INSERT INTO media.cdr_lineage_heads DEFAULT VALUES$sql$,
 '42501','direct CDR lineage insert is trigger-fenced');
SELECT pg_temp.assert_sqlstate(
 $sql$UPDATE media.cdr_records SET finality='provisional'
       WHERE cdr_record_id='a6690000-0000-4000-8000-000000000031'$sql$,
 '55000','durable CDR is append-only');
SELECT pg_temp.assert_sqlstate(
 $sql$DELETE FROM media.cdr_records
       WHERE cdr_record_id='a6690000-0000-4000-8000-000000000031'$sql$,
 '55000','durable CDR cannot be deleted');

-- Fill the one authoritative session to its complete collection bound. Each
-- apply returns the whole collection; the 257th attempt must roll back before
-- identity or outbox insertion, never truncate the response.
DO $cap$
DECLARE
  current_count integer;
  item integer;
  event_value uuid;
  record_value uuid;
  evidence_value uuid;
  before_outbox bigint;
  after_outbox bigint;
  actual_state text;
BEGIN
  SELECT count(*) INTO current_count FROM media.cdr_records
   WHERE session_id='a6680000-0000-4000-8000-000000000013';
  FOR item IN (current_count+1)..256 LOOP
    event_value:=(
      'b6690000-0000-4000-8000-'||
      pg_catalog.lpad(pg_catalog.to_hex(item),12,'0')
    )::uuid;
    record_value:=(
      'c6690000-0000-4000-8000-'||
      pg_catalog.lpad(pg_catalog.to_hex(item),12,'0')
    )::uuid;
    evidence_value:=(
      'd6690000-0000-4000-8000-'||
      pg_catalog.lpad(pg_catalog.to_hex(item),12,'0')
    )::uuid;
    PERFORM * FROM media.apply_session_cdr_v1(
      '40000000-0000-4000-8000-00000000000a','site-primary',7,
      'a6680000-0000-4000-8000-000000000013',event_value,record_value,
      pg_temp.cdr_input(event_value,record_value,
        'tok_'||pg_catalog.md5('m69-token-'||item::text),
        pg_catalog.md5('m69-sem-a-'||item::text)||
          pg_catalog.md5('m69-sem-b-'||item::text),
        pg_catalog.md5('m69-art-a-'||item::text)||
          pg_catalog.md5('m69-art-b-'||item::text),
        'provisional',NULL,(SELECT value FROM m69_time),
        'a6680000-0000-4000-8000-000000000045',evidence_value));
  END LOOP;
  SELECT count(*) INTO before_outbox FROM messaging.outbox
   WHERE aggregate_type='media_cdr'
     AND aggregate_id='a6680000-0000-4000-8000-000000000013';
  BEGIN
    event_value:='b6690000-0000-4000-8000-000000000101';
    record_value:='c6690000-0000-4000-8000-000000000101';
    PERFORM * FROM media.apply_session_cdr_v1(
      '40000000-0000-4000-8000-00000000000a','site-primary',7,
      'a6680000-0000-4000-8000-000000000013',event_value,record_value,
      pg_temp.cdr_input(event_value,record_value,
        'tok_'||pg_catalog.md5('m69-token-overflow'),repeat('51',32),
        repeat('52',32),'provisional',NULL,(SELECT value FROM m69_time),
        'a6680000-0000-4000-8000-000000000045',
        'd6690000-0000-4000-8000-000000000101'));
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_state=RETURNED_SQLSTATE;
  END;
  SELECT count(*) INTO after_outbox FROM messaging.outbox
   WHERE aggregate_type='media_cdr'
     AND aggregate_id='a6680000-0000-4000-8000-000000000013';
  IF actual_state IS DISTINCT FROM '54000'
     OR (SELECT count(*) FROM media.cdr_records
          WHERE session_id='a6680000-0000-4000-8000-000000000013')<>256
     OR after_outbox<>before_outbox
     OR EXISTS (SELECT 1 FROM media.identity_registry
          WHERE identity_id IN (event_value,record_value)) THEN
    RAISE EXCEPTION 'assertion failed: 257th CDR was not side-effect-free 54000';
  END IF;
END
$cap$;

RESET ROLE;
SET LOCAL ROLE svc_media_gateway;
SELECT pg_temp.assert_true(
 (SELECT collection_document->>'record_count'='256'
      AND jsonb_array_length(collection_document->'records')=256
      AND collection_document->'records'=(
       SELECT jsonb_agg(record_document ORDER BY
         (record_document->>'provider_occurred_at')::timestamptz,
         (record_document->>'received_at')::timestamptz,
         (record_document->>'cdr_record_id')::uuid,
         (record_document->>'event_id')::uuid)
       FROM jsonb_array_elements(
         collection_document->'records'
       ) AS ordered(record_document)
      )
      AND octet_length(collection_document::text)<=1048576
  FROM media.lookup_session_cdrs_v1(
   '40000000-0000-4000-8000-00000000000a',
   'a6680000-0000-4000-8000-000000000013')),
 'collection at cap is complete, ordered and bounded');
RESET ROLE;

SELECT pg_temp.assert_true(
 (SELECT (ledger_count,hold_count,provider_cdr_count)=
   ((SELECT count(*) FROM billing.ledger_transactions),
    (SELECT count(*) FROM billing.wallet_holds),
    (SELECT count(*) FROM billing.provider_cdrs))
  FROM m69_finance_before),
 'CDR handoff has exactly zero ledger, wallet-hold or billing CDR writes');

ROLLBACK;

-- The fixture is persistent by design; remove only its exact IDs so the
-- concurrency suite can create the same reviewed chain independently.
BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.session_leg_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations
 WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions
 WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions
 WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents
 WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts
 WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry
 WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox
 WHERE aggregate_id='a6680000-0000-4000-8000-000000000012';
COMMIT;
