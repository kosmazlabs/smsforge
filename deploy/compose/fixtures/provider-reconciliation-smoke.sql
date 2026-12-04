\set ON_ERROR_STOP on

SELECT (
    :'fixture_environment' IN ('local', 'ci')
    AND :'real_send_enabled' = 'false'
    AND :'deployment_id' = '30000000-0000-4000-8000-000000000001'
    AND :'tenant_id' = '40000000-0000-4000-8000-00000000000a'
    AND :'provider_id' = 'f2000000-0000-4000-8000-000000000001'
) AS fixture_scope_valid
\gset
\if :fixture_scope_valid
\else
\echo fixture_scope_invalid
\quit 74
\endif

SELECT pg_catalog.pg_try_advisory_lock(
    pg_catalog.hashtextextended('sms-local-provider-reconciliation-smoke-v1', 0)
) AS acquired
\gset

\if :acquired
BEGIN;
SELECT pg_catalog.set_config('app.deployment_id', :'deployment_id', true);
SELECT pg_catalog.set_config('app.tenant_id', :'tenant_id', true);
SELECT pg_catalog.set_config('app.actor_id', :'actor_id', true);
SELECT pg_catalog.set_config('app.request_id', :'message_id', true);

-- Privileged LOCAL/CI fixture setup only. Runtime reconciliation below this
-- boundary is performed by the composed provider-gateway data plane.
INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, destination_token,
    encrypted_destination_ref, encrypted_body_ref, message_class,
    encoding, encoded_units, segments, state, state_version,
    deployment_epoch, duplicate_policy, request_hash, client_reference,
    route_id, provider_id, accepted_at, updated_at
) VALUES (
    :'deployment_id'::uuid, :'tenant_id'::uuid, :'message_id'::uuid,
    pg_catalog.decode(:'request_hash', 'hex'),
    'enc://local/reconciliation/destination',
    'enc://local/reconciliation/body', 'transactional',
    'gsm7', 20, 1, 'DISPATCH_READY', 0, 1,
    'prefer_no_duplicate', pg_catalog.decode(:'request_hash', 'hex'),
    'local-provider-reconciliation-smoke', 'local.reconciliation',
    :'provider_id', :'fixture_at'::timestamptz, :'fixture_at'::timestamptz
);

SELECT (
    EXISTS (
        SELECT 1
          FROM messaging.messages AS message
         WHERE message.deployment_id = :'deployment_id'::uuid
           AND message.tenant_id = :'tenant_id'::uuid
           AND message.id = :'message_id'::uuid
           AND message.state = 'DISPATCH_READY'
           AND message.state_version = 0
           AND message.provider_id = :'provider_id'
           AND message.route_id = 'local.reconciliation'
           AND message.request_hash = pg_catalog.decode(:'request_hash', 'hex')
    )
    AND EXISTS (
        SELECT 1
          FROM messaging.message_status_history AS history
         WHERE history.deployment_id = :'deployment_id'::uuid
           AND history.tenant_id = :'tenant_id'::uuid
           AND history.message_id = :'message_id'::uuid
           AND history.from_state IS NULL
           AND history.to_state = 'DISPATCH_READY'
           AND history.state_version = 0
    )
) AS fixture_valid
\gset
\if :fixture_valid
COMMIT;
SELECT 'fixture_backend=' || pg_catalog.pg_backend_pid()::text;
SELECT 'fixture_ready';
SELECT pg_catalog.pg_sleep(:'hold_seconds'::double precision);
\else
ROLLBACK;
\echo fixture_invalid
\quit 76
\endif
\else
\echo fixture_busy
\quit 75
\endif
