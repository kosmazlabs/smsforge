BEGIN;

-- LOCAL/CI-only, checksum-ledgered runtime fixtures. The wallet is synthetic,
-- the top-up represents no external payment, and webhook signing bytes are
-- projected by local bootstrap rather than persisted in PostgreSQL.
INSERT INTO billing.wallet_balances (
    id, deployment_id, tenant_id, currency, funded_minor, charged_minor,
    ledger_balance_minor, held_minor, version, created_by, created_reason,
    created_request_id, created_at, updated_at
) VALUES (
    '91850000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a', 'TRY',
    1000000, 0, 1000000, 0, 2,
    '70000000-0000-4000-8000-000000000004',
    'local_fixture_try_wallet',
    '91854000-0000-4000-8000-000000000001',
    '2026-01-01 10:30:00+03', '2026-01-01 10:30:00+03'
) ON CONFLICT DO NOTHING;

INSERT INTO billing.ledger_accounts (
    id, deployment_id, tenant_id, wallet_id, account_type, currency, status,
    created_by, created_reason, created_request_id, created_at
) VALUES
    ('91851000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'prepaid_liability', 'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'sms_revenue',       'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000003', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'payment_clearing',  'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000004', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'refund',            'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000005', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'tax_payable',       'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000006', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'provider_cost',      'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03'),
    ('91851000-0000-4000-8000-000000000007', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91850000-0000-4000-8000-000000000001', 'adjustment',         'TRY', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_try_account', '91854000-0000-4000-8000-000000000001', '2026-01-01 10:30:00+03')
ON CONFLICT DO NOTHING;

INSERT INTO billing.ledger_transactions (
    id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
    external_reference, currency, amount_minor, actor_id, reason_code,
    request_id, occurred_at, metadata, created_at
) VALUES (
    '91852000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91850000-0000-4000-8000-000000000001', 'top_up',
    'local-fixture-topup-a-try', 'local-fixture-no-payment-try', 'TRY',
    1000000, '70000000-0000-4000-8000-000000000004',
    'local_fixture_topup', '91854000-0000-4000-8000-000000000001',
    '2026-01-01 10:30:00+03',
    '{"fixture":true,"external_io":false,"currency":"TRY"}',
    '2026-01-01 10:30:00+03'
) ON CONFLICT DO NOTHING;

INSERT INTO billing.ledger_postings (
    id, deployment_id, tenant_id, transaction_id, account_id, currency,
    debit_minor, credit_minor, sequence, created_at
) VALUES
    ('91853000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91852000-0000-4000-8000-000000000001', '91851000-0000-4000-8000-000000000003', 'TRY', 1000000, 0, 1, '2026-01-01 10:30:00+03'),
    ('91853000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91852000-0000-4000-8000-000000000001', '91851000-0000-4000-8000-000000000001', 'TRY', 0, 1000000, 2, '2026-01-01 10:30:00+03')
ON CONFLICT DO NOTHING;

-- Force the deferred transaction invariant before adding unrelated fixtures:
-- exactly two postings, positive total, and equal debit/credit totals.
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

INSERT INTO messaging.webhook_endpoints (
    deployment_id, tenant_id, id, endpoint_url, secret_ref,
    subscribed_events, site_id, deployment_epoch, status, verified_at,
    created_at, updated_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91800000-0000-4000-8000-000000000002',
    'http://127.0.0.1:18088/hooks/local-message',
    'secret://local/webhooks/tenant-a/message-flow-v1',
    ARRAY['message.delivered','message.failed','inbound.received']::text[],
    '30000000-0000-4000-8000-000000000002', 1, 'verified',
    '2026-01-01 10:31:00+03', '2026-01-01 10:31:00+03',
    '2026-01-01 10:31:00+03'
) ON CONFLICT DO NOTHING;

WITH customer_body AS (
    SELECT pg_catalog.convert_to(
        pg_catalog.jsonb_build_object(
            'event_id', '91810000-0000-4000-8000-000000000001',
            'event_type', 'message.delivered',
            'api_version', '2026-08-23',
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'resource_id', '91100000-0000-4000-8000-000000000001',
            'occurred_at', '2026-01-01T07:31:00Z',
            'data', pg_catalog.jsonb_build_object(
                'status', 'delivered',
                'delivered_at', '2026-01-01T07:31:00Z',
                'segments', 1
            )
        )::text,
        'UTF8'
    ) AS payload
)
INSERT INTO messaging.webhook_deliveries (
    deployment_id, tenant_id, id, endpoint_id, webhook_event_id,
    customer_event_type, resource_id, payload, payload_hash, site_id,
    deployment_epoch, state, attempt_count, first_attempt_at, next_attempt_at,
    created_at, updated_at
)
SELECT
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91820000-0000-4000-8000-000000000001',
    '91800000-0000-4000-8000-000000000002',
    '91810000-0000-4000-8000-000000000001',
    'message.delivered', '91100000-0000-4000-8000-000000000001',
    customer_body.payload, extensions.digest(customer_body.payload, 'sha256'),
    '30000000-0000-4000-8000-000000000002', 1, 'pending', 0,
    statement_timestamp(), statement_timestamp(),
    statement_timestamp(), statement_timestamp()
FROM customer_body
ON CONFLICT DO NOTHING;

WITH pending_body AS (
    SELECT pg_catalog.convert_to(
        pg_catalog.jsonb_build_object(
            'event_id', '91830000-0000-4000-8000-000000000001',
            'event_type', 'webhook.pending',
            'schema_version', 1,
            'deployment_id', '30000000-0000-4000-8000-000000000001',
            'tenant_id', '40000000-0000-4000-8000-00000000000a',
            'aggregate_id', '91800000-0000-4000-8000-000000000002',
            'correlation_id', '91840000-0000-4000-8000-000000000001',
            'causation_id', '91810000-0000-4000-8000-000000000001',
            'occurred_at', '2026-01-01T07:31:00Z',
            'traceparent', NULL,
            'payload', pg_catalog.jsonb_build_object(
                'webhook_event_id', '91810000-0000-4000-8000-000000000001',
                'endpoint_id', '91800000-0000-4000-8000-000000000002',
                'customer_event_type', 'message.delivered',
                'payload_ref', 'db://webhook-deliveries/91820000-0000-4000-8000-000000000001',
                'due_at', '2026-01-01T07:31:00Z'
            )
        )::text,
        'UTF8'
    ) AS payload
)
INSERT INTO messaging.outbox (
    deployment_id, tenant_id, id, aggregate_type, aggregate_id, topic,
    partition_key, payload, deployment_epoch, created_at, available_at
)
SELECT
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91830000-0000-4000-8000-000000000001', 'webhook',
    '91800000-0000-4000-8000-000000000002', 'webhooks.pending.v1',
    '40000000-0000-4000-8000-00000000000a:91800000-0000-4000-8000-000000000002',
    pending_body.payload, NULL, statement_timestamp(), statement_timestamp()
FROM pending_body
ON CONFLICT DO NOTHING;

-- Conflict-safe inserts must never silently accept a different pre-existing
-- fixture. These assertions make a direct local replay fail closed on drift.
DO $local_fixture_assert$
DECLARE
    fixture_tenant_id constant uuid :=
        ('40000000-0000-4000-8000-' || '00000000000a')::uuid;
    expected_customer jsonb;
    expected_pending jsonb;
BEGIN
    expected_customer := pg_catalog.jsonb_build_object(
        'event_id', '91810000-0000-4000-8000-000000000001',
        'event_type', 'message.delivered', 'api_version', '2026-08-23',
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'resource_id', '91100000-0000-4000-8000-000000000001',
        'occurred_at', '2026-01-01T07:31:00Z',
        'data', pg_catalog.jsonb_build_object(
            'status', 'delivered', 'delivered_at', '2026-01-01T07:31:00Z',
            'segments', 1
        )
    );
    expected_pending := pg_catalog.jsonb_build_object(
        'event_id', '91830000-0000-4000-8000-000000000001',
        'event_type', 'webhook.pending', 'schema_version', 1,
        'deployment_id', '30000000-0000-4000-8000-000000000001',
        'tenant_id', '40000000-0000-4000-8000-00000000000a',
        'aggregate_id', '91800000-0000-4000-8000-000000000002',
        'correlation_id', '91840000-0000-4000-8000-000000000001',
        'causation_id', '91810000-0000-4000-8000-000000000001',
        'occurred_at', '2026-01-01T07:31:00Z', 'traceparent', NULL,
        'payload', pg_catalog.jsonb_build_object(
            'webhook_event_id', '91810000-0000-4000-8000-000000000001',
            'endpoint_id', '91800000-0000-4000-8000-000000000002',
            'customer_event_type', 'message.delivered',
            'payload_ref', 'db://webhook-deliveries/91820000-0000-4000-8000-000000000001',
            'due_at', '2026-01-01T07:31:00Z'
        )
    );

    IF NOT EXISTS (
        SELECT 1 FROM billing.wallet_balances
         WHERE id = '91850000-0000-4000-8000-000000000001'
           AND deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = fixture_tenant_id
           AND currency = 'TRY' AND funded_minor >= 1000000
           AND ledger_balance_minor = funded_minor - charged_minor
           AND held_minor BETWEEN 0 AND ledger_balance_minor
    ) OR (SELECT count(*) FROM billing.ledger_accounts
           WHERE wallet_id = '91850000-0000-4000-8000-000000000001'
             AND status = 'active') <> 7
      OR NOT EXISTS (
        SELECT 1 FROM billing.ledger_transactions
         WHERE id = '91852000-0000-4000-8000-000000000001'
           AND wallet_id = '91850000-0000-4000-8000-000000000001'
           AND event_type = 'top_up' AND currency = 'TRY'
           AND amount_minor = 1000000
           AND business_reference = 'local-fixture-topup-a-try'
           AND external_reference = 'local-fixture-no-payment-try'
    ) OR NOT EXISTS (
        SELECT 1 FROM billing.ledger_postings
         WHERE transaction_id = '91852000-0000-4000-8000-000000000001'
         GROUP BY transaction_id
        HAVING count(*) = 2 AND sum(debit_minor) = 1000000
           AND sum(credit_minor) = 1000000
    ) THEN
        RAISE EXCEPTION 'local TRY wallet/ledger fixture conflict';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM messaging.webhook_endpoints
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = fixture_tenant_id
           AND id = '91800000-0000-4000-8000-000000000002'
           AND endpoint_url = 'http://127.0.0.1:18088/hooks/local-message'
           AND secret_ref = 'secret://local/webhooks/tenant-a/message-flow-v1'
           AND subscribed_events = ARRAY['message.delivered','message.failed','inbound.received']::text[]
           AND site_id = '30000000-0000-4000-8000-000000000002'
           AND deployment_epoch = 1 AND status = 'verified'
    ) OR NOT EXISTS (
        SELECT 1 FROM messaging.webhook_deliveries
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = fixture_tenant_id
           AND id = '91820000-0000-4000-8000-000000000001'
           AND endpoint_id = '91800000-0000-4000-8000-000000000002'
           AND webhook_event_id = '91810000-0000-4000-8000-000000000001'
           AND state = 'pending' AND attempt_count = 0
           AND pg_catalog.convert_from(payload, 'UTF8')::jsonb = expected_customer
           AND payload_hash = extensions.digest(payload, 'sha256')
    ) OR NOT EXISTS (
        SELECT 1 FROM messaging.outbox
         WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
           AND tenant_id = fixture_tenant_id
           AND id = '91830000-0000-4000-8000-000000000001'
           AND aggregate_type = 'webhook'
           AND aggregate_id = '91800000-0000-4000-8000-000000000002'
           AND topic = 'webhooks.pending.v1'
           AND partition_key = '40000000-0000-4000-8000-00000000000a:91800000-0000-4000-8000-000000000002'
           AND deployment_epoch IS NULL
           AND available_at <= statement_timestamp()
           AND pg_catalog.convert_from(payload, 'UTF8')::jsonb = expected_pending
    ) THEN
        RAISE EXCEPTION 'local webhook runtime fixture conflict';
    END IF;
END;
$local_fixture_assert$;

COMMIT;
