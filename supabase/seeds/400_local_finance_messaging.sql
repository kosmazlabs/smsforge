BEGIN;

-- Synthetic wallet projections: tenant A has usable balance; tenant B is a
-- deterministic insufficient-balance fixture. No real payment/provider data.
INSERT INTO billing.wallet_balances (
    id, deployment_id, tenant_id, currency, funded_minor, charged_minor,
    ledger_balance_minor, held_minor, version, created_by, created_reason,
    created_request_id, created_at, updated_at
) VALUES
    ('90000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', 'USD', 100000, 0, 100000, 1000, 1, '70000000-0000-4000-8000-000000000004', 'local_fixture_funded', '90000000-0000-4000-8001-000000000001', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03'),
    ('90000000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000b', 'TRY', 500, 500, 0, 0, 1, '70000000-0000-4000-8000-000000000004', 'local_fixture_insufficient', '90000000-0000-4000-8001-000000000002', '2026-01-01 09:00:00+03', '2026-01-01 09:00:00+03');

INSERT INTO billing.ledger_accounts (
    id, deployment_id, tenant_id, wallet_id, account_type, currency, status,
    created_by, created_reason, created_request_id, created_at
) VALUES
    ('90100000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90000000-0000-4000-8000-000000000001', 'prepaid_liability', 'USD', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_account', '90100000-0000-4000-8001-000000000001', '2026-01-01 09:00:00+03'),
    ('90100000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90000000-0000-4000-8000-000000000001', 'payment_clearing', 'USD', 'active', '70000000-0000-4000-8000-000000000004', 'local_fixture_account', '90100000-0000-4000-8001-000000000002', '2026-01-01 09:00:00+03');

INSERT INTO billing.ledger_transactions (
    id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
    external_reference, currency, amount_minor, actor_id, reason_code,
    request_id, occurred_at, metadata, created_at
) VALUES (
    '90200000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90000000-0000-4000-8000-000000000001', 'top_up',
    'local-fixture-topup-a', 'local-fixture-no-payment', 'USD', 100000,
    '70000000-0000-4000-8000-000000000004', 'local_fixture_topup',
    '90200000-0000-4000-8001-000000000001', '2026-01-01 09:00:00+03',
    '{"fixture":true,"external_io":false}', '2026-01-01 09:00:00+03'
);

INSERT INTO billing.ledger_postings (
    id, deployment_id, tenant_id, transaction_id, account_id, currency,
    debit_minor, credit_minor, sequence, created_at
) VALUES
    ('90300000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90200000-0000-4000-8000-000000000001', '90100000-0000-4000-8000-000000000002', 'USD', 100000, 0, 1, '2026-01-01 09:00:00+03'),
    ('90300000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90200000-0000-4000-8000-000000000001', '90100000-0000-4000-8000-000000000001', 'USD', 0, 100000, 2, '2026-01-01 09:00:00+03');

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '91000000-0000-4000-8001-000000000001', true);

INSERT INTO messaging.batches (
    deployment_id, tenant_id, id, endpoint, principal_id, request_hash,
    brand_id, sender_header_id, message_class, duplicate_policy,
    total_count, accepted_count, rejected_count, total_segments,
    quoted_amount_minor, quoted_currency, state, created_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91000000-0000-4000-8000-000000000001', '/v1/messages',
    '50000000-0000-4000-8000-00000000000a',
    pg_catalog.decode(repeat('c0', 32), 'hex'),
    '80000000-0000-4000-8000-000000000001',
    '81000000-0000-4000-8000-000000000001', 'transactional',
    'prefer_no_duplicate', 5, 5, 0, 7, 700, 'TRY', 'completed',
    '2026-01-01 10:30:00+03'
);

INSERT INTO messaging.messages (
    deployment_id, tenant_id, id, batch_id, recipient_position,
    sender_header_id, brand_id, destination_token, encrypted_destination_ref,
    encrypted_body_ref, message_class, encoding, encoded_units, segments,
    state, state_version, deployment_epoch, duplicate_policy, request_hash,
    client_reference, route_id, provider_id, price_version,
    quote_snapshot_hash, quoted_amount_minor, quoted_currency,
    accepted_at, updated_at, terminal_at
) VALUES
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91100000-0000-4000-8000-000000000001', '91000000-0000-4000-8000-000000000001', 0, '81000000-0000-4000-8000-000000000001', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('d1', 32), 'hex'), 'enc://local/destination/1', 'enc://local/body/1', 'transactional', 'gsm7', 42, 1, 'DELIVERED', 6, 1, 'prefer_no_duplicate', pg_catalog.decode(repeat('e1', 32), 'hex'), 'fixture-success', 'local.route', 'mock-local', 'local-price-v1', pg_catalog.decode(repeat('f1', 32), 'hex'), 100, 'TRY', '2026-01-01 10:30:00+03', '2026-01-01 10:31:00+03', '2026-01-01 10:31:00+03'),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91100000-0000-4000-8000-000000000002', '91000000-0000-4000-8000-000000000001', 1, '81000000-0000-4000-8000-000000000001', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('d2', 32), 'hex'), 'enc://local/destination/2', 'enc://local/body/2', 'transactional', 'gsm7_tr_nli', 120, 1, 'RETRY_PENDING', 5, 1, 'prefer_no_duplicate', pg_catalog.decode(repeat('e2', 32), 'hex'), 'fixture-throttle', 'local.route', 'mock-local', 'local-price-v1', pg_catalog.decode(repeat('f2', 32), 'hex'), 100, 'TRY', '2026-01-01 10:30:00+03', '2026-01-01 10:31:00+03', NULL),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91100000-0000-4000-8000-000000000003', '91000000-0000-4000-8000-000000000001', 2, '81000000-0000-4000-8000-000000000001', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('d3', 32), 'hex'), 'enc://local/destination/3', 'enc://local/body/3', 'transactional', 'ucs2', 20, 1, 'FAILED', 5, 1, 'prefer_no_duplicate', pg_catalog.decode(repeat('e3', 32), 'hex'), 'fixture-permanent', 'local.route', 'mock-local', 'local-price-v1', pg_catalog.decode(repeat('f3', 32), 'hex'), 100, 'TRY', '2026-01-01 10:30:00+03', '2026-01-01 10:31:00+03', '2026-01-01 10:31:00+03'),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91100000-0000-4000-8000-000000000004', '91000000-0000-4000-8000-000000000001', 3, '81000000-0000-4000-8000-000000000001', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('d4', 32), 'hex'), 'enc://local/destination/4', 'enc://local/body/4', 'transactional', 'gsm7', 200, 2, 'ACCEPTED_BY_PROVIDER', 5, 1, 'prefer_no_duplicate', pg_catalog.decode(repeat('e4', 32), 'hex'), 'fixture-dlr-pending', 'local.route', 'mock-local', 'local-price-v1', pg_catalog.decode(repeat('f4', 32), 'hex'), 200, 'TRY', '2026-01-01 10:30:00+03', '2026-01-01 10:31:00+03', NULL),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91100000-0000-4000-8000-000000000005', '91000000-0000-4000-8000-000000000001', 4, '81000000-0000-4000-8000-000000000001', '80000000-0000-4000-8000-000000000001', pg_catalog.decode(repeat('d5', 32), 'hex'), 'enc://local/destination/5', 'enc://local/body/5', 'transactional', 'gsm7', 240, 2, 'SUBMITTING', 4, 1, 'prefer_no_duplicate', pg_catalog.decode(repeat('e5', 32), 'hex'), 'fixture-submit-unknown', 'local.route', 'mock-local', 'local-price-v1', pg_catalog.decode(repeat('f5', 32), 'hex'), 200, 'TRY', '2026-01-01 10:30:00+03', '2026-01-01 10:31:00+03', NULL);

INSERT INTO messaging.recipients (
    deployment_id, tenant_id, id, batch_id, position, message_id,
    destination_token, external_reference, outcome, created_at
)
SELECT
    '30000000-0000-4000-8000-000000000001'::uuid,
    '40000000-0000-4000-8000-00000000000a'::uuid,
    ('91200000-0000-4000-8000-' || lpad(position::text, 12, '0'))::uuid,
    '91000000-0000-4000-8000-000000000001'::uuid, position - 1,
    ('91100000-0000-4000-8000-' || lpad(position::text, 12, '0'))::uuid,
    pg_catalog.decode(repeat(('d' || position::text), 32), 'hex'),
    'fixture-recipient-' || position::text, 'accepted',
    '2026-01-01 10:30:00+03'::timestamptz
  FROM pg_catalog.generate_series(1, 5) AS position;

INSERT INTO messaging.submit_attempts (
    deployment_id, tenant_id, id, message_id, attempt_number,
    deployment_epoch, route_id, provider_id, request_hash, state, in_flight,
    duplicate_policy, provider_message_id_raw, provider_message_id_normalized,
    canonical_error, retry_at, reconciliation_after, submitting_at,
    responded_at, created_at, updated_at, dispatch_event_id, dispatch_claim_hash
) VALUES
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91300000-0000-4000-8000-000000000001', '91100000-0000-4000-8000-000000000001', 1, 1, 'local.route', 'mock-local', pg_catalog.decode(repeat('61', 32), 'hex'), 'ACCEPTED', false, 'prefer_no_duplicate', '1000001', '1000001', NULL, NULL, NULL, '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '91300000-0000-4000-8001-000000000001', pg_catalog.decode(repeat('71', 32), 'hex')),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91300000-0000-4000-8000-000000000002', '91100000-0000-4000-8000-000000000002', 1, 1, 'local.route', 'mock-local', pg_catalog.decode(repeat('62', 32), 'hex'), 'RETRY_PENDING', false, 'prefer_no_duplicate', NULL, NULL, 'THROTTLED', '2026-01-01 10:35:00+03', NULL, '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '91300000-0000-4000-8001-000000000002', pg_catalog.decode(repeat('72', 32), 'hex')),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91300000-0000-4000-8000-000000000003', '91100000-0000-4000-8000-000000000003', 1, 1, 'local.route', 'mock-local', pg_catalog.decode(repeat('63', 32), 'hex'), 'REJECTED', false, 'prefer_no_duplicate', NULL, NULL, 'PERMANENT_REJECT', NULL, NULL, '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '91300000-0000-4000-8001-000000000003', pg_catalog.decode(repeat('73', 32), 'hex')),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91300000-0000-4000-8000-000000000004', '91100000-0000-4000-8000-000000000004', 1, 1, 'local.route', 'mock-local', pg_catalog.decode(repeat('64', 32), 'hex'), 'ACCEPTED', false, 'prefer_no_duplicate', '1000004', '1000004', NULL, NULL, NULL, '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '91300000-0000-4000-8001-000000000004', pg_catalog.decode(repeat('74', 32), 'hex')),
    ('30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '91300000-0000-4000-8000-000000000005', '91100000-0000-4000-8000-000000000005', 1, 1, 'local.route', 'mock-local', pg_catalog.decode(repeat('65', 32), 'hex'), 'AMBIGUOUS', false, 'prefer_no_duplicate', NULL, NULL, 'OUTCOME_UNKNOWN', NULL, '2026-01-01 10:32:00+03', '2026-01-01 10:30:30+03', NULL, '2026-01-01 10:30:30+03', '2026-01-01 10:30:31+03', '91300000-0000-4000-8001-000000000005', pg_catalog.decode(repeat('75', 32), 'hex'));

INSERT INTO messaging.delivery_receipts (
    deployment_id, tenant_id, event_id, provider_id, provider_message_id_raw,
    provider_message_id_normalized, message_id, attempt_id, canonical_status,
    provider_occurred_at, received_at, evidence_ref, applied, created_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91500000-0000-4000-8000-000000000001', 'mock-local', '1000001', '1000001',
    '91100000-0000-4000-8000-000000000001',
    '91300000-0000-4000-8000-000000000001', 'DELIVERED',
    '2026-01-01 10:30:55+03', '2026-01-01 10:31:00+03',
    'evidence://local/dlr/1000001', true, '2026-01-01 10:31:00+03'
);

INSERT INTO messaging.reconciliation_cases (
    deployment_id, tenant_id, id, attempt_id, message_id, state,
    next_check_at, check_count, evidence_ref, opened_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91600000-0000-4000-8000-000000000001',
    '91300000-0000-4000-8000-000000000005',
    '91100000-0000-4000-8000-000000000005', 'open',
    '2099-12-31 23:59:59+03', 0,
    'evidence://local/submit-unknown/fixture-5', '2026-01-01 10:31:00+03'
);

INSERT INTO messaging.outbox (
    deployment_id, tenant_id, id, aggregate_type, aggregate_id, topic,
    partition_key, payload, created_at, available_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91700000-0000-4000-8000-000000000001', 'webhook',
    '91100000-0000-4000-8000-000000000001', 'webhooks.pending.v1',
    '40000000-0000-4000-8000-00000000000a:91100000-0000-4000-8000-000000000001',
    pg_catalog.convert_to('{"event_id":"local-delivered-1","endpoint_id":"91800000-0000-4000-8000-000000000001","fixture":true}', 'UTF8'),
    '2026-01-01 10:31:00+03', '2099-12-31 23:59:59+03'
);

INSERT INTO messaging.webhook_replay_claims (
    deployment_id, tenant_id, endpoint_id, event_id, claimed_at, expires_at
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '91800000-0000-4000-8000-000000000001', 'local-delivered-1',
    '2026-01-01 10:31:00+03', '2026-01-01 10:41:00+03'
);

INSERT INTO audit.events (
    id, deployment_id, tenant_id, occurred_at, recorded_at, actor_type,
    actor_id, event_type, target_type, target_id, reason_code, request_id,
    after_hash, metadata
) VALUES
    ('91900000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '2026-01-01 10:31:00+03', '2026-01-01 10:31:00+03', 'system', NULL, 'local.fixture.reconciliation_opened', 'message', '91100000-0000-4000-8000-000000000005', 'outcome_unknown', '91900000-0000-4000-8001-000000000001', pg_catalog.decode(repeat('95', 32), 'hex'), '{"fixture":true,"evidence_ref":"evidence://local/submit-unknown/fixture-5"}'),
    ('91900000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '2026-01-01 10:31:00+03', '2026-01-01 10:31:00+03', 'system', NULL, 'local.fixture.consent_unknown', 'consent', NULL, 'no_consent_row', '91900000-0000-4000-8001-000000000002', pg_catalog.decode(repeat('93', 32), 'hex'), '{"fixture":true,"recipient_token":"sha256:9393939393939393939393939393939393939393939393939393939393939393"}');

COMMIT;
