BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_equal(actual anyelement, expected anyelement, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected, actual;
    END IF;
END;
$$;

DO $grant_temp$
DECLARE temp_schema text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO svc_ingest, svc_billing, owner_messaging', temp_schema);
    EXECUTE format(
      'GRANT EXECUTE ON FUNCTION %I.assert_equal(anyelement,anyelement,text), %I.assert_true(boolean,text) TO svc_ingest, svc_billing, owner_messaging',
      temp_schema, temp_schema
    );
END;
$grant_temp$;

SELECT pg_temp.assert_equal(
    (SELECT array_agg(seed_name ORDER BY seed_name)::text
       FROM supabase_migrations.seed_history),
    '{000_reference.sql,100_development.sql,200_local_identities.sql,210_phase5_local_finance.sql,220_phase5_system_role_permissions.sql,300_local_compliance_campaign.sql,400_local_finance_messaging.sql,500_local_runtime_smoke.sql}',
    'local seed history contains the exact ordered seed inventory'
);

SELECT pg_temp.assert_equal(
    (SELECT string_agg(seed_name || ':' || checksum, ',' ORDER BY seed_name)
       FROM supabase_migrations.seed_history
      WHERE seed_name IN (
        '220_phase5_system_role_permissions.sql',
        '400_local_finance_messaging.sql',
        '500_local_runtime_smoke.sql'
      )),
    '220_phase5_system_role_permissions.sql:b64fc99ec4085de2448f2d23dd8c13332f59930657275d982861d90feb2f325c,400_local_finance_messaging.sql:9a9000714c97223f1e7416a5b95dce537a006a9b3d2f87c01e30fe6afc9b9c41,500_local_runtime_smoke.sql:c73a6421f39ccc1dfd88589315b7bd532a84babcc9fbc110f16affd1051476bf',
    'locked IAM repair, finance/messaging, and additive runtime seed checksums are exact'
);

SELECT pg_temp.assert_equal(
    (SELECT count(*)
       FROM pg_class AS relation
       JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
      WHERE (namespace.nspname, relation.relname) IN (
        ('billing','wallet_balances'), ('billing','ledger_accounts'),
        ('billing','ledger_transactions'), ('billing','ledger_postings'),
        ('messaging','webhook_endpoints'), ('messaging','webhook_deliveries'),
        ('messaging','outbox')
      ) AND relation.relrowsecurity AND relation.relforcerowsecurity),
    7::bigint,
    'all local finance/webhook fixture relations retain ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_equal(
    (SELECT array_agg(status ORDER BY status)::text
       FROM platform.tenants
      WHERE id IN (
        '40000000-0000-4000-8000-00000000000a',
        '40000000-0000-4000-8000-00000000000c',
        '40000000-0000-4000-8000-00000000000d'
      )),
    '{active,pending,suspended}',
    'local fixtures include active, pending, and suspended tenant states'
);

SELECT pg_temp.assert_true(
    EXISTS (
      SELECT 1
        FROM platform.tenants
       WHERE id = '4000a000-0000-4000-8000-00000000000a'
         AND deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_code = 'tenant-t67'
         AND tenant_type = 'direct'
         AND parent_tenant_id IS NULL
         AND status = 'active'
         AND risk_score = 0
         AND jurisdiction_profile = 'TR'
         AND duplicate_risk_policy = 'review'
    ),
    'local fixtures include the dedicated PII-safe T67 media tenant'
);

SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM iam.profiles
      WHERE id::text LIKE '70000000-0000-4000-8000-%'),
    8::bigint,
    'all eight deterministic GoTrue identities have IAM profiles'
);

SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM iam.memberships
      WHERE user_id::text LIKE '70000000-0000-4000-8000-%'
        AND status = 'active'),
    8::bigint,
    'all local identities have active deterministic memberships'
);

SELECT pg_temp.assert_true(
    EXISTS (
      SELECT 1 FROM iam.api_keys
       WHERE id = '72000000-0000-4000-8000-000000000001'
         AND hash_algorithm = 'hmac-sha256'
         AND octet_length(secret_hash) = 32
         AND scopes = ARRAY['message.read', 'tenant.read']::text[]
         AND send_authorization_expires_at IS NULL
    ),
    'REST fixture persists digest-only read scopes and no send authorization'
);

SELECT pg_temp.assert_true(
    EXISTS (
      SELECT 1 FROM iam.smpp_systems
       WHERE id = '86000000-0000-4000-8000-000000000001'
         AND password_hash ~ '^[$]2[aby][$]1[012][$][./A-Za-z0-9]{53}$'
         AND system_id = 'local_smpp'
         AND status = 'active'
    ),
    'SMPP fixture persists only a cost-bounded bcrypt credential'
);

SELECT pg_temp.assert_equal(
    (SELECT string_agg(normalized_value || ':' || status, ',' ORDER BY normalized_value)
       FROM compliance.sender_headers
      WHERE id IN ('81000000-0000-4000-8000-000000000001', '81000000-0000-4000-8000-000000000002')),
    'LOCALSMS:approved,REJECTED:rejected',
    'approved and rejected sender-header lifecycles are present'
);

SELECT pg_temp.assert_equal(
    (SELECT string_agg(normalized_domain || ':' || status, ',' ORDER BY normalized_domain)
       FROM compliance.verified_domains
      WHERE id IN ('81200000-0000-4000-8000-000000000001', '81200000-0000-4000-8000-000000000002')),
    'approved.example.invalid:approved,rejected.example.invalid:rejected',
    'approved and rejected domain lifecycles are present'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) = 2 AND array_agg(status ORDER BY status) = ARRAY['ONAY', 'RET']::text[]
       FROM compliance.iys_consents
      WHERE id IN ('82000000-0000-4000-8000-000000000001', '82000000-0000-4000-8000-000000000002'))
    AND NOT EXISTS (
      SELECT 1 FROM compliance.iys_consents
       WHERE recipient_token = pg_catalog.decode(repeat('93', 32), 'hex')
    ),
    'ONAY/RET are rows and UNKNOWN is represented by authoritative absence'
);

SELECT pg_temp.assert_equal(
    (SELECT array_agg(variable_schema->>'fixture_encoding' ORDER BY id)::text
       FROM campaign.template_versions
      WHERE id BETWEEN '84100000-0000-4000-8000-000000000001' AND '84100000-0000-4000-8000-000000000004'),
    '{gsm7,gsm7_tr_nli,ucs2,gsm7}',
    'GSM7, Turkish NLI, UCS2, and multipart template fixtures are present'
);

SELECT pg_temp.assert_equal(
    (SELECT state || ':' || version::text FROM campaign.campaigns
      WHERE id = '85000000-0000-4000-8000-000000000001'),
    'completed:6',
    'campaign lifecycle fixture reached a versioned completed state'
);

SELECT pg_temp.assert_equal(
    (SELECT string_agg(tenant_id::text || ':' || ledger_balance_minor::text, ',' ORDER BY tenant_id)
       FROM billing.wallet_balances
      WHERE id IN ('90000000-0000-4000-8000-000000000001', '90000000-0000-4000-8000-000000000002')),
    '40000000-0000-4000-8000-00000000000a:100000,40000000-0000-4000-8000-00000000000b:0',
    'sufficient and insufficient wallet projections are deterministic'
);

SELECT pg_temp.assert_true(
    EXISTS (
      SELECT 1 FROM billing.wallet_balances
       WHERE id = '91850000-0000-4000-8000-000000000001'
         AND deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND currency = 'TRY' AND funded_minor = 1000000
         AND charged_minor = 0 AND ledger_balance_minor = 1000000
         AND held_minor = 0
    ) AND (
      SELECT array_agg(account_type ORDER BY account_type)::text
        FROM billing.ledger_accounts
       WHERE wallet_id = '91850000-0000-4000-8000-000000000001'
    ) = '{adjustment,payment_clearing,prepaid_liability,provider_cost,refund,sms_revenue,tax_payable}'
    AND EXISTS (
      SELECT 1 FROM billing.ledger_transactions
       WHERE id = '91852000-0000-4000-8000-000000000001'
         AND wallet_id = '91850000-0000-4000-8000-000000000001'
         AND event_type = 'top_up' AND currency = 'TRY'
         AND amount_minor = 1000000
         AND business_reference = 'local-fixture-topup-a-try'
         AND external_reference = 'local-fixture-no-payment-try'
         AND metadata = '{"fixture":true,"external_io":false,"currency":"TRY"}'::jsonb
    ) AND EXISTS (
      SELECT 1 FROM billing.ledger_postings
       WHERE transaction_id = '91852000-0000-4000-8000-000000000001'
       GROUP BY transaction_id
      HAVING count(*) = 2 AND sum(debit_minor) = 1000000
         AND sum(credit_minor) = 1000000
    ) AND EXISTS (
      SELECT 1 FROM billing.ledger_postings
       WHERE id = '91853000-0000-4000-8000-000000000001'
         AND account_id = '91851000-0000-4000-8000-000000000003'
         AND debit_minor = 1000000 AND credit_minor = 0 AND sequence = 1
    ) AND EXISTS (
      SELECT 1 FROM billing.ledger_postings
       WHERE id = '91853000-0000-4000-8000-000000000002'
         AND account_id = '91851000-0000-4000-8000-000000000001'
         AND debit_minor = 0 AND credit_minor = 1000000 AND sequence = 2
    ),
    'tenant A TRY wallet has the complete chart and balanced no-payment top-up'
);

SELECT pg_temp.assert_equal(
    (SELECT string_agg(state, ',' ORDER BY id)
       FROM messaging.messages
      WHERE batch_id = '91000000-0000-4000-8000-000000000001'),
    'DELIVERED,RETRY_PENDING,FAILED,ACCEPTED_BY_PROVIDER,SUBMITTING',
    'message fixtures cover success, throttle, permanent, DLR-pending, and unknown outcome'
);

SELECT pg_temp.assert_true(
    EXISTS (SELECT 1 FROM messaging.reconciliation_cases
             WHERE id = '91600000-0000-4000-8000-000000000001'
               AND state = 'open' AND evidence_ref IS NOT NULL)
    AND EXISTS (SELECT 1 FROM messaging.outbox
                 WHERE id = '91700000-0000-4000-8000-000000000001'
                   AND topic = 'webhooks.pending.v1')
    AND EXISTS (SELECT 1 FROM messaging.webhook_replay_claims
                 WHERE endpoint_id = '91800000-0000-4000-8000-000000000001'),
    'reconciliation evidence and webhook replay fixtures are durable'
);

SELECT pg_temp.assert_true(
    EXISTS (
      SELECT 1 FROM messaging.webhook_endpoints
       WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND id = '91800000-0000-4000-8000-000000000002'
         AND endpoint_url = 'http://127.0.0.1:18088/hooks/local-message'
         AND secret_ref = 'secret://local/webhooks/tenant-a/message-flow-v1'
         AND subscribed_events = ARRAY['message.delivered','message.failed','inbound.received']::text[]
         AND site_id = '30000000-0000-4000-8000-000000000002'
         AND deployment_epoch = 1 AND status = 'verified'
    ) AND EXISTS (
      SELECT 1 FROM messaging.webhook_deliveries
       WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND id = '91820000-0000-4000-8000-000000000001'
         AND endpoint_id = '91800000-0000-4000-8000-000000000002'
         AND webhook_event_id = '91810000-0000-4000-8000-000000000001'
         AND customer_event_type = 'message.delivered'
         AND resource_id = '91100000-0000-4000-8000-000000000001'
         AND site_id = '30000000-0000-4000-8000-000000000002'
         AND deployment_epoch = 1 AND state = 'pending' AND attempt_count = 0
         AND first_attempt_at <= statement_timestamp()
         AND next_attempt_at <= statement_timestamp()
         AND payload_hash = extensions.digest(payload, 'sha256')
         AND pg_catalog.convert_from(payload, 'UTF8')::jsonb @> '{"event_type":"message.delivered","tenant_id":"40000000-0000-4000-8000-00000000000a","resource_id":"91100000-0000-4000-8000-000000000001","data":{"status":"delivered","segments":1}}'::jsonb
    ) AND EXISTS (
      SELECT 1 FROM messaging.outbox
       WHERE deployment_id = '30000000-0000-4000-8000-000000000001'
         AND tenant_id = '40000000-0000-4000-8000-00000000000a'
         AND id = '91830000-0000-4000-8000-000000000001'
         AND aggregate_type = 'webhook'
         AND aggregate_id = '91800000-0000-4000-8000-000000000002'
         AND topic = 'webhooks.pending.v1'
         AND partition_key = '40000000-0000-4000-8000-00000000000a:91800000-0000-4000-8000-000000000002'
         AND deployment_epoch IS NULL AND available_at <= statement_timestamp()
         AND pg_catalog.convert_from(payload, 'UTF8')::jsonb @> '{"event_id":"91830000-0000-4000-8000-000000000001","event_type":"webhook.pending","schema_version":1,"payload":{"webhook_event_id":"91810000-0000-4000-8000-000000000001","endpoint_id":"91800000-0000-4000-8000-000000000002","customer_event_type":"message.delivered","payload_ref":"db://webhook-deliveries/91820000-0000-4000-8000-000000000001","due_at":"2026-01-01T07:31:00Z"}}'::jsonb
    ),
    'verified local endpoint has matching due delivery and canonical pending-v1 outbox event'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.request_id', '94200000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM messaging.messages
      WHERE batch_id = '91000000-0000-4000-8000-000000000001'),
    0::bigint,
    'tenant B runtime context cannot enumerate tenant A seeded messages'
);

RESET ROLE;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_ingest;
SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM messaging.messages
      WHERE batch_id = '91000000-0000-4000-8000-000000000001'),
    5::bigint,
    'matching tenant runtime context sees exactly its five seeded messages'
);

RESET ROLE;

SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM billing.wallet_snapshot(
        '40000000-0000-4000-8000-00000000000a',
        '91850000-0000-4000-8000-000000000001'
    )),
    0::bigint,
    'tenant B billing context cannot read tenant A TRY wallet through the runtime RPC'
);

RESET ROLE;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_equal(
    (SELECT currency || ':' || funded_minor::text || ':' || available_minor::text
       FROM billing.wallet_snapshot(
        '40000000-0000-4000-8000-00000000000a',
        '91850000-0000-4000-8000-000000000001'
       )),
    'TRY:1000000:1000000',
    'tenant A billing context reads its exact TRY wallet projection through the runtime RPC'
);

RESET ROLE;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000b', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000b', true);
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM messaging.webhook_endpoints
      WHERE id = '91800000-0000-4000-8000-000000000002')
    +
    (SELECT count(*) FROM messaging.webhook_deliveries
      WHERE id = '91820000-0000-4000-8000-000000000001'),
    0::bigint,
    'tenant B messaging context cannot enumerate tenant A webhook endpoint or delivery'
);

RESET ROLE;
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '50000000-0000-4000-8000-00000000000a', true);
SET LOCAL ROLE owner_messaging;
SELECT pg_temp.assert_equal(
    (SELECT count(*) FROM messaging.webhook_endpoints
      WHERE id = '91800000-0000-4000-8000-000000000002')
    +
    (SELECT count(*) FROM messaging.webhook_deliveries
      WHERE id = '91820000-0000-4000-8000-000000000001'),
    2::bigint,
    'matching tenant messaging context sees exactly its endpoint and pending delivery'
);

RESET ROLE;
ROLLBACK;
