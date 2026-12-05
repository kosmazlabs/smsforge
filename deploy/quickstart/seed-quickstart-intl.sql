BEGIN;

-- Idempotent LOCAL QUICKSTART demo data (INTL jurisdiction, zero real PII).
-- Only executed when APP_ENV=local and DEMO_SEED=true.
--
-- Seeded Demo Identifiers (for README Quickstart & local API testing):
--   Deployment ID   : 30000000-0000-4000-8000-000000000001
--   Tenant ID       : 40000000-0000-4000-8000-00000000000a (demo-tenant, INTL)
--   Service Account : 50000000-0000-4000-8000-00000000000a (demo-api-sender)
--   Brand ID        : 80000000-0000-4000-8000-000000000001 (SMSForge Demo Brand)
--   Sender ID (DEMO): 81000000-0000-4000-8000-000000000001 (approved)
--   Prepaid Wallet  : 90000000-0000-4000-8000-000000000001 ($100.00 USD / 10000 minor)

INSERT INTO platform.deployments (
    id, deployment_code, legal_name, trade_name, default_domain, timezone,
    default_currency, status
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    'smsforge-local',
    'SMSForge Local Demo Inc.',
    'SMSForge Local',
    'smsforge.example.invalid',
    'UTC',
    'USD',
    'active'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name,
    status, risk_score, jurisdiction_profile, duplicate_risk_policy
) VALUES (
    '40000000-0000-4000-8000-00000000000a',
    '30000000-0000-4000-8000-000000000001',
    'demo-tenant',
    'direct',
    'SMSForge Demo Tenant Ltd.',
    'Demo Tenant',
    'active',
    0,
    'INTL',
    'allow'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO iam.service_accounts (id, tenant_id, name, description, status) VALUES (
    '50000000-0000-4000-8000-00000000000a',
    '40000000-0000-4000-8000-00000000000a',
    'demo-api-sender',
    'Local quickstart service account (create scoped API keys via Web Console)',
    'active'
)
ON CONFLICT (id) DO NOTHING;

-- Demo brand
INSERT INTO platform.brands (
    id, deployment_id, tenant_id, name, normalized_name,
    brand_code, status, created_at, updated_at
) VALUES (
    '80000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'SMSForge Demo Brand',
    'smsforge demo brand',
    'DEMOBRAND',
    'active',
    statement_timestamp(),
    statement_timestamp()
)
ON CONFLICT (id) DO NOTHING;

-- Approved DEMO sender header (inserted under_review and atomically approved via header_reviews trigger)
INSERT INTO compliance.sender_headers (
    id, deployment_id, tenant_id, normalized_value, display_value, status,
    created_by, submitted_at, decided_at, created_at, updated_at
) VALUES (
    '81000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'DEMO',
    'DEMO',
    'under_review',
    '50000000-0000-4000-8000-00000000000a',
    statement_timestamp(),
    NULL,
    statement_timestamp(),
    statement_timestamp()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO compliance.header_reviews (
    id, deployment_id, tenant_id, header_id, reviewer_actor_id, decision,
    reason_code, reason_text, policy_version, request_id, created_at
)
SELECT
    '81100000-0000-4000-8000-000000000001'::uuid,
    '30000000-0000-4000-8000-000000000001'::uuid,
    '40000000-0000-4000-8000-00000000000a'::uuid,
    '81000000-0000-4000-8000-000000000001'::uuid,
    '50000000-0000-4000-8000-00000000000a'::uuid,
    'approve',
    'quickstart_demo_seed',
    'Local Quickstart DEMO sender ID approved.',
    'quickstart-v1',
    '81100000-0000-4000-8000-000000000101'::uuid,
    statement_timestamp()
WHERE NOT EXISTS (
    SELECT 1 FROM compliance.header_reviews
     WHERE id = '81100000-0000-4000-8000-000000000001'::uuid
);

-- Demo prepaid wallet ($100.00 USD = 10000 minor units) with balanced double-entry ledger postings
INSERT INTO billing.wallet_balances (
    id, deployment_id, tenant_id, currency, funded_minor, charged_minor,
    ledger_balance_minor, held_minor, version, created_by, created_reason,
    created_request_id, created_at, updated_at
) VALUES (
    '90000000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'USD',
    10000,
    0,
    10000,
    0,
    1,
    '50000000-0000-4000-8000-00000000000a',
    'quickstart_demo_funded',
    '90000000-0000-4000-8001-000000000001',
    statement_timestamp(),
    statement_timestamp()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO billing.ledger_accounts (
    id, deployment_id, tenant_id, wallet_id, account_type, currency, status,
    created_by, created_reason, created_request_id, created_at
) VALUES
    ('90100000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90000000-0000-4000-8000-000000000001', 'prepaid_liability', 'USD', 'active', '50000000-0000-4000-8000-00000000000a', 'quickstart_demo_account', '90100000-0000-4000-8001-000000000001', statement_timestamp()),
    ('90100000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90000000-0000-4000-8000-000000000001', 'payment_clearing', 'USD', 'active', '50000000-0000-4000-8000-00000000000a', 'quickstart_demo_account', '90100000-0000-4000-8001-000000000002', statement_timestamp())
ON CONFLICT (id) DO NOTHING;

INSERT INTO billing.ledger_transactions (
    id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
    external_reference, currency, amount_minor, actor_id, reason_code,
    request_id, occurred_at, metadata, created_at
) VALUES (
    '90200000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    '90000000-0000-4000-8000-000000000001',
    'top_up',
    'quickstart-demo-topup',
    'local-quickstart-no-payment',
    'USD',
    10000,
    '50000000-0000-4000-8000-00000000000a',
    'quickstart_demo_topup',
    '90200000-0000-4000-8001-000000000001',
    statement_timestamp(),
    '{"fixture":true,"external_io":false}',
    statement_timestamp()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO billing.ledger_postings (
    id, deployment_id, tenant_id, transaction_id, account_id, currency,
    debit_minor, credit_minor, sequence, created_at
) VALUES
    ('90300000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90200000-0000-4000-8000-000000000001', '90100000-0000-4000-8000-000000000002', 'USD', 10000, 0, 1, statement_timestamp()),
    ('90300000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001', '40000000-0000-4000-8000-00000000000a', '90200000-0000-4000-8000-000000000001', '90100000-0000-4000-8000-000000000001', 'USD', 0, 10000, 2, statement_timestamp())
ON CONFLICT (id) DO NOTHING;

COMMIT;
