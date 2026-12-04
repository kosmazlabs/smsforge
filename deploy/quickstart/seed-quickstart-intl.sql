BEGIN;

-- Idempotent LOCAL QUICKSTART demo data (INTL jurisdiction, zero real PII).
-- Only executed when APP_ENV=local and DEMO_SEED=true.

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
    'Local quickstart service account (create API keys via Console)',
    'active'
)
ON CONFLICT (id) DO NOTHING;

COMMIT;
