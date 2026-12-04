BEGIN;

-- Deterministic LOCAL/CI fixtures only.  Names and domains are reserved examples;
-- there are no real people, phone numbers, tax identifiers, KEP addresses, API
-- keys, credentials, or ciphertext copied from production.
INSERT INTO platform.deployments (
    id, deployment_code, legal_name, trade_name, default_domain, timezone,
    default_currency, status
) VALUES (
    '30000000-0000-4000-8000-000000000001',
    'local-sms',
    'Synthetic SMS Platform A.S.',
    'Synthetic SMS Local',
    'sms.example.invalid',
    'Europe/Istanbul',
    'TRY',
    'active'
);

INSERT INTO platform.tenants (
    id, deployment_id, tenant_code, tenant_type, legal_name, trade_name,
    status, risk_score, jurisdiction_profile, duplicate_risk_policy
) VALUES
    (
        '40000000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        'tenant-a',
        'direct',
        'Synthetic Tenant A Ltd.',
        'Tenant A',
        'active',
        0,
        'TR',
        'review'
    ),
    (
        '40000000-0000-4000-8000-00000000000b',
        '30000000-0000-4000-8000-000000000001',
        'tenant-b',
        'direct',
        'Synthetic Tenant B Ltd.',
        'Tenant B',
        'active',
        0,
        'TR',
        'review'
    ),
    (
        '4000a000-0000-4000-8000-00000000000a',
        '30000000-0000-4000-8000-000000000001',
        'tenant-t67',
        'direct',
        'Synthetic T67 Media Tenant Ltd.',
        'T67 Media Tenant',
        'active',
        0,
        'TR',
        'review'
    );

INSERT INTO iam.service_accounts (id, tenant_id, name, description, status) VALUES
    (
        '50000000-0000-4000-8000-00000000000a',
        '40000000-0000-4000-8000-00000000000a',
        'local-mock-sender',
        'Synthetic service principal; no API key is seeded',
        'active'
    ),
    (
        '50000000-0000-4000-8000-00000000000b',
        '40000000-0000-4000-8000-00000000000b',
        'local-mock-sender',
        'Synthetic service principal; no API key is seeded',
        'active'
    );

COMMIT;
