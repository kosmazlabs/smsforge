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

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.array_agg(
                permission.code || ':' || permission.id::text
                ORDER BY permission.code
            )
       FROM iam.permissions AS permission
      WHERE permission.id IN (
                '10000000-0000-4000-8000-000000000501',
                '10000000-0000-4000-8000-000000000502',
                '10000000-0000-4000-8000-000000000510',
                '10000000-0000-4000-8000-000000000511'
            )
         OR permission.code IN (
                'messaging.webhook.read', 'messaging.webhook.manage',
                'finance.wallet.read', 'finance.ledger.read'
            )) = ARRAY[
        'finance.ledger.read:10000000-0000-4000-8000-000000000511',
        'finance.wallet.read:10000000-0000-4000-8000-000000000510',
        'messaging.webhook.manage:10000000-0000-4000-8000-000000000502',
        'messaging.webhook.read:10000000-0000-4000-8000-000000000501'
    ]::text[],
    'wallet, ledger, webhook read, and webhook manage have four exact distinct identities'
);

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.string_agg(
                role.code || ':' || permission.code,
                ',' ORDER BY role.code, permission.code
            )
       FROM iam.roles AS role
       JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
       JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
      WHERE role.tenant_id IS NULL
        AND role.is_system
        AND role.status = 'active'
        AND role.code IN (
            'tenant_owner', 'tenant_admin', 'tenant_operator', 'tenant_auditor',
            'tenant_viewer', 'finance', 'reporter', 'platform_finance'
        )
        AND permission.code IN ('finance.wallet.read', 'finance.ledger.read')) =
      'finance:finance.ledger.read,finance:finance.wallet.read,' ||
      'platform_finance:finance.ledger.read,platform_finance:finance.wallet.read,' ||
      'reporter:finance.ledger.read,reporter:finance.wallet.read,' ||
      'tenant_admin:finance.ledger.read,tenant_admin:finance.wallet.read,' ||
      'tenant_auditor:finance.ledger.read,tenant_auditor:finance.wallet.read,' ||
      'tenant_operator:finance.wallet.read,' ||
      'tenant_owner:finance.ledger.read,tenant_owner:finance.wallet.read,' ||
      'tenant_viewer:finance.wallet.read',
    'known global system roles have the exact repaired finance-read matrix'
);

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.string_agg(
                role.code || ':' || permission.code,
                ',' ORDER BY role.code, permission.code
            )
       FROM iam.roles AS role
       JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
       JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
      WHERE role.tenant_id IS NULL
        AND role.is_system
        AND role.status = 'active'
        AND role.code IN (
            'tenant_owner', 'tenant_admin', 'tenant_operator', 'tenant_auditor',
            'tenant_viewer', 'finance', 'reporter', 'platform_finance'
        )
        AND permission.code IN (
            'messaging.webhook.read', 'messaging.webhook.manage'
        )) =
      'tenant_admin:messaging.webhook.manage,tenant_admin:messaging.webhook.read,' ||
      'tenant_owner:messaging.webhook.manage,tenant_owner:messaging.webhook.read',
    'webhook permissions remain on owner/admin and are absent from the six unintended system roles'
);

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.array_agg(permission.code ORDER BY permission.code)
       FROM iam.roles AS role
       JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
       JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
      WHERE role.id = '21000000-0000-4000-8000-000000000003'
        AND role.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND NOT role.is_system
        AND role.code = 'local_developer'
        AND permission.code IN (
            'messaging.webhook.read', 'messaging.webhook.manage'
        )) = ARRAY['messaging.webhook.manage', 'messaging.webhook.read']::text[],
    'tenant-specific local_developer webhook mappings are preserved'
);

SELECT pg_temp.assert_true(
    (SELECT pg_catalog.array_agg(permission.code ORDER BY permission.code)
       FROM iam.roles AS role
       JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
       JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
      WHERE role.id = '21000000-0000-4000-8000-000000000001'
        AND role.tenant_id = '40000000-0000-4000-8000-00000000000a'
        AND NOT role.is_system
        AND role.code = 'local_finance'
        AND permission.code IN ('finance.wallet.read', 'finance.ledger.read')) =
      ARRAY['finance.ledger.read', 'finance.wallet.read']::text[],
    'tenant-specific local_finance receives both repaired finance reads'
);

ROLLBACK;
