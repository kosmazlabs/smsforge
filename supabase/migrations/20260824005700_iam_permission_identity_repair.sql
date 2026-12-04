BEGIN;

-- 043 originally assigned 0501/0502 to wallet/ledger. 051 later reused those
-- identities for webhook permissions with ON CONFLICT UPDATE. Repair the
-- identity collision without rewriting either released migration.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
SET LOCAL idle_in_transaction_session_timeout = '30s';
LOCK TABLE iam.permissions IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE iam.roles IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE iam.role_permissions IN SHARE ROW EXCLUSIVE MODE;

DO $permission_identity_precondition$
BEGIN
    IF EXISTS (
        SELECT expected.id, expected.code, expected.name, expected.scope, expected.description
          FROM (VALUES
            (
              '10000000-0000-4000-8000-000000000501'::uuid,
              'messaging.webhook.read'::text,
              'Webhook: read'::text,
              'tenant'::text,
              'Read secret-free webhook endpoint and delivery metadata'::text
            ),
            (
              '10000000-0000-4000-8000-000000000502'::uuid,
              'messaging.webhook.manage'::text,
              'Webhook: manage'::text,
              'tenant'::text,
              'Disable tenant webhook endpoints'::text
            )
          ) AS expected(id, code, name, scope, description)
        EXCEPT
        SELECT permission.id, permission.code, permission.name,
               permission.scope, permission.description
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
               )
    ) OR EXISTS (
        SELECT permission.id, permission.code, permission.name,
               permission.scope, permission.description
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
               )
        EXCEPT
        SELECT expected.id, expected.code, expected.name, expected.scope, expected.description
          FROM (VALUES
            (
              '10000000-0000-4000-8000-000000000501'::uuid,
              'messaging.webhook.read'::text,
              'Webhook: read'::text,
              'tenant'::text,
              'Read secret-free webhook endpoint and delivery metadata'::text
            ),
            (
              '10000000-0000-4000-8000-000000000502'::uuid,
              'messaging.webhook.manage'::text,
              'Webhook: manage'::text,
              'tenant'::text,
              'Disable tenant webhook endpoints'::text
            )
          ) AS expected(id, code, name, scope, description)
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'IAM permission identity repair precondition failed';
    END IF;
END;
$permission_identity_precondition$;

INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    (
      '10000000-0000-4000-8000-000000000510',
      'finance.wallet.read',
      'Wallet: read',
      'tenant',
      'Read bounded wallet projections'
    ),
    (
      '10000000-0000-4000-8000-000000000511',
      'finance.ledger.read',
      'Ledger: read',
      'tenant',
      'Read immutable journal summaries'
    )
ON CONFLICT DO NOTHING;

-- 051 ran before reference-seed roles exist on a fresh database. Reconcile
-- its intended owner/admin webhook grants here for upgrade paths; the later
-- seed performs the same operation after fresh reference-role creation.
WITH desired(role_code, permission_code) AS (
    VALUES
      ('tenant_owner', 'messaging.webhook.read'),
      ('tenant_owner', 'messaging.webhook.manage'),
      ('tenant_admin', 'messaging.webhook.read'),
      ('tenant_admin', 'messaging.webhook.manage')
)
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM desired
  JOIN iam.roles AS role ON role.code = desired.role_code
  JOIN iam.permissions AS permission ON permission.code = desired.permission_code
 WHERE role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
ON CONFLICT DO NOTHING;

WITH desired(role_code, permission_code) AS (
    VALUES
      ('tenant_owner', 'finance.wallet.read'),
      ('tenant_owner', 'finance.ledger.read'),
      ('tenant_admin', 'finance.wallet.read'),
      ('tenant_admin', 'finance.ledger.read'),
      ('tenant_operator', 'finance.wallet.read'),
      ('tenant_auditor', 'finance.wallet.read'),
      ('tenant_auditor', 'finance.ledger.read'),
      ('tenant_viewer', 'finance.wallet.read'),
      ('finance', 'finance.wallet.read'),
      ('finance', 'finance.ledger.read'),
      ('reporter', 'finance.wallet.read'),
      ('reporter', 'finance.ledger.read'),
      ('platform_finance', 'finance.wallet.read'),
      ('platform_finance', 'finance.ledger.read')
)
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM desired
  JOIN iam.roles AS role ON role.code = desired.role_code
  JOIN iam.permissions AS permission ON permission.code = desired.permission_code
 WHERE role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
ON CONFLICT DO NOTHING;

-- Keep the two finance reads exact for the listed active system templates.
-- Tenant-scoped/custom roles are outside this predicate.
WITH desired(role_code, permission_code) AS (
    VALUES
      ('tenant_owner', 'finance.wallet.read'),
      ('tenant_owner', 'finance.ledger.read'),
      ('tenant_admin', 'finance.wallet.read'),
      ('tenant_admin', 'finance.ledger.read'),
      ('tenant_operator', 'finance.wallet.read'),
      ('tenant_auditor', 'finance.wallet.read'),
      ('tenant_auditor', 'finance.ledger.read'),
      ('tenant_viewer', 'finance.wallet.read'),
      ('finance', 'finance.wallet.read'),
      ('finance', 'finance.ledger.read'),
      ('reporter', 'finance.wallet.read'),
      ('reporter', 'finance.ledger.read'),
      ('platform_finance', 'finance.wallet.read'),
      ('platform_finance', 'finance.ledger.read')
)
DELETE FROM iam.role_permissions AS mapping
USING iam.roles AS role, iam.permissions AS permission
 WHERE mapping.role_id = role.id
   AND mapping.permission_id = permission.id
   AND role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
   AND role.code IN (
       'tenant_owner', 'tenant_admin', 'tenant_operator', 'tenant_auditor',
       'tenant_viewer', 'finance', 'reporter', 'platform_finance'
   )
   AND permission.code IN ('finance.wallet.read', 'finance.ledger.read')
   AND NOT EXISTS (
       SELECT 1
         FROM desired
        WHERE desired.role_code = role.code
          AND desired.permission_code = permission.code
   );

-- 051 intended webhook access only for owner/admin. Remove the mappings that
-- arose when 0501/0502 changed meaning, while leaving owner/admin and every
-- tenant-specific/custom role untouched.
DELETE FROM iam.role_permissions AS mapping
USING iam.roles AS role, iam.permissions AS permission
 WHERE mapping.role_id = role.id
   AND mapping.permission_id = permission.id
   AND role.tenant_id IS NULL
   AND role.is_system
   AND role.code IN (
       'tenant_operator', 'tenant_auditor', 'tenant_viewer',
       'finance', 'reporter', 'platform_finance'
   )
   AND permission.code IN ('messaging.webhook.read', 'messaging.webhook.manage');

DO $permission_identity_postcondition$
BEGIN
    IF EXISTS (
        SELECT expected.id, expected.code, expected.name, expected.scope, expected.description
          FROM (VALUES
            (
              '10000000-0000-4000-8000-000000000501'::uuid,
              'messaging.webhook.read'::text,
              'Webhook: read'::text,
              'tenant'::text,
              'Read secret-free webhook endpoint and delivery metadata'::text
            ),
            (
              '10000000-0000-4000-8000-000000000502'::uuid,
              'messaging.webhook.manage'::text,
              'Webhook: manage'::text,
              'tenant'::text,
              'Disable tenant webhook endpoints'::text
            ),
            (
              '10000000-0000-4000-8000-000000000510'::uuid,
              'finance.wallet.read'::text,
              'Wallet: read'::text,
              'tenant'::text,
              'Read bounded wallet projections'::text
            ),
            (
              '10000000-0000-4000-8000-000000000511'::uuid,
              'finance.ledger.read'::text,
              'Ledger: read'::text,
              'tenant'::text,
              'Read immutable journal summaries'::text
            )
          ) AS expected(id, code, name, scope, description)
        EXCEPT
        SELECT permission.id, permission.code, permission.name,
               permission.scope, permission.description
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
               )
    ) OR EXISTS (
        SELECT permission.id, permission.code, permission.name,
               permission.scope, permission.description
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
               )
        EXCEPT
        SELECT expected.id, expected.code, expected.name, expected.scope, expected.description
          FROM (VALUES
            (
              '10000000-0000-4000-8000-000000000501'::uuid,
              'messaging.webhook.read'::text,
              'Webhook: read'::text,
              'tenant'::text,
              'Read secret-free webhook endpoint and delivery metadata'::text
            ),
            (
              '10000000-0000-4000-8000-000000000502'::uuid,
              'messaging.webhook.manage'::text,
              'Webhook: manage'::text,
              'tenant'::text,
              'Disable tenant webhook endpoints'::text
            ),
            (
              '10000000-0000-4000-8000-000000000510'::uuid,
              'finance.wallet.read'::text,
              'Wallet: read'::text,
              'tenant'::text,
              'Read bounded wallet projections'::text
            ),
            (
              '10000000-0000-4000-8000-000000000511'::uuid,
              'finance.ledger.read'::text,
              'Ledger: read'::text,
              'tenant'::text,
              'Read immutable journal summaries'::text
            )
          ) AS expected(id, code, name, scope, description)
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'IAM permission identities are not exact after repair';
    END IF;

    IF EXISTS (
        WITH desired(role_code, permission_code) AS (
            VALUES
              ('tenant_owner', 'finance.wallet.read'),
              ('tenant_owner', 'finance.ledger.read'),
              ('tenant_admin', 'finance.wallet.read'),
              ('tenant_admin', 'finance.ledger.read'),
              ('tenant_operator', 'finance.wallet.read'),
              ('tenant_auditor', 'finance.wallet.read'),
              ('tenant_auditor', 'finance.ledger.read'),
              ('tenant_viewer', 'finance.wallet.read'),
              ('finance', 'finance.wallet.read'),
              ('finance', 'finance.ledger.read'),
              ('reporter', 'finance.wallet.read'),
              ('reporter', 'finance.ledger.read'),
              ('platform_finance', 'finance.wallet.read'),
              ('platform_finance', 'finance.ledger.read')
        )
        SELECT 1
          FROM desired
          JOIN iam.roles AS role ON role.code = desired.role_code
          JOIN iam.permissions AS permission ON permission.code = desired.permission_code
          LEFT JOIN iam.role_permissions AS mapping
            ON mapping.role_id = role.id
           AND mapping.permission_id = permission.id
         WHERE role.tenant_id IS NULL
           AND role.is_system
           AND role.status = 'active'
           AND mapping.role_id IS NULL
    ) OR EXISTS (
        WITH desired(role_code, permission_code) AS (
            VALUES
              ('tenant_owner', 'messaging.webhook.read'),
              ('tenant_owner', 'messaging.webhook.manage'),
              ('tenant_admin', 'messaging.webhook.read'),
              ('tenant_admin', 'messaging.webhook.manage')
        )
        SELECT 1
          FROM desired
          JOIN iam.roles AS role ON role.code = desired.role_code
          JOIN iam.permissions AS permission ON permission.code = desired.permission_code
          LEFT JOIN iam.role_permissions AS mapping
            ON mapping.role_id = role.id
           AND mapping.permission_id = permission.id
         WHERE role.tenant_id IS NULL
           AND role.is_system
           AND role.status = 'active'
           AND mapping.role_id IS NULL
    ) OR EXISTS (
        SELECT 1
          FROM iam.roles AS role
          JOIN iam.role_permissions AS mapping ON mapping.role_id = role.id
          JOIN iam.permissions AS permission ON permission.id = mapping.permission_id
         WHERE role.tenant_id IS NULL
           AND role.is_system
           AND role.code IN (
               'tenant_operator', 'tenant_auditor', 'tenant_viewer',
               'finance', 'reporter', 'platform_finance'
           )
           AND permission.code IN (
               'messaging.webhook.read', 'messaging.webhook.manage'
           )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'IAM system role permission repair postcondition failed';
    END IF;
END;
$permission_identity_postcondition$;

COMMIT;
