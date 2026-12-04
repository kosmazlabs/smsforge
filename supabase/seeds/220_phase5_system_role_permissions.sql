BEGIN;

-- Base tenant system roles are created by 000_reference.sql after migrations.
-- Reconcile the repaired finance identities only after those roles exist.
-- This file is independently replay-safe as well as seed-ledger protected.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
SET LOCAL idle_in_transaction_session_timeout = '30s';
LOCK TABLE iam.permissions IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE iam.roles IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE iam.role_permissions IN SHARE ROW EXCLUSIVE MODE;

DO $permission_identity_precondition$
DECLARE
    actual text;
BEGIN
    SELECT pg_catalog.string_agg(
               permission.id::text || '|' || permission.code || '|' ||
               permission.name || '|' || permission.scope || '|' ||
               permission.description,
               E'\n' ORDER BY permission.id
           )
      INTO actual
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
           );
    IF actual IS DISTINCT FROM
       '10000000-0000-4000-8000-000000000501|messaging.webhook.read|Webhook: read|tenant|Read secret-free webhook endpoint and delivery metadata' ||
       E'\n' ||
       '10000000-0000-4000-8000-000000000502|messaging.webhook.manage|Webhook: manage|tenant|Disable tenant webhook endpoints' ||
       E'\n' ||
       '10000000-0000-4000-8000-000000000510|finance.wallet.read|Wallet: read|tenant|Read bounded wallet projections' ||
       E'\n' ||
       '10000000-0000-4000-8000-000000000511|finance.ledger.read|Ledger: read|tenant|Read immutable journal summaries'
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'IAM system role seed permission precondition failed';
    END IF;
END;
$permission_identity_precondition$;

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

-- 051 precedes reference-role creation on a fresh database, so make its
-- intended owner/admin webhook grants exact after 000_reference.sql runs.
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

DO $system_role_postcondition$
BEGIN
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
           AND permission.code IN ('finance.wallet.read', 'finance.ledger.read')
           AND NOT EXISTS (
               SELECT 1
                 FROM desired
                WHERE desired.role_code = role.code
                  AND desired.permission_code = permission.code
           )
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
            MESSAGE = 'IAM system role seed postcondition failed';
    END IF;
END;
$system_role_postcondition$;

COMMIT;
