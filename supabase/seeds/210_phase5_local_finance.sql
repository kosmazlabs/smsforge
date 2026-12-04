BEGIN;

-- Synthetic local/CI roles are created by 200_local_identities.sql.  Keep their
-- Phase 5 capabilities in this later seed so production role templates and the
-- identity fixture remain independently reviewable.
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '21000000-0000-4000-8000-000000000001'::uuid, permission.id
FROM iam.permissions AS permission
WHERE permission.code IN (
  'finance.wallet.read','finance.ledger.read','finance.pricing.read','finance.taxes.read',
  'finance.payments.read','finance.payments.manage','finance.invoices.read',
  'finance.reconciliation.read','reports.read','reports.export'
)
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT '21000000-0000-4000-8000-000000000002'::uuid, permission.id
FROM iam.permissions AS permission
WHERE permission.code IN (
  'finance.wallet.read','finance.ledger.read','finance.pricing.read','finance.taxes.read',
  'finance.payments.read','finance.invoices.read','finance.reconciliation.read','reports.read','reports.export'
)
ON CONFLICT DO NOTHING;

COMMIT;
