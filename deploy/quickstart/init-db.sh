#!/bin/sh
set -eu

# Local Quickstart one-shot DB initializer:
# 1. Waits for GoTrue auth.sessions schema migration to finish.
# 2. Applies all forward SQL migrations idempotently.
# 3. Provisions least-privilege runtime database roles.
# 4. Applies reference roles/permissions and optional INTL demo tenant seed.

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"

export PGSSLMODE=disable

echo "quickstart-init: waiting for GoTrue auth.sessions table..."
tries=0
until psql -X -Atq -c "SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='auth' AND c.relname='sessions'" | grep -q '^1$'; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    echo "error: timed out waiting for GoTrue schema migrations" >&2
    exit 1
  fi
  sleep 1
done

echo "quickstart-init: applying SQL migrations..."
sh /workspace/deploy/compose/bin/run-migrations.sh

echo "quickstart-init: provisioning least-privilege runtime roles..."
sh /workspace/deploy/compose/bin/provision-runtime-roles.sh

echo "quickstart-init: ensuring reference roles & permissions..."
has_roles=$(psql -X -Atq -c "SELECT count(*) FROM iam.roles WHERE code = 'tenant_owner'")
if [ "$has_roles" = "0" ]; then
  psql -X --no-psqlrc -v ON_ERROR_STOP=1 -q -f /workspace/supabase/seeds/000_reference.sql
fi

has_p5_perms=$(psql -X -Atq -c "SELECT count(*) FROM iam.permissions WHERE code = 'messages.send'")
if [ "$has_p5_perms" = "0" ]; then
  psql -X --no-psqlrc -v ON_ERROR_STOP=1 -q -f /workspace/supabase/seeds/220_phase5_system_role_permissions.sql
fi

# Ensure migration-added tenant permissions (e.g. message.read, message.send)
# are linked to system tenant roles seeded by 000_reference.sql.
psql -X --no-psqlrc -v ON_ERROR_STOP=1 -q <<'SQL'
INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
 CROSS JOIN iam.permissions AS permission
 WHERE role.code = 'tenant_owner'
   AND role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
   AND permission.scope = 'tenant'
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
  JOIN iam.permissions AS permission
    ON permission.code IN ('message.read', 'message.send')
 WHERE role.code IN ('tenant_admin', 'tenant_operator')
   AND role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
ON CONFLICT DO NOTHING;
SQL

if [ "${DEMO_SEED:-true}" = "true" ] && [ "${APP_ENV:-local}" = "local" ]; then
  echo "quickstart-init: applying idempotent INTL demo tenant seed..."
  psql -X --no-psqlrc -v ON_ERROR_STOP=1 -q -f /workspace/deploy/quickstart/seed-quickstart-intl.sql
fi

echo "quickstart-init: database ready"
