#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077

sms_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sms_db_image="${RLS_DB_IMAGE:-supabase/postgres:17.6.1.136}"
sms_auth_image="${AUTH_IMAGE:-supabase/gotrue:v2.189.0}"
sms_container_name="sms-platform-rls-$(id -u)-$$"
sms_started=0
sms_work_dir="$(mktemp -d /tmp/sms-platform-rls.XXXXXX)"

case "$sms_container_name" in
  sms-platform-rls-[0-9]*-[0-9]*) ;;
  *) printf 'refusing unsafe RLS test container name\n' >&2; exit 1 ;;
esac

cleanup() {
  if [ "$sms_started" -eq 1 ]; then
    docker rm -f "$sms_container_name" >/dev/null 2>&1 || true
  fi
  case "$sms_work_dir" in
    /tmp/sms-platform-rls.*) rm -rf -- "$sms_work_dir" ;;
    *) printf 'refusing unsafe RLS test cleanup path\n' >&2 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

bash "$sms_root/supabase/tests/static-check.sh"

mkdir -p "$sms_work_dir/supabase"
cp -a "$sms_root/supabase/migrations" "$sms_root/supabase/seeds" \
  "$sms_root/supabase/tests" "$sms_work_dir/supabase/"
mkdir -p "$sms_work_dir/runner"
cp -a "$sms_root/deploy/compose/bin/apply-seeds.sh" "$sms_work_dir/runner/"
cp -a "$sms_root/deploy/compose/supabase/volumes/db/webhooks.sql" \
  "$sms_work_dir/runner/"

docker image inspect "$sms_db_image" >/dev/null 2>&1 || {
  printf 'missing %s; pull the exact image before running RLS tests\n' "$sms_db_image" >&2
  exit 1
}

sms_password="$(openssl rand -hex 24)"
docker run -d --rm --name "$sms_container_name" --network none --shm-size 256m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,noexec,size=1g -e POSTGRES_PASSWORD="$sms_password" -v "$sms_work_dir:/workspace:ro" "$sms_db_image" >/dev/null
sms_started=1
unset sms_password

sms_ready_streak=0
for sms_attempt in $(seq 1 120); do
	if docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c 'SELECT 1' 2>/dev/null \
		| grep -qx '1'; then
		sms_ready_streak=$((sms_ready_streak + 1))
		if [ "$sms_ready_streak" -ge 5 ]; then
			break
		fi
	else
		sms_ready_streak=0
	fi
	if [ "$sms_attempt" -eq 120 ]; then
		docker logs "$sms_container_name" >&2
		printf 'RLS test database did not remain SQL-ready for five consecutive checks\n' >&2
		exit 1
	fi
	sleep 1
done

# Auth-owned schemas must come from the real pinned GoTrue migration binary,
# not test-created tables that could hide an incompatible provider schema.
# The migration process shares the network-none DB namespace; no host port or
# external network is opened. Only disposable random fixture credentials exist.
docker image inspect "$sms_auth_image" >/dev/null 2>&1 || {
    printf 'pinned GoTrue image is unavailable locally\n' >&2
    exit 1
}
sms_auth_db_password=$(openssl rand -hex 24)
sms_auth_jwt_secret=$(openssl rand -hex 32)
docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<SQL
ALTER ROLE supabase_auth_admin PASSWORD '$sms_auth_db_password';
SQL
docker run --rm --network "container:$sms_container_name" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
    -e GOTRUE_DB_DRIVER=postgres \
    -e "GOTRUE_DB_DATABASE_URL=postgres://supabase_auth_admin:$sms_auth_db_password@127.0.0.1:5432/postgres?sslmode=disable" \
    -e "GOTRUE_JWT_SECRET=$sms_auth_jwt_secret" -e GOTRUE_SITE_URL=http://localhost \
    -e API_EXTERNAL_URL=http://localhost/auth/v1 -e GOTRUE_LOG_LEVEL=error \
    "$sms_auth_image" auth migrate
unset sms_auth_db_password sms_auth_jwt_secret
printf 'Pinned GoTrue schema migrations: passed (network-none database namespace)\n'

# Mirror the production runner ledger so runtime-integrity tests exercise the
# exact repository SHA-256 chain rather than an artificial fixture value.
docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
  -U supabase_admin -d postgres <<'SQL'
CREATE SCHEMA IF NOT EXISTS supabase_migrations;
CREATE TABLE IF NOT EXISTS supabase_migrations.sms_project_migrations (
    version text PRIMARY KEY CHECK (version ~ '^[0-9]{14}$'),
    migration_name text NOT NULL UNIQUE,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE supabase_migrations.sms_project_migrations FROM PUBLIC;
SQL

prepare_media_session_066_backfill() {
	docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<'SQL'
CREATE SCHEMA IF NOT EXISTS supabase_migrations;
CREATE TABLE IF NOT EXISTS supabase_migrations.seed_history (
 seed_name text PRIMARY KEY, checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'), applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON supabase_migrations.seed_history FROM PUBLIC;
SQL
	sms_seed_100="$sms_work_dir/supabase/seeds/100_development.sql"
	sms_seed_100_checksum=$(sha256sum "$sms_seed_100" | awk '{print $1}')
	sms_seed_100_rows=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT count(*) FROM supabase_migrations.seed_history WHERE seed_name='100_development.sql' AND checksum='$sms_seed_100_checksum'")
	if [ "$sms_seed_100_rows" -eq 0 ]; then
		docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -f /workspace/supabase/seeds/100_development.sql
		docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<SQL
INSERT INTO supabase_migrations.seed_history(seed_name,checksum) VALUES ('100_development.sql','$sms_seed_100_checksum');
SQL
	fi
	sms_066_fixture_rows=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT count(*) FROM media.session_actions WHERE id='a6620000-0000-4000-8000-000000000012'")
	if [ "$sms_066_fixture_rows" -eq 0 ]; then
		docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -f /workspace/supabase/tests/media-session-core-upgrade-fixture.sql
	elif [ "$sms_066_fixture_rows" -ne 1 ]; then
		printf '066 N-1 fixture cardinality is not exact\n' >&2
		exit 1
	fi
}

verify_media_session_066_backfill() {
	sms_066_backfill_result=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT (SELECT count(*) FROM media.session_actions),(SELECT count(*) FROM media.sessions),(SELECT count(*) FROM media.session_attempts),(SELECT count(*) FROM media.session_actions a JOIN media.sessions s ON s.source_action_id=a.id JOIN media.session_attempts t ON t.source_action_id=a.id WHERE media.session_core_document_v1(s)=media.expected_session_core_document_v1(a) AND media.session_attempt_document_v1(t)=media.expected_session_attempt_document_v1(a));")
	[ "$sms_066_backfill_result" = '1|1|1|1' ] || {
		printf '066 nonempty N-1 exact backfill failed: %s\n' "$sms_066_backfill_result" >&2
		exit 1
	}
	docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM media.session_attempts WHERE source_action_id='a6620000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6620000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6620000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6620000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6620000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6620000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6620000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6620000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6620000-0000-4000-8000-000000000012';
COMMIT;
SQL
}


prepare_media_session_067_backfill() {
	sms_067_fixture_rows=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT count(*) FROM media.xms_provider_events WHERE event_id IN('lifecycle-established-067','lifecycle-failover-067','lifecycle-ended-067')")
	if [ "$sms_067_fixture_rows" -eq 0 ]; then
		docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -f /workspace/supabase/tests/media-session-lifecycle-upgrade-fixture.sql
	elif [ "$sms_067_fixture_rows" -ne 3 ]; then
		printf '067 N-1 fixture cardinality is not exact\n' >&2
		exit 1
	fi
}

verify_media_session_067_backfill() {
	sms_067_backfill_result=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT (SELECT count(*) FROM media.xms_provider_events WHERE event_id='lifecycle-established-067'),(SELECT count(*) FROM media.session_lifecycle_events WHERE event_id='lifecycle-established-067'),(SELECT count(*) FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013'),(SELECT count(*) FROM media.xms_provider_events x JOIN media.session_lifecycle_events e ON (e.deployment_id,e.tenant_id,e.provider_id,e.profile_id,e.event_id)=(x.deployment_id,x.tenant_id,x.provider_id,x.profile_id,x.event_id) JOIN media.session_lifecycle l ON (l.deployment_id,l.tenant_id,l.session_id)=(e.deployment_id,e.tenant_id,e.session_id) WHERE x.event_id IN('lifecycle-established-067','lifecycle-failover-067','lifecycle-ended-067') AND media.session_lifecycle_event_document_v1(e)=media.expected_session_lifecycle_event_v1(x) AND media.session_lifecycle_document_v1(l)=media.expected_session_lifecycle_v1(l.deployment_id,l.tenant_id,l.session_id)),(SELECT count(*) FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013' AND confirmed_state='ended' AND confirmed_rank=3 AND last_source_applied_version=4 AND failover_count=1 AND node_token='node-upgrade-b' AND duration_seconds=0 AND termination_code='normal');")
	[ "$sms_067_backfill_result" = '1|1|1|3|1' ] || {
		printf '067 nonempty N-1 exact backfill failed: %s\n' "$sms_067_backfill_result" >&2
		exit 1
	}
	docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM media.session_lifecycle WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE event_id IN('lifecycle-established-067','lifecycle-failover-067','lifecycle-ended-067');
DELETE FROM media.xms_provider_events WHERE event_id IN('lifecycle-established-067','lifecycle-failover-067','lifecycle-ended-067');
DELETE FROM media.xms_session_bindings WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6670000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6670000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6670000-0000-4000-8000-000000000012';
COMMIT;
SQL
}


prepare_media_session_068_backfill() {
	sms_068_fixture_rows=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT count(*) FROM media.xms_provider_events WHERE event_id IN('lifecycle-established-068','quality-a-068','quality-b-068','lifecycle-failover-068')")
	if [ "$sms_068_fixture_rows" -eq 0 ]; then
		docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -f /workspace/supabase/tests/media-session-telemetry-upgrade-fixture.sql
	elif [ "$sms_068_fixture_rows" -ne 4 ]; then
		printf '068 N-1 fixture cardinality is not exact\n' >&2
		exit 1
	fi
}

verify_media_session_068_backfill() {
	sms_068_backfill_result=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "
SELECT
 (SELECT count(*) FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013' AND event_type='media_quality'),
 (SELECT count(*) FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 (SELECT count(*) FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013'),
 (SELECT count(*) FROM media.xms_provider_events x JOIN media.session_quality_observations o ON (o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id)=(x.deployment_id,x.tenant_id,x.provider_id,x.profile_id,x.event_id) WHERE x.session_id='a6680000-0000-4000-8000-000000000013' AND x.event_type='media_quality' AND o.source_request_hash=x.request_hash AND o.source_applied_version=x.applied_version AND o.occurred_at_nanos=x.occurred_at_nanos AND o.occurred_at=media.lifecycle_nanos_rfc3339_v1(x.occurred_at_nanos) AND o.site_id=x.event_document->>'site_id' AND o.deployment_epoch=(x.event_document->>'deployment_epoch')::bigint AND o.packet_loss_basis_points=(x.event_document->>'packet_loss_basis_points')::integer AND o.jitter_milliseconds=(x.event_document->>'jitter_milliseconds')::integer AND o.round_trip_milliseconds=(x.event_document->>'round_trip_milliseconds')::integer AND o.received_at=x.applied_at),
 (SELECT count(*) FROM media.session_quality q JOIN media.session_quality_observations o ON (o.deployment_id,o.tenant_id,o.provider_id,o.profile_id,o.source_event_id)=(q.deployment_id,q.tenant_id,q.provider_id,q.profile_id,q.last_source_event_id) JOIN media.xms_session_bindings b ON (b.deployment_id,b.tenant_id,b.session_id)=(q.deployment_id,q.tenant_id,q.session_id) WHERE q.session_id='a6680000-0000-4000-8000-000000000013' AND b.quality_watermark_nanos=q.quality_watermark_nanos AND q.last_source_event_id='quality-b-068' AND q.last_source_request_hash=repeat('95',32) AND q.last_source_applied_version=4 AND q.quality_watermark_nanos=o.occurred_at_nanos AND q.observed_at=o.occurred_at AND q.packet_loss_basis_points=40 AND q.jitter_milliseconds=50 AND q.round_trip_milliseconds=60 AND q.observation_count=2),
 ((SELECT count(*) FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_rtcp WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013')+(SELECT count(*) FROM media.session_leg_quality WHERE session_id='a6680000-0000-4000-8000-000000000013'));")
	[ "$sms_068_backfill_result" = '2|2|1|2|1|0' ] || {
		printf '068 nonempty N-1 exact quality backfill or no-synthetic-leg invariant failed: %s\n' "$sms_068_backfill_result" >&2
		exit 1
	}
	docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM media.session_leg_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_rtcp_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_legs WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_leg_authority_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_quality_observations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations WHERE session_id='a6680000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.sessions WHERE source_action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions WHERE id='a6680000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents WHERE id='a6680000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts WHERE id='a6680000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry WHERE action_id='a6680000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox WHERE aggregate_id='a6680000-0000-4000-8000-000000000012';
COMMIT;
SQL
}


prepare_media_cdr_069_upgrade() {
  sms_069_fixture_rows=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT count(*) FROM media.xms_provider_events WHERE session_id='a6680000-0000-4000-8000-000000000013'")
  [ "$sms_069_fixture_rows" -eq 0 ] || {
    printf '069 N-1 fixture requires sterile 068 state, found %s provider events\n' \
      "$sms_069_fixture_rows" >&2
    exit 1
  }
  docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
    -U supabase_admin -d postgres \
    -f /workspace/supabase/tests/media-cdr-finality-upgrade-fixture.sql
  sms_069_finance_before=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
}

verify_media_cdr_069_upgrade() {
  sms_069_upgrade_result=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM media.sessions WHERE id='a6680000-0000-4000-8000-000000000013')||'|'||(SELECT count(*) FROM media.session_attempts WHERE id='a6680000-0000-4000-8000-000000000014')||'|'||(SELECT count(*) FROM media.xms_session_bindings WHERE session_id='a6680000-0000-4000-8000-000000000013' AND version=5 AND binding_document#>>'{session,site_id}'='site-primary' AND (binding_document#>>'{session,deployment_epoch}')::bigint=7)||'|'||(SELECT count(*) FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013' AND confirmed_state='active')||'|'||(SELECT count(*) FROM media.cdr_records)||'|'||(SELECT count(*) FROM media.cdr_lineage_heads)||'|'||(SELECT count(*) FROM messaging.outbox WHERE aggregate_type='media_cdr')")
  [ "$sms_069_upgrade_result" = '1|1|1|1|0|0|0' ] || {
    printf '069 N-1 authority preservation/no-synthetic-CDR failed: %s\n' \
      "$sms_069_upgrade_result" >&2
    exit 1
  }
  sms_069_finance_after=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
  [ "$sms_069_finance_after" = "$sms_069_finance_before" ] || {
    printf '069 N-1 upgrade mutated financial state (%s -> %s)\n' \
      "$sms_069_finance_before" "$sms_069_finance_after" >&2
    exit 1
  }
  # Reuse the exact 068 projection verifier and its reviewed fixture cleanup so
  # numbered 069 attacks can recreate the same IDs in a sterile database.
  verify_media_session_068_backfill
}


prepare_media_assets_070_upgrade() {
  sms_070_fixture_rows=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT count(*) FROM media.sessions WHERE id='a6680000-0000-4000-8000-000000000013'")
  [ "$sms_070_fixture_rows" -eq 0 ] || {
    printf '070 N-1 fixture requires sterile 069 authority state, found %s sessions\n' \
      "$sms_070_fixture_rows" >&2
    exit 1
  }
  docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
    -U supabase_admin -d postgres \
    -f /workspace/supabase/tests/media-assets-playback-upgrade-fixture.sql
  sms_070_finance_before=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
}

verify_media_assets_070_upgrade() {
  sms_070_upgrade_result=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM media.sessions WHERE id='a6680000-0000-4000-8000-000000000013' AND state='active')||'|'||(SELECT count(*) FROM media.session_lifecycle WHERE session_id='a6680000-0000-4000-8000-000000000013' AND confirmed_state='active' AND site_id='site-primary' AND deployment_epoch=7)||'|'||((SELECT count(*) FROM media.assets)+(SELECT count(*) FROM media.asset_grants)+(SELECT count(*) FROM media.asset_accesses)+(SELECT count(*) FROM media.playback_actions)+(SELECT count(*) FROM media.playback_operations)+(SELECT count(*) FROM media.playback_events))||'|'||(SELECT count(*) FROM messaging.outbox WHERE aggregate_type IN('media_asset','media_asset_grant','media_asset_access','media_playback'))||'|'||((SELECT count(*) FROM media.cdr_records)+(SELECT count(*) FROM media.cdr_lineage_heads))")
  [ "$sms_070_upgrade_result" = '1|1|0|0|0' ] || {
    printf '070 N-1 authority preservation/no-synthetic-media failed: %s\n' \
      "$sms_070_upgrade_result" >&2
    exit 1
  }
  sms_070_finance_after=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
  [ "$sms_070_finance_after" = "$sms_070_finance_before" ] || {
    printf '070 N-1 upgrade mutated financial state (%s -> %s)\n' \
      "$sms_070_finance_before" "$sms_070_finance_after" >&2
    exit 1
  }
  verify_media_session_068_backfill
}

verify_media_object_gateway_071_upgrade() {
  sms_071_upgrade_result=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM pg_roles WHERE rolname='svc_media_object_gateway' AND NOT rolcanlogin AND NOT rolinherit AND NOT rolbypassrls AND NOT rolsuper)||'|'||(SELECT count(*) FROM pg_class WHERE oid='media.protected_object_fetches'::regclass AND relrowsecurity AND relforcerowsecurity)||'|'||(SELECT count(*) FROM media.protected_object_fetches)||'|'||has_function_privilege('svc_media_gateway','media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)','EXECUTE')::integer||'|'||has_function_privilege('svc_media_object_gateway','media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)','EXECUTE')::integer||'|'||has_function_privilege('svc_control_api','media.redeem_media_asset_grant_v1(uuid,text,bigint,uuid,uuid,bytea,text,integer,bytea,timestamp with time zone)','EXECUTE')::integer")
  [ "$sms_071_upgrade_result" = '1|1|0|0|0|1' ] || {
    printf '071 N-1 protected-object/legacy-redemption authority failed: %s\n' \
      "$sms_071_upgrade_result" >&2
    exit 1
  }
  # 071 is additive: reuse the exact 070 authority/no-synthetic/finance gate
  # and its reviewed 068 fixture cleanup after pinning the new high-water ACL.
  verify_media_assets_070_upgrade
}

verify_dialogic_authority_high_water_072_upgrade() {
  sms_072_upgrade_result=$(docker exec "$sms_container_name" \
    psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
    "SELECT (SELECT count(*) FROM pg_class WHERE oid='media.dialogic_customer_authority_v2_high_water'::regclass AND relrowsecurity AND relforcerowsecurity)||'|'||(SELECT count(*) FROM media.dialogic_customer_authority_v2_high_water)||'|'||has_table_privilege('svc_media_gateway','media.dialogic_customer_authority_v2_high_water','SELECT')::integer||'|'||has_function_privilege('svc_media_gateway','media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)','EXECUTE')::integer||'|'||has_function_privilege('svc_routing','media.commit_dialogic_customer_authority_v2_high_water_v1(uuid,uuid,json)','EXECUTE')::integer")
  [ "$sms_072_upgrade_result" = '1|0|0|1|0' ] || {
    printf '072 N-1 high-water FORCE-RLS/RPC authority failed: %s\n' \
      "$sms_072_upgrade_result" >&2
    exit 1
  }
  # 072 is additive. Re-run the exact 071 object-gateway authority and its
  # no-synthetic-media/finance proof after applying the new high-water table.
  verify_media_object_gateway_071_upgrade
}

prepare_pg_net_074_fixture() {
	prepare_media_assets_070_upgrade
	docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
		-U supabase_admin -d postgres -f /workspace/runner/webhooks.sql
	sms_074_vulnerable_result=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT has_schema_privilege('svc_standby_readiness','net','USAGE')::integer||'|'||has_function_privilege('svc_standby_readiness','net.http_delete(text,jsonb,jsonb,integer,jsonb)','EXECUTE')::integer||'|'||has_table_privilege('svc_standby_readiness','net.http_request_queue','SELECT')::integer||'|'||has_sequence_privilege('svc_standby_readiness','net.http_request_queue_id_seq','USAGE')::integer||'|'||has_function_privilege('anon','supabase_functions.http_request()','EXECUTE')::integer||'|'||has_function_privilege('anon','net.http_get(text,jsonb,jsonb,integer)','EXECUTE')::integer")
	[ "$sms_074_vulnerable_result" = '1|1|1|1|1|1' ] || {
		printf '074 fixture did not reproduce the reviewed pg_net PUBLIC/anon exposure: %s\n' \
			"$sms_074_vulnerable_result" >&2
		exit 1
	}
}

verify_pg_net_074_upgrade() {
	sms_074_hardened_result=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT has_schema_privilege('svc_standby_readiness','net','USAGE')::integer||'|'||has_function_privilege('svc_standby_readiness','net.http_delete(text,jsonb,jsonb,integer,jsonb)','EXECUTE')::integer||'|'||has_table_privilege('svc_standby_readiness','net.http_request_queue','SELECT')::integer||'|'||has_sequence_privilege('svc_standby_readiness','net.http_request_queue_id_seq','USAGE')::integer||'|'||has_schema_privilege('anon','net','USAGE')::integer||'|'||has_function_privilege('anon','net.http_get(text,jsonb,jsonb,integer)','EXECUTE')::integer||'|'||has_schema_privilege('supabase_functions_admin','net','USAGE')::integer||'|'||has_function_privilege('supabase_functions_admin','net.http_get(text,jsonb,jsonb,integer)','EXECUTE')::integer||'|'||has_function_privilege('anon','supabase_functions.http_request()','EXECUTE')::integer")
	[ "$sms_074_hardened_result" = '0|0|0|0|0|0|1|1|1' ] || {
		printf '074 pg_net boundary or Supabase wrapper preservation failed: %s\n' \
			"$sms_074_hardened_result" >&2
		exit 1
	}
	verify_dialogic_authority_high_water_072_upgrade
}

prepare_playback_final_cdr_075_upgrade() {
	sms_075_fixture_rows=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT (SELECT count(*) FROM media.session_actions WHERE id='a6670000-0000-4000-8000-000000000012')+(SELECT count(*) FROM media.playback_actions WHERE id='a6750000-0000-4000-8000-000000000030')+(SELECT count(*) FROM media.playback_operations WHERE id='a6750000-0000-4000-8000-000000000040')+(SELECT count(*) FROM media.cdr_records WHERE cdr_record_id='a6750000-0000-4000-8000-000000000061')")
	[ "$sms_075_fixture_rows" -eq 0 ] || {
		printf '075 N-1 fixture requires sterile causal IDs, found %s rows\n' \
			"$sms_075_fixture_rows" >&2
		exit 1
	}
	docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
		-U supabase_admin -d postgres \
		-f /workspace/supabase/tests/playback-final-cdr-authority-upgrade-fixture.sql
	sms_075_finance_before=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
}

cleanup_playback_final_cdr_075_fixture() {
	docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
		-U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL session_replication_role=replica;
DELETE FROM media.playback_final_cdr_authorizations
 WHERE operation_id='a6750000-0000-4000-8000-000000000040';
DELETE FROM media.cdr_lineage_heads
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.cdr_records
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.playback_events
 WHERE playback_action_id='a6750000-0000-4000-8000-000000000030';
DELETE FROM media.playback_operations
 WHERE playback_action_id='a6750000-0000-4000-8000-000000000030';
DELETE FROM media.asset_accesses
 WHERE asset_id='a6750000-0000-4000-8000-000000000022';
DELETE FROM media.asset_grants
 WHERE asset_id='a6750000-0000-4000-8000-000000000022';
DELETE FROM media.playback_actions
 WHERE id='a6750000-0000-4000-8000-000000000030';
DELETE FROM media.assets
 WHERE id='a6750000-0000-4000-8000-000000000022';
DELETE FROM objectstore.scan_results
 WHERE id='a6750000-0000-4000-8000-000000000021';
DELETE FROM objectstore.objects
 WHERE id='a6750000-0000-4000-8000-000000000020';
DELETE FROM media.session_lifecycle
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_lifecycle_events
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_provider_events
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_session_bindings
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.xms_effect_operations
 WHERE session_id='a6670000-0000-4000-8000-000000000013';
DELETE FROM media.session_attempts
 WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.sessions
 WHERE source_action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.reconciliation_items
 WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.semantic_quarantines
 WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.session_actions
 WHERE id='a6670000-0000-4000-8000-000000000012';
DELETE FROM media.delivery_intents
 WHERE id='a6670000-0000-4000-8000-000000000011';
DELETE FROM media.dmd_trigger_receipts
 WHERE id='a6670000-0000-4000-8000-000000000010';
DELETE FROM media.identity_registry
 WHERE action_id='a6670000-0000-4000-8000-000000000012';
DELETE FROM messaging.outbox
 WHERE aggregate_id IN (
   'a6670000-0000-4000-8000-000000000012',
   'a6750000-0000-4000-8000-000000000030'
 ) OR id='a6750000-0000-4000-8000-000000000060'
   OR (aggregate_type='media_cdr'
       AND aggregate_id='a6670000-0000-4000-8000-000000000013');
COMMIT;
SQL
}

verify_playback_final_cdr_075_upgrade() {
	sms_075_upgrade_result=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT (SELECT count(*) FROM media.playback_actions WHERE id='a6750000-0000-4000-8000-000000000030')||'|'||(SELECT count(*) FROM media.playback_operations WHERE id='a6750000-0000-4000-8000-000000000040' AND state='completed' AND action_fence_version=4)||'|'||(SELECT count(*) FROM media.cdr_records WHERE cdr_record_id='a6750000-0000-4000-8000-000000000061' AND finality='final')||'|'||(SELECT count(*) FROM media.playback_final_cdr_authorizations)||'|'||(SELECT count(*) FROM pg_class WHERE oid='media.playback_final_cdr_authorizations'::regclass AND relrowsecurity AND relforcerowsecurity)||'|'||has_table_privilege('svc_media_gateway','media.playback_final_cdr_authorizations','SELECT')::integer||'|'||has_function_privilege('svc_media_gateway','media.apply_session_cdr_v1(uuid,text,bigint,uuid,uuid,uuid,jsonb)','EXECUTE')::integer||'|'||has_function_privilege('svc_media_gateway','media.apply_completed_playback_final_cdr_v1(uuid,uuid,uuid,uuid,jsonb)','EXECUTE')::integer||'|'||has_function_privilege('svc_media_gateway','media.lookup_playback_final_cdr_authorization_v1(uuid,uuid,uuid)','EXECUTE')::integer||'|'||has_function_privilege('svc_media_gateway','messaging.lock_media_outbox_rows_v1(uuid,uuid,uuid[])','EXECUTE')::integer")
	[ "$sms_075_upgrade_result" = '1|1|1|0|1|0|0|1|1|0' ] || {
		printf '075 N-1 playback/CDR/RLS/ACL authority failed: %s\n' \
			"$sms_075_upgrade_result" >&2
		exit 1
	}
	sms_075_finance_after=$(docker exec "$sms_container_name" \
		psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
		"SELECT (SELECT count(*) FROM billing.ledger_transactions)||'|'||(SELECT count(*) FROM billing.wallet_holds)||'|'||(SELECT count(*) FROM billing.provider_cdrs)")
	[ "$sms_075_finance_after" = "$sms_075_finance_before" ] || {
		printf '075 N-1 upgrade mutated financial state (%s -> %s)\n' \
			"$sms_075_finance_before" "$sms_075_finance_after" >&2
		exit 1
	}
	cleanup_playback_final_cdr_075_fixture
}

iam_bff_v2_upgrade_snapshot() {
    docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres -c "
SELECT encode(sha256(convert_to(jsonb_build_object(
    'sessions', (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_hash) FROM iam.bff_sessions s),
    'memberships', (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM iam.memberships m),
    'platform_memberships', (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM iam.platform_memberships m),
    'profiles', (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) FROM iam.profiles p)
)::text,'UTF8')),'hex');"
}

prepare_iam_bff_v2_upgrade() {
    docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres \
        -f /workspace/supabase/tests/iam-bff-membership-v2-upgrade-fixture.sql
    sms_079_before=$(iam_bff_v2_upgrade_snapshot)
    [ "${#sms_079_before}" -eq 64 ] || {
        printf '079 nonempty N-1 snapshot missing\n' >&2
        exit 1
    }
}

verify_iam_bff_v2_upgrade() {
    sms_079_after=$(iam_bff_v2_upgrade_snapshot)
    [ "$sms_079_before" = "$sms_079_after" ] || {
        printf '079 altered existing IAM state or synthesized membership\n' >&2
        exit 1
    }
    docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL app.deployment_id = '30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id = 'a0791000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
DO $$
BEGIN
    IF (SELECT count(*) FROM iam.control_bff_session_find_v2(decode(repeat('79',32),'hex'))) <> 1
       OR (SELECT count(*) FROM iam.control_list_active_memberships_v2(
           'a0791000-0000-4000-8000-000000000001',statement_timestamp())) <> 1 THEN
        RAISE EXCEPTION '079 cannot read preserved v1 state via v2';
    END IF;
END;
$$;
RESET ROLE;
DELETE FROM iam.bff_sessions WHERE subject_id='a0791000-0000-4000-8000-000000000001';
DELETE FROM iam.memberships WHERE user_id='a0791000-0000-4000-8000-000000000001';
DELETE FROM iam.roles WHERE id='a0791000-0000-4000-8000-000000000004';
DELETE FROM iam.profiles WHERE id='a0791000-0000-4000-8000-000000000001';
DELETE FROM auth.users WHERE id='a0791000-0000-4000-8000-000000000001';
COMMIT;
SQL
    printf '079 nonempty N-1 IAM upgrade: passed (existing state unchanged, v2 reads v1, no synthesized membership)\n'
}

iam_api_key_v2_upgrade_snapshot() {
    docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres -c "
SELECT encode(sha256(convert_to(jsonb_build_object(
    'keys', (SELECT jsonb_agg(to_jsonb(k)-'authorized_by_esign_session_id' ORDER BY k.id) FROM iam.api_keys k),
    'esign', (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM iam.esign_sessions e),
    'audit', (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM audit.events a)
)::text,'UTF8')),'hex');"
}

prepare_iam_api_key_v2_upgrade() {
    docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres \
        -f /workspace/supabase/tests/iam-api-key-v2-upgrade-fixture.sql
    sms_080_before=$(iam_api_key_v2_upgrade_snapshot)
    [ "${#sms_080_before}" -eq 64 ] || {
        printf '080 nonempty N-1 snapshot missing\n' >&2
        exit 1
    }
}

verify_iam_api_key_v2_upgrade() {
    sms_080_after=$(iam_api_key_v2_upgrade_snapshot)
    [ "$sms_080_before" = "$sms_080_after" ] || {
        printf '080 rewrote existing keys, e-sign evidence or audit\n' >&2
        exit 1
    }
    docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
        -U supabase_admin -d postgres <<'SQL'
BEGIN;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='';
SET LOCAL ROLE svc_control_api;
DO $$
BEGIN
    IF (SELECT count(*) FROM iam.control_api_key_find_v2('smsk_v1_f1b_upgrade_read'))<>1
       OR (SELECT count(*) FROM iam.control_api_key_find_v2('smsk_v1_f1b_upgrade_send'))<>0 THEN
        RAISE EXCEPTION '080 legacy compatibility or fail-closed send boundary failed';
    END IF;
END;
$$;
RESET ROLE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.api_keys WHERE authorized_by_esign_session_id IS NOT NULL) THEN
        RAISE EXCEPTION '080 synthesized send authority from legacy keys';
    END IF;
END;
$$;
DELETE FROM iam.api_keys WHERE id IN (
    'a0801000-0000-4000-8000-000000000001','a0801000-0000-4000-8000-000000000002');
COMMIT;
SQL
    printf '080 nonempty N-1 API-key upgrade: passed (existing rows unchanged, bounded read works, unbound send inert)\n'
}

iam_auth_session_upgrade_snapshot() {
    docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "
SELECT encode(sha256(convert_to(jsonb_build_object(
    'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.id) FROM auth.users u),
    'auth_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM auth.sessions s),
    'factors',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.id) FROM auth.mfa_factors f),
    'bff_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_hash) FROM iam.bff_sessions s),
    'profiles',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) FROM iam.profiles p),
    'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.id) FROM iam.api_keys k),
    'esign',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM iam.esign_sessions e),
    'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM audit.events a)
)::text,'UTF8')),'hex');"
}

prepare_iam_auth_session_upgrade() {
    docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
        -f /workspace/supabase/tests/iam-auth-session-upgrade-fixture.sql
    sms_081_before=$(iam_auth_session_upgrade_snapshot)
    [ "${#sms_081_before}" -eq 64 ] || { printf '081 N-1 snapshot missing\n' >&2; exit 1; }
}

verify_iam_auth_session_upgrade() {
    sms_081_after=$(iam_auth_session_upgrade_snapshot)
    [ "$sms_081_before" = "$sms_081_after" ] || {
        printf '081 changed preexisting Auth, BFF, profile, key, signature or audit rows\n' >&2
        exit 1
    }
    docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 -U supabase_admin -d postgres <<'SQL'
BEGIN;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM iam.subject_security_state) THEN
        RAISE EXCEPTION '081 synthesized password epochs or first-admin flags';
    END IF;
END; $$;
SET LOCAL app.deployment_id='30000000-0000-4000-8000-000000000001';
SET LOCAL app.actor_id='a0811000-0000-4000-8000-000000000001';
SET LOCAL ROLE svc_control_api;
DO $$ BEGIN
    IF (SELECT count(*) FROM iam.control_auth_session_state_v1(
        'a0811000-0000-4000-8000-000000000001','a0811000-0000-4000-8000-000000000003',statement_timestamp())
        WHERE assurance_level='aal2' AND NOT password_change_required)<>1
       OR (SELECT count(*) FROM iam.control_bff_session_find_v2(decode(repeat('81',32),'hex')))<>1 THEN
        RAISE EXCEPTION '081 could not observe preserved live Auth/BFF state';
    END IF;
END; $$;
RESET ROLE;
DELETE FROM iam.bff_sessions WHERE subject_id='a0811000-0000-4000-8000-000000000001';
DELETE FROM auth.users WHERE id='a0811000-0000-4000-8000-000000000001';
COMMIT;
SQL
    printf '081 nonempty N-1 Auth upgrade: passed (all prior rows unchanged, no synthetic security state)\n'
}

run_sql_set() {
  sms_label=$1
  sms_directory=$2
  sms_pattern=$3
  mapfile -t sms_files < <(find "$sms_directory" -maxdepth 1 -type f -name "$sms_pattern" -print | sort)
  [ "${#sms_files[@]}" -gt 0 ] || {
    printf 'no %s SQL files found\n' "$sms_label" >&2
    exit 1
  }
  for sms_file in "${sms_files[@]}"; do
    sms_relative="${sms_file#"$sms_work_dir"/}"
	sms_candidate_name=${sms_file##*/}
	sms_candidate_is_066=0
	if [ "$sms_candidate_name" = '20260824006600_media_session_core.sql' ]; then
		prepare_media_session_066_backfill
		sms_candidate_is_066=1
	fi
	sms_candidate_is_067=0
	if [ "$sms_candidate_name" = '20260824006700_media_session_lifecycle.sql' ]; then
		prepare_media_session_067_backfill
		sms_candidate_is_067=1
	fi
	sms_candidate_is_068=0
	if [ "$sms_candidate_name" = '20260824006800_media_session_legs_quality_rtcp.sql' ]; then
		prepare_media_session_068_backfill
		sms_candidate_is_068=1
	fi
	sms_candidate_is_074=0
	if [ "$sms_candidate_name" = '20260824007400_pg_net_runtime_privilege_boundary.sql' ]; then
		prepare_pg_net_074_fixture
		sms_candidate_is_074=1
	fi
    sms_candidate_is_079=0
    if [ "$sms_candidate_name" = '20260908007900_iam_bff_membership_v2.sql' ]; then
        prepare_iam_bff_v2_upgrade
        sms_candidate_is_079=1
    fi
    sms_candidate_is_080=0
    if [ "$sms_candidate_name" = '20260908008000_iam_api_key_v2_esign_binding.sql' ]; then
        prepare_iam_api_key_v2_upgrade
        sms_candidate_is_080=1
    fi
    sms_candidate_is_081=0
    if [ "$sms_candidate_name" = '20260908008100_auth_session_liveness_and_credential_epoch.sql' ]; then
        prepare_iam_auth_session_upgrade
        sms_candidate_is_081=1
    fi
    printf '%s %s\n' "$sms_label" "$sms_relative"
		if [ "$sms_label" = "upgrade" ]; then
			docker exec -e 'PGOPTIONS=-c lock_timeout=5s -c statement_timeout=60s' \
				"$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
				-U supabase_admin -d postgres -f "/workspace/$sms_relative"
		else
			if [ "$sms_label" = "test" ] &&
			   [ "$sms_candidate_name" = "065_dialogic_xms_effect_authority_attacks.sql" ]; then
				sms_065_compat_trigger_state=$(docker exec "$sms_container_name" \
					psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
					"SELECT count(*)::text || '|' || string_agg(tgname || ':' || tgenabled::text,',' ORDER BY tgname) FROM pg_trigger WHERE tgrelid='media.xms_provider_events'::regclass AND tgname IN('xms_provider_event_lifecycle','xms_provider_event_session_quality') AND NOT tgisinternal")
				[ "$sms_065_compat_trigger_state" = "2|xms_provider_event_lifecycle:O,xms_provider_event_session_quality:O" ] || {
					printf '065 compatibility isolation requires enabled 067 lifecycle and 068 quality triggers, found %s\n' \
						"$sms_065_compat_trigger_state" >&2
					exit 1
				}
				docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
					-U supabase_admin -d postgres -c \
					'ALTER TABLE media.xms_provider_events DISABLE TRIGGER xms_provider_event_lifecycle; ALTER TABLE media.xms_provider_events DISABLE TRIGGER xms_provider_event_session_quality'
				docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
					-U supabase_admin -d postgres -f "/workspace/$sms_relative"
				docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
					-U supabase_admin -d postgres -c \
					'ALTER TABLE media.xms_provider_events ENABLE TRIGGER xms_provider_event_lifecycle; ALTER TABLE media.xms_provider_events ENABLE TRIGGER xms_provider_event_session_quality'
				sms_065_compat_trigger_state=$(docker exec "$sms_container_name" \
					psql -X -Atq -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c \
					"SELECT count(*)::text || '|' || string_agg(tgname || ':' || tgenabled::text,',' ORDER BY tgname) FROM pg_trigger WHERE tgrelid='media.xms_provider_events'::regclass AND tgname IN('xms_provider_event_lifecycle','xms_provider_event_session_quality') AND NOT tgisinternal")
				[ "$sms_065_compat_trigger_state" = "2|xms_provider_event_lifecycle:O,xms_provider_event_session_quality:O" ] || {
					printf '065 compatibility isolation did not restore both lifecycle/quality triggers, found %s\n' \
						"$sms_065_compat_trigger_state" >&2
					exit 1
				}
			else
				docker exec "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
					-U supabase_admin -d postgres -f "/workspace/$sms_relative"
			fi
		fi
		if [ "$sms_label" = "test" ] && [ "$sms_candidate_name" = "070_media_assets_grants_playback_attacks.sql" ]; then
			verify_media_session_068_backfill
		fi
		if [ "$sms_label" = "test" ] && [ "$sms_candidate_name" = "071_media_protected_object_gateway_attacks.sql" ]; then
			verify_media_session_068_backfill
		fi
		if [ "$sms_candidate_is_066" -eq 1 ]; then
			verify_media_session_066_backfill
		fi
		if [ "$sms_candidate_is_067" -eq 1 ]; then
			verify_media_session_067_backfill
		fi
		if [ "$sms_candidate_is_068" -eq 1 ]; then
			verify_media_session_068_backfill
		fi
		if [ "$sms_candidate_is_074" -eq 1 ]; then
			verify_pg_net_074_upgrade
		fi
        if [ "$sms_candidate_is_079" -eq 1 ]; then
            verify_iam_bff_v2_upgrade
        fi
        if [ "$sms_candidate_is_080" -eq 1 ]; then
            verify_iam_api_key_v2_upgrade
        fi
        if [ "$sms_candidate_is_081" -eq 1 ]; then
            verify_iam_auth_session_upgrade
        fi
		if [ "$sms_label" = "apply" ] || [ "$sms_label" = "upgrade" ]; then
			sms_migration_name=${sms_file##*/}
			sms_migration_version=${sms_migration_name%%_*}
			case "$sms_migration_name" in
				[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]_[A-Za-z0-9]*.sql) ;;
				*) printf 'unsafe migration filename in RLS runner: %s\n' "$sms_migration_name" >&2; exit 1 ;;
			esac
			case "$sms_migration_name" in
				*[!A-Za-z0-9_.-]*) printf 'unsafe migration filename in RLS runner: %s\n' "$sms_migration_name" >&2; exit 1 ;;
			esac
			sms_migration_checksum=$(sha256sum "$sms_file" | awk '{print $1}')
			docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
				-U supabase_admin -d postgres <<SQL
INSERT INTO supabase_migrations.sms_project_migrations (
    version, migration_name, checksum
) VALUES (
    '$sms_migration_version', '$sms_migration_name', '$sms_migration_checksum'
);
SQL
		fi
	done
}

# Exercise a real previous-source-chain (N-1) upgrade in the same sterile
# PostgreSQL instance used by the authoritative catalog/RLS suite. Holding the
# final migration aside is deterministic because migration filenames are the
# ordered release chain; it is restored before the bounded upgrade call.
mapfile -t sms_migration_chain < <(find "$sms_work_dir/supabase/migrations" -maxdepth 1 -type f -name '*.sql' -print | sort)
[ "${#sms_migration_chain[@]}" -ge 2 ] || {
	printf 'N-1 migration gate requires at least two migrations\n' >&2
	exit 1
}
sms_latest_migration=${sms_migration_chain[${#sms_migration_chain[@]}-1]}
sms_previous_migration=${sms_migration_chain[${#sms_migration_chain[@]}-2]}
sms_latest_name=${sms_latest_migration##*/}
sms_previous_name=${sms_previous_migration##*/}
sms_latest_staged="$sms_work_dir/runner/$sms_latest_name"
mv -- "$sms_latest_migration" "$sms_latest_staged"
run_sql_set apply "$sms_work_dir/supabase/migrations" '*.sql'
sms_n_minus_one_count=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres -c 'SELECT count(*) FROM supabase_migrations.sms_project_migrations')
sms_n_minus_one_version=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres -c 'SELECT max(version) FROM supabase_migrations.sms_project_migrations')
[ "$sms_n_minus_one_count" -eq $((${#sms_migration_chain[@]} - 1)) ] && \
	[ "$sms_n_minus_one_version" = "${sms_previous_name%%_*}" ] || {
	printf 'N-1 migration ledger does not match the previous source chain\n' >&2
	exit 1
}
if [ "$sms_latest_name" = "20260824006600_media_session_core.sql" ]; then
	[ "$sms_previous_name" = "20260824006500_dialogic_xms_effect_authority.sql" ] || {
		printf '066 nonempty backfill hook requires exact 065 predecessor\n' >&2
		exit 1
	}
	prepare_media_session_066_backfill
fi
if [ "$sms_latest_name" = "20260824006700_media_session_lifecycle.sql" ]; then
	[ "$sms_previous_name" = "20260824006600_media_session_core.sql" ] || {
		printf '067 nonempty backfill hook requires exact 066 predecessor\n' >&2
		exit 1
	}
fi
if [ "$sms_latest_name" = "20260824006800_media_session_legs_quality_rtcp.sql" ]; then
	[ "$sms_previous_name" = "20260824006700_media_session_lifecycle.sql" ] || {
		printf '068 nonempty backfill hook requires exact 067 predecessor\n' >&2
		exit 1
	}
fi
if [ "$sms_latest_name" = "20260824006900_media_cdr_finality_handoff.sql" ]; then
	[ "$sms_previous_name" = "20260824006800_media_session_legs_quality_rtcp.sql" ] || {
		printf '069 nonempty upgrade hook requires exact 068 predecessor\n' >&2
		exit 1
	}
	prepare_media_cdr_069_upgrade
fi
if [ "$sms_latest_name" = "20260824007000_media_assets_grants_playback.sql" ]; then
	[ "$sms_previous_name" = "20260824006900_media_cdr_finality_handoff.sql" ] || {
		printf '070 nonempty upgrade hook requires exact 069 predecessor\n' >&2
		exit 1
	}
	prepare_media_assets_070_upgrade
fi
if [ "$sms_latest_name" = "20260824007100_media_protected_object_gateway.sql" ]; then
	[ "$sms_previous_name" = "20260824007000_media_assets_grants_playback.sql" ] || {
		printf '071 nonempty upgrade hook requires exact 070 predecessor\n' >&2
		exit 1
	}
	prepare_media_assets_070_upgrade
fi
if [ "$sms_latest_name" = "20260824007200_dialogic_customer_authority_v2_high_water.sql" ]; then
	[ "$sms_previous_name" = "20260824007100_media_protected_object_gateway.sql" ] || {
		printf '072 high-water hook requires exact 071 predecessor\n' >&2
		exit 1
	}
	prepare_media_assets_070_upgrade
fi
if [ "$sms_latest_name" = "20260824007300_warm_standby_readiness_role.sql" ]; then
	[ "$sms_previous_name" = "20260824007200_dialogic_customer_authority_v2_high_water.sql" ] || {
		printf '073 standby readiness role requires exact 072 predecessor\n' >&2
		exit 1
	}
	prepare_media_assets_070_upgrade
fi
if [ "$sms_latest_name" = "20260824007400_pg_net_runtime_privilege_boundary.sql" ]; then
	[ "$sms_previous_name" = "20260824007300_warm_standby_readiness_role.sql" ] || {
		printf '074 pg_net boundary requires exact 073 predecessor\n' >&2
		exit 1
	}
fi
if [ "$sms_latest_name" = "20260824007500_playback_final_cdr_authority.sql" ]; then
	[ "$sms_previous_name" = "20260824007400_pg_net_runtime_privilege_boundary.sql" ] || {
		printf '075 playback final CDR hook requires exact 074 predecessor\n' >&2
		exit 1
	}
	prepare_playback_final_cdr_075_upgrade
fi
if [ "$sms_latest_name" = "20260824007600_local_t67_xms_binding_safety.sql" ]; then
	[ "$sms_previous_name" = "20260824007500_playback_final_cdr_authority.sql" ] || {
		printf '076 local T67 XMS binding safety requires exact 075 predecessor\n' >&2
		exit 1
	}
fi
if [ "$sms_latest_name" = "20260824007700_playback_established_session_authority.sql" ]; then
	[ "$sms_previous_name" = "20260824007600_local_t67_xms_binding_safety.sql" ] || {
		printf '077 playback established-session authority requires exact 076 predecessor\n' >&2
		exit 1
	}
fi
mv -- "$sms_latest_staged" "$sms_latest_migration"
sms_upgrade_started_ms=$(date +%s%3N)
run_sql_set upgrade "$sms_work_dir/supabase/migrations" "$sms_latest_name"
sms_upgrade_elapsed_ms=$(($(date +%s%3N) - sms_upgrade_started_ms))
if [ "$sms_latest_name" = "20260824006900_media_cdr_finality_handoff.sql" ]; then
	verify_media_cdr_069_upgrade
fi
if [ "$sms_latest_name" = "20260824007000_media_assets_grants_playback.sql" ]; then
	verify_media_assets_070_upgrade
fi
if [ "$sms_latest_name" = "20260824007100_media_protected_object_gateway.sql" ]; then
	verify_media_object_gateway_071_upgrade
fi
if [ "$sms_latest_name" = "20260824007200_dialogic_customer_authority_v2_high_water.sql" ]; then
	verify_dialogic_authority_high_water_072_upgrade
fi
if [ "$sms_latest_name" = "20260824007300_warm_standby_readiness_role.sql" ]; then
	verify_dialogic_authority_high_water_072_upgrade
fi
if [ "$sms_latest_name" = "20260824007500_playback_final_cdr_authority.sql" ]; then
	verify_playback_final_cdr_075_upgrade
fi
[ "$sms_upgrade_elapsed_ms" -le 60000 ] || {
	printf 'N-1 upgrade exceeded the 60-second statement budget: %sms\n' "$sms_upgrade_elapsed_ms" >&2
	exit 1
}
sms_current_count=$(docker exec "$sms_container_name" psql -X -Atq -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres -c 'SELECT count(*) FROM supabase_migrations.sms_project_migrations')
[ "$sms_current_count" -eq "${#sms_migration_chain[@]}" ] || {
	printf 'N-1 upgrade did not advance the migration ledger to current\n' >&2
	exit 1
}
printf 'N-1 migration upgrade: passed (%s -> %s, lock_timeout=5s, statement_timeout=60s, elapsed_ms=%s)\n' \
	"${sms_previous_name%%_*}" "${sms_latest_name%%_*}" "$sms_upgrade_elapsed_ms"

# GoTrue is tested separately over its real Admin/password APIs. This sterile,
# networkless PostgreSQL gate mirrors only the exact auth.users IDs/emails that
# the local Admin one-shot creates, so IAM foreign keys exercise the same IDs.
docker exec -i "$sms_container_name" psql -X -q -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres <<'SQL'
INSERT INTO auth.users (id, email, aud, role, email_confirmed_at, created_at, updated_at)
SELECT id, email, 'authenticated', 'authenticated',
       '2026-01-01 08:00:00+00', '2026-01-01 08:00:00+00', '2026-01-01 08:00:00+00'
  FROM (VALUES
    ('70000000-0000-4000-8000-000000000001'::uuid, 'platform-admin@sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000002'::uuid, 'owner@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000003'::uuid, 'admin@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000004'::uuid, 'finance@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000005'::uuid, 'compliance@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000006'::uuid, 'operator@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000007'::uuid, 'analyst@tenant-a.sms.example.invalid'),
    ('70000000-0000-4000-8000-000000000008'::uuid, 'developer@tenant-a.sms.example.invalid')
  ) AS fixture(id, email);
SQL
sms_seed_fixture_suffix=$(openssl rand -hex 24)
sms_seed_credentials_file="$sms_work_dir/runner/demo-credentials.env"
sms_seed_material_file="$sms_work_dir/runner/seed-material.env"
printf 'LOCAL_DEMO_SMPP_PASSWORD=Smpp-%s!A7\n' "$sms_seed_fixture_suffix" >"$sms_seed_credentials_file"
printf '%s\n' \
	'LOCAL_DEMO_API_KEY_VISIBLE_PREFIX=smsk_v1_AAAAAAAAAAAA' \
	'LOCAL_DEMO_API_KEY_DIGEST_HEX=1111111111111111111111111111111111111111111111111111111111111111' \
	>"$sms_seed_material_file"
chmod 600 "$sms_seed_credentials_file" "$sms_seed_material_file"
sms_seed_fixture_suffix=
unset sms_seed_fixture_suffix

sms_seed_socket_password=$(openssl rand -hex 24)
run_production_seed_runner() {
	docker exec \
		-e APP_ENV=ci \
		-e REAL_SEND_ENABLED=false \
		-e PGHOST=/var/run/postgresql \
		-e PGPORT=5432 \
		-e PGDATABASE=postgres \
		-e PGUSER=supabase_admin \
		-e "PGPASSWORD=$sms_seed_socket_password" \
		-e LOCAL_DEMO_CREDENTIALS_FILE=/workspace/runner/demo-credentials.env \
		-e LOCAL_DEMO_SEED_MATERIAL_FILE=/workspace/runner/seed-material.env \
		"$sms_container_name" sh /workspace/runner/apply-seeds.sh
}

run_production_seed_runner
sms_seed_ledger_before=$(docker exec "$sms_container_name" psql -X -At -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres -c \
	"SELECT pg_catalog.string_agg(seed_name || '|' || checksum || '|' || applied_at::text, E'\\n' ORDER BY seed_name) FROM supabase_migrations.seed_history")
run_production_seed_runner
sms_seed_ledger_after=$(docker exec "$sms_container_name" psql -X -At -v ON_ERROR_STOP=1 \
	-U supabase_admin -d postgres -c \
	"SELECT pg_catalog.string_agg(seed_name || '|' || checksum || '|' || applied_at::text, E'\\n' ORDER BY seed_name) FROM supabase_migrations.seed_history")
sms_seed_socket_password=
unset sms_seed_socket_password
[ -n "$sms_seed_ledger_before" ] && [ "$sms_seed_ledger_before" = "$sms_seed_ledger_after" ] || {
	printf 'production seed runner replay changed checksum-ledger evidence\n' >&2
	exit 1
}
sms_expected_seed_count=$(find "$sms_work_dir/supabase/seeds" -maxdepth 1 -type f -name '*.sql' | wc -l)
sms_actual_seed_count=$(printf '%s\n' "$sms_seed_ledger_after" | awk 'NF { count++ } END { print count + 0 }')
[ "$sms_actual_seed_count" -eq "$sms_expected_seed_count" ] || {
	printf 'expected %s checksum-ledger seed rows, found %s\n' \
		"$sms_expected_seed_count" "$sms_actual_seed_count" >&2
	exit 1
}
printf 'Production seed runner replay: passed (ledger_rows=%s, checksum_and_timestamp_stable=true)\n' \
	"$sms_actual_seed_count"
if [ "${RLS_AUTH_E2E:-0}" = only ]; then
    printf 'Focused Auth run: migrations/upgrade/seeds only; full SQL attack and concurrency suite NOT requested\n'
    bash "$sms_root/scripts/test-auth-real-in-rls.sh" "$sms_container_name"
    exit 0
fi
run_sql_set test "$sms_work_dir/supabase/tests" '[0-9][0-9][0-9]_*.sql'
docker exec "$sms_container_name" bash /workspace/supabase/tests/iam-bff-v2-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/iam-api-key-v2-concurrency.sh
# The 075 numbered suite commits its shared a667 causal fixture outside the
# attack transaction.  Restore a sterile legacy-concurrency state here; the
# final 075 concurrency script rebuilds and validates the fixture itself.
cleanup_playback_final_cdr_075_fixture
docker exec "$sms_container_name" bash /workspace/supabase/tests/phase3-pipeline-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/phase3-dispatch-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/phase5-wallet-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-broker-dlq-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/dialogic-xms-effect-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-session-core-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-session-lifecycle-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-session-telemetry-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-cdr-finality-concurrency.sh
prepare_media_session_068_backfill
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-assets-playback-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/media-protected-object-gateway-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/dialogic-customer-authority-v2-high-water-concurrency.sh
docker exec "$sms_container_name" bash /workspace/supabase/tests/playback-final-cdr-authority-concurrency.sh

sms_integrity_env=$(python3 "$sms_root/scripts/migration_release_integrity.py" \
	--migrations "$sms_work_dir/supabase/migrations" --format env)
sms_expected_migration_version=$(printf '%s\n' "$sms_integrity_env" | awk -F= '$1 == "EXPECTED_MIGRATION_VERSION" { print $2 }')
sms_expected_migration_checksum=$(printf '%s\n' "$sms_integrity_env" | awk -F= '$1 == "EXPECTED_RLS_MIGRATION_CHECKSUM" { print $2 }')
sms_database_integrity=$(docker exec "$sms_container_name" psql -X -At -F '|' \
	-v ON_ERROR_STOP=1 -U supabase_admin -d postgres \
	-c 'SELECT applied_migration_version, rls_migration_checksum FROM platform.runtime_integrity()')
[ "$sms_database_integrity" = "$sms_expected_migration_version|$sms_expected_migration_checksum" ] || {
	printf 'runtime migration integrity mismatch (database evidence did not match repository release evidence)\n' >&2
	exit 1
}

sms_expected_rls_count="$(grep -HnE '^CREATE TABLE ' "$sms_work_dir"/supabase/migrations/*.sql \
	| grep -Ev 'CREATE TABLE (IF NOT EXISTS )?supabase_migrations\.sms_project_migrations' \
	| awk 'END {print NR + 0}')"
sms_schema_list="$(grep -hoE '^CREATE TABLE [a-z_][a-z0-9_]*\.' "$sms_work_dir"/supabase/migrations/*.sql \
	| sed -E 's/.*CREATE TABLE ([a-z_][a-z0-9_]*)\./\1/' \
	| grep -Ev '^supabase_migrations$' \
	| sort -u \
	| awk 'BEGIN { separator="" } { printf "%s\047%s\047", separator, $0; separator="," }')"
[ -n "$sms_schema_list" ] || { printf 'could not derive application schemas\n' >&2; exit 1; }

sms_summary="$(docker exec "$sms_container_name" psql -X -At -F '|' -v ON_ERROR_STOP=1 -U supabase_admin -d postgres -c "SELECT current_setting('server_version'), (SELECT count(*) FROM platform.tenants), (SELECT count(*) FROM platform.tenants WHERE id IN ('40000000-0000-4000-8000-00000000000a','40000000-0000-4000-8000-00000000000b','40000000-0000-4000-8000-00000000000c','40000000-0000-4000-8000-00000000000d','4000a000-0000-4000-8000-00000000000a')), (SELECT count(*) FROM pg_class AS relation JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace WHERE namespace.nspname IN ($sms_schema_list) AND relation.relkind = 'r'), (SELECT count(*) FROM pg_class AS relation JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace WHERE namespace.nspname IN ($sms_schema_list) AND relation.relkind = 'r' AND relation.relrowsecurity AND relation.relforcerowsecurity);")"
IFS='|' read -r sms_server_version sms_tenant_count sms_expected_tenant_count sms_table_count sms_rls_count <<<"$sms_summary"

case "$sms_server_version" in
  17.*) ;;
  *) printf 'expected PostgreSQL 17, found %s\n' "$sms_server_version" >&2; exit 1 ;;
esac
[ "$sms_tenant_count" = "5" ] && [ "$sms_expected_tenant_count" = "5" ] || {
  printf 'expected exact five deterministic tenant fixtures, found total=%s expected_ids=%s\n' \
    "$sms_tenant_count" "$sms_expected_tenant_count" >&2
  exit 1
}
[ "$sms_table_count" = "$sms_expected_rls_count" ] || {
	printf 'expected %s application tables, found %s\n' "$sms_expected_rls_count" "$sms_table_count" >&2
	exit 1
}
[ "$sms_rls_count" = "$sms_expected_rls_count" ] || {
	printf 'expected %s FORCE-RLS tables, found %s\n' "$sms_expected_rls_count" "$sms_rls_count" >&2
	exit 1
}

sms_image_digest="$(docker image inspect "$sms_db_image" --format '{{join .RepoDigests ","}}')"
printf 'RLS tests: passed (PostgreSQL %s, tenants=%s, FORCE-RLS tables=%s, image=%s)\n' "$sms_server_version" "$sms_tenant_count" "$sms_rls_count" "$sms_image_digest"

# Opt-in real password/TOTP/JWKS/BFF acceptance, sharing only this disposable
# network-none namespace. The existing validation/production DB is never used.
case "${RLS_AUTH_E2E:-0}" in
    0) ;;
    1) bash "$sms_root/scripts/test-auth-real-in-rls.sh" "$sms_container_name" ;;
    *) printf 'RLS_AUTH_E2E must be 0 or 1\n' >&2; exit 1 ;;
esac
