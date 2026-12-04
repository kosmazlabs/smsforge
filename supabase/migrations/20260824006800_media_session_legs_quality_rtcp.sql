BEGIN;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $preflight$
BEGIN
  IF pg_catalog.to_regclass(
       'supabase_migrations.sms_project_migrations'
     ) IS NULL
     OR pg_catalog.to_regrole('owner_media') IS NULL
     OR pg_catalog.to_regrole('svc_media_gateway') IS NULL
     OR pg_catalog.to_regclass('media.session_actions') IS NULL
     OR pg_catalog.to_regclass('media.sessions') IS NULL
     OR pg_catalog.to_regclass('media.session_attempts') IS NULL
     OR pg_catalog.to_regclass('media.xms_session_bindings') IS NULL
     OR pg_catalog.to_regclass('media.xms_provider_events') IS NULL
     OR pg_catalog.to_regclass('media.session_lifecycle_events') IS NULL
     OR pg_catalog.to_regclass('media.session_lifecycle') IS NULL
     OR pg_catalog.to_regprocedure('media.lookup_session_lifecycle_v1(uuid,uuid)') IS NULL
     OR NOT EXISTS (
       SELECT 1
       FROM pg_catalog.pg_trigger
       WHERE tgrelid = 'media.xms_provider_events'::regclass
         AND tgname = 'xms_provider_event_lifecycle'
         AND NOT tgisinternal
     ) THEN
    RAISE EXCEPTION '068 requires exact migration 067 predecessor';
  END IF;
  IF (
       SELECT pg_catalog.max(applied.version)
         FROM supabase_migrations.sms_project_migrations AS applied
     ) IS DISTINCT FROM '20260824006700'
     OR NOT EXISTS (
       SELECT 1
         FROM supabase_migrations.sms_project_migrations AS applied
        WHERE applied.version = '20260824006700'
          AND applied.migration_name =
                '20260824006700_media_session_lifecycle.sql'
          AND applied.checksum =
                'bc75685b2b747d7f1db893e382cdca6b666740e53eee8614b54ada6ae46374b9'
     ) THEN
    RAISE EXCEPTION '068 requires exact migration 067 predecessor';
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles
    WHERE rolname = session_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION '068 backfill requires elevated migration session_user';
  END IF;
END
$preflight$;

-- Held through COMMIT. This closes the provider-event trigger-install/backfill
-- gap while preserving read concurrency.
LOCK TABLE media.xms_provider_events IN SHARE ROW EXCLUSIVE MODE;

SET LOCAL ROLE owner_media;

CREATE TABLE media.session_leg_authority_events (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  event_id text NOT NULL,
  request_hash text NOT NULL,
  source_action_id uuid NOT NULL,
  source_attempt_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  profile_snapshot_id uuid NOT NULL,
  codec_policy_snapshot_id uuid NOT NULL,
  consent_policy_snapshot_id uuid NOT NULL,
  route_policy_snapshot_id uuid NOT NULL,
  create_request_hash text NOT NULL,
  authentication_evidence_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  authority_evidence_sha256 text NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  source_lifecycle_event_id text NOT NULL,
  source_lifecycle_applied_version bigint NOT NULL,
  source_lifecycle_watermark_nanos bigint NOT NULL,
  leg_version bigint NOT NULL,
  generation bigint NOT NULL,
  event_kind text NOT NULL,
  direction text NOT NULL,
  media_kind text NOT NULL,
  codec text NOT NULL,
  rtp_clock_rate_hz integer NOT NULL,
  security_profile text NOT NULL,
  source_endpoint_role text NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  occurred_at_nanos bigint NOT NULL,
  occurred_at text NOT NULL,
  received_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, tenant_id, event_id),
  UNIQUE (deployment_id, tenant_id, session_id, leg_id, leg_version),
  FOREIGN KEY (deployment_id, tenant_id, session_id)
    REFERENCES media.sessions (deployment_id, tenant_id, id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, provider_id, profile_id,
    source_lifecycle_event_id
  ) REFERENCES media.session_lifecycle_events (
    deployment_id, tenant_id, provider_id, profile_id, event_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_authority_event_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(event_id)
    AND media.xms_valid_sha256_text(request_hash)
    AND media.xms_valid_opaque_text(provider_id)
    AND media.xms_valid_opaque_text(profile_id)
    AND media.xms_valid_sha256_text(create_request_hash)
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND media.xms_valid_opaque_text(source_lifecycle_event_id)
    AND source_lifecycle_applied_version >= 2
    AND source_lifecycle_watermark_nanos > 0
    AND leg_version IN (1,2)
    AND generation >= 1
    AND event_kind IN ('leg_started','leg_ended')
    AND ((event_kind = 'leg_started' AND leg_version = 1)
      OR (event_kind = 'leg_ended' AND leg_version = 2))
    AND direction IN ('offerer_to_answerer','answerer_to_offerer')
    AND media_kind IN ('audio','video')
    AND ((media_kind = 'audio' AND codec IN ('pcmu','pcma','opus','g722'))
      OR (media_kind = 'video' AND codec IN ('h264','vp8','vp9','av1')))
    AND ((codec IN ('pcmu','pcma','g722') AND rtp_clock_rate_hz = 8000)
      OR (codec = 'opus' AND rtp_clock_rate_hz = 48000)
      OR (codec IN ('h264','vp8','vp9','av1') AND rtp_clock_rate_hz = 90000))
    AND security_profile IN ('srtp_sdes','dtls_srtp')
    AND ((direction = 'offerer_to_answerer' AND source_endpoint_role = 'offerer')
      OR (direction = 'answerer_to_offerer' AND source_endpoint_role = 'answerer'))
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND occurred_at_nanos > 0
    AND media.xms_timestamp_nanos(occurred_at) = occurred_at_nanos
    AND pg_catalog.isfinite(received_at), false))
);

CREATE TABLE media.session_legs (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  source_action_id uuid NOT NULL,
  source_attempt_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  profile_snapshot_id uuid NOT NULL,
  codec_policy_snapshot_id uuid NOT NULL,
  consent_policy_snapshot_id uuid NOT NULL,
  route_policy_snapshot_id uuid NOT NULL,
  create_request_hash text NOT NULL,
  authentication_evidence_id uuid NOT NULL,
  evidence_id uuid NOT NULL,
  authority_evidence_sha256 text NOT NULL,
  state text NOT NULL,
  last_authority_event_id text NOT NULL,
  last_authority_request_hash text NOT NULL,
  last_event_kind text NOT NULL,
  leg_version bigint NOT NULL,
  generation bigint NOT NULL,
  direction text NOT NULL,
  media_kind text NOT NULL,
  codec text NOT NULL,
  rtp_clock_rate_hz integer NOT NULL,
  security_profile text NOT NULL,
  source_endpoint_role text NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  source_lifecycle_event_id text NOT NULL,
  source_lifecycle_applied_version bigint NOT NULL,
  source_lifecycle_watermark_nanos bigint NOT NULL,
  leg_watermark_nanos bigint NOT NULL,
  started_at text NOT NULL,
  ended_at text,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, tenant_id, session_id, leg_id),
  FOREIGN KEY (deployment_id, tenant_id, session_id)
    REFERENCES media.sessions (deployment_id, tenant_id, id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id, tenant_id, last_authority_event_id)
    REFERENCES media.session_leg_authority_events (
      deployment_id, tenant_id, event_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_projection_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(provider_id)
    AND media.xms_valid_opaque_text(profile_id)
    AND media.xms_valid_sha256_text(create_request_hash)
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND state IN ('active','ended')
    AND media.xms_valid_opaque_text(last_authority_event_id)
    AND media.xms_valid_sha256_text(last_authority_request_hash)
    AND ((state = 'active' AND last_event_kind = 'leg_started'
      AND leg_version = 1 AND ended_at IS NULL)
      OR (state = 'ended' AND last_event_kind = 'leg_ended'
      AND leg_version = 2 AND ended_at IS NOT NULL
      AND media.xms_timestamp_nanos(ended_at) = leg_watermark_nanos))
    AND generation >= 1
    AND direction IN ('offerer_to_answerer','answerer_to_offerer')
    AND media_kind IN ('audio','video')
    AND ((media_kind = 'audio' AND codec IN ('pcmu','pcma','opus','g722'))
      OR (media_kind = 'video' AND codec IN ('h264','vp8','vp9','av1')))
    AND ((codec IN ('pcmu','pcma','g722') AND rtp_clock_rate_hz = 8000)
      OR (codec = 'opus' AND rtp_clock_rate_hz = 48000)
      OR (codec IN ('h264','vp8','vp9','av1') AND rtp_clock_rate_hz = 90000))
    AND security_profile IN ('srtp_sdes','dtls_srtp')
    AND ((direction = 'offerer_to_answerer' AND source_endpoint_role = 'offerer')
      OR (direction = 'answerer_to_offerer' AND source_endpoint_role = 'answerer'))
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND media.xms_valid_opaque_text(source_lifecycle_event_id)
    AND source_lifecycle_applied_version >= 2
    AND source_lifecycle_watermark_nanos > 0
    AND leg_watermark_nanos >= source_lifecycle_watermark_nanos
    AND media.xms_timestamp_nanos(started_at) > 0
    AND pg_catalog.isfinite(created_at)
    AND pg_catalog.isfinite(updated_at)
    AND updated_at >= created_at, false))
);

CREATE UNIQUE INDEX session_legs_active_dimension_uidx
  ON media.session_legs (
    deployment_id, tenant_id, session_id, direction, media_kind
  ) WHERE state = 'active';
CREATE UNIQUE INDEX session_legs_dimension_generation_uidx
  ON media.session_legs (
    deployment_id, tenant_id, session_id, direction, media_kind, generation
  );
CREATE INDEX session_legs_order_idx
  ON media.session_legs (
    deployment_id, tenant_id, session_id, direction, media_kind, generation, leg_id
  );

CREATE TABLE media.session_quality_observations (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  source_event_id text NOT NULL,
  session_id uuid NOT NULL,
  source_request_hash text NOT NULL,
  source_applied_version bigint NOT NULL,
  occurred_at_nanos bigint NOT NULL,
  occurred_at text NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  packet_loss_basis_points integer NOT NULL,
  jitter_milliseconds integer NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  received_at timestamptz NOT NULL,
  PRIMARY KEY (
    deployment_id, tenant_id, provider_id, profile_id, source_event_id
  ),
  UNIQUE (deployment_id, tenant_id, session_id, source_applied_version),
  FOREIGN KEY (deployment_id, tenant_id, session_id)
    REFERENCES media.sessions (deployment_id, tenant_id, id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, provider_id, profile_id, source_event_id
  ) REFERENCES media.xms_provider_events (
    deployment_id, tenant_id, provider_id, profile_id, event_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_quality_observation_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(provider_id)
    AND media.xms_valid_opaque_text(profile_id)
    AND media.xms_valid_opaque_text(source_event_id)
    AND media.xms_valid_sha256_text(source_request_hash)
    AND source_applied_version >= 2
    AND occurred_at_nanos > 0
    AND media.xms_timestamp_nanos(occurred_at) = occurred_at_nanos
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND packet_loss_basis_points BETWEEN 0 AND 10000
    AND jitter_milliseconds BETWEEN 0 AND 60000
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND pg_catalog.isfinite(received_at), false))
);

CREATE TABLE media.session_quality (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  provider_id text NOT NULL,
  profile_id text NOT NULL,
  last_source_event_id text NOT NULL,
  last_source_request_hash text NOT NULL,
  last_source_applied_version bigint NOT NULL,
  quality_watermark_nanos bigint NOT NULL,
  observed_at text NOT NULL,
  packet_loss_basis_points integer NOT NULL,
  jitter_milliseconds integer NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  observation_count bigint NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, tenant_id, session_id),
  FOREIGN KEY (deployment_id, tenant_id, session_id)
    REFERENCES media.sessions (deployment_id, tenant_id, id)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, provider_id, profile_id, last_source_event_id
  ) REFERENCES media.session_quality_observations (
    deployment_id, tenant_id, provider_id, profile_id, source_event_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_quality_projection_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(provider_id)
    AND media.xms_valid_opaque_text(profile_id)
    AND media.xms_valid_opaque_text(last_source_event_id)
    AND media.xms_valid_sha256_text(last_source_request_hash)
    AND last_source_applied_version >= 2
    AND quality_watermark_nanos > 0
    AND media.xms_timestamp_nanos(observed_at) = quality_watermark_nanos
    AND packet_loss_basis_points BETWEEN 0 AND 10000
    AND jitter_milliseconds BETWEEN 0 AND 60000
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND observation_count >= 1
    AND pg_catalog.isfinite(created_at)
    AND pg_catalog.isfinite(updated_at)
    AND updated_at >= created_at, false))
);

CREATE INDEX session_quality_observations_order_idx
  ON media.session_quality_observations (
    deployment_id, tenant_id, session_id,
    source_applied_version, source_event_id
  );

CREATE TABLE media.session_leg_rtcp_observations (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  observation_id text NOT NULL,
  request_hash text NOT NULL,
  leg_authority_event_id text NOT NULL,
  leg_authority_request_hash text NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  generation bigint NOT NULL,
  leg_version bigint NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  sequence bigint NOT NULL,
  window_started_at_nanos bigint NOT NULL,
  window_started_at text NOT NULL,
  window_ended_at_nanos bigint NOT NULL,
  window_ended_at text NOT NULL,
  packets_sent bigint NOT NULL,
  packets_received bigint NOT NULL,
  packets_lost bigint NOT NULL,
  bytes_sent bigint NOT NULL,
  bytes_received bigint NOT NULL,
  fraction_lost_256 integer NOT NULL,
  cumulative_packets_lost bigint NOT NULL,
  highest_extended_sequence bigint NOT NULL,
  interarrival_jitter_timestamp_units bigint NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  authority_evidence_sha256 text NOT NULL,
  received_at timestamptz NOT NULL,
  PRIMARY KEY (
    deployment_id, tenant_id, session_id, leg_id, observation_id
  ),
  UNIQUE (deployment_id, tenant_id, session_id, leg_id, sequence),
  FOREIGN KEY (deployment_id, tenant_id, session_id, leg_id)
    REFERENCES media.session_legs (
      deployment_id, tenant_id, session_id, leg_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id, tenant_id, leg_authority_event_id)
    REFERENCES media.session_leg_authority_events (
      deployment_id, tenant_id, event_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_rtcp_observation_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(observation_id)
    AND media.xms_valid_sha256_text(request_hash)
    AND media.xms_valid_opaque_text(leg_authority_event_id)
    AND media.xms_valid_sha256_text(leg_authority_request_hash)
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND generation >= 1
    AND leg_version >= 1
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND sequence >= 1
    AND window_started_at_nanos > 0
    AND window_ended_at_nanos > window_started_at_nanos
    AND media.xms_timestamp_nanos(window_started_at) = window_started_at_nanos
    AND media.xms_timestamp_nanos(window_ended_at) = window_ended_at_nanos
    AND packets_sent >= 0 AND packets_received >= 0
    AND packets_lost >= 0 AND packets_lost <= packets_sent
    AND bytes_sent >= 0 AND bytes_received >= 0
    AND fraction_lost_256 BETWEEN 0 AND 255
    AND cumulative_packets_lost BETWEEN -8388608 AND 8388607
    AND highest_extended_sequence BETWEEN 0 AND 4294967295
    AND interarrival_jitter_timestamp_units BETWEEN 0 AND 4294967295
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND pg_catalog.isfinite(received_at), false))
);

CREATE TABLE media.session_leg_rtcp (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  last_observation_id text NOT NULL,
  last_request_hash text NOT NULL,
  last_leg_authority_event_id text NOT NULL,
  last_leg_authority_request_hash text NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  generation bigint NOT NULL,
  leg_version bigint NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  last_sequence bigint NOT NULL,
  rtcp_watermark_nanos bigint NOT NULL,
  observed_at text NOT NULL,
  packets_sent bigint NOT NULL,
  packets_received bigint NOT NULL,
  packets_lost bigint NOT NULL,
  bytes_sent bigint NOT NULL,
  bytes_received bigint NOT NULL,
  fraction_lost_256 integer NOT NULL,
  cumulative_packets_lost bigint NOT NULL,
  highest_extended_sequence bigint NOT NULL,
  interarrival_jitter_timestamp_units bigint NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  authority_evidence_sha256 text NOT NULL,
  observation_count bigint NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, tenant_id, session_id, leg_id),
  FOREIGN KEY (deployment_id, tenant_id, session_id, leg_id)
    REFERENCES media.session_legs (
      deployment_id, tenant_id, session_id, leg_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, session_id, leg_id, last_observation_id
  ) REFERENCES media.session_leg_rtcp_observations (
    deployment_id, tenant_id, session_id, leg_id, observation_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_rtcp_projection_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(last_observation_id)
    AND media.xms_valid_sha256_text(last_request_hash)
    AND media.xms_valid_opaque_text(last_leg_authority_event_id)
    AND media.xms_valid_sha256_text(last_leg_authority_request_hash)
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND generation >= 1 AND leg_version >= 1
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND last_sequence >= 1
    AND rtcp_watermark_nanos > 0
    AND media.xms_timestamp_nanos(observed_at) = rtcp_watermark_nanos
    AND packets_sent >= 0 AND packets_received >= 0
    AND packets_lost >= 0 AND packets_lost <= packets_sent
    AND bytes_sent >= 0 AND bytes_received >= 0
    AND fraction_lost_256 BETWEEN 0 AND 255
    AND cumulative_packets_lost BETWEEN -8388608 AND 8388607
    AND highest_extended_sequence BETWEEN 0 AND 4294967295
    AND interarrival_jitter_timestamp_units BETWEEN 0 AND 4294967295
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND observation_count >= 1
    AND pg_catalog.isfinite(created_at)
    AND pg_catalog.isfinite(updated_at)
    AND updated_at >= created_at, false))
);

CREATE TABLE media.session_leg_quality_observations (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  observation_id text NOT NULL,
  request_hash text NOT NULL,
  leg_authority_event_id text NOT NULL,
  leg_authority_request_hash text NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  generation bigint NOT NULL,
  leg_version bigint NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  sequence bigint NOT NULL,
  window_started_at_nanos bigint NOT NULL,
  window_started_at text NOT NULL,
  window_ended_at_nanos bigint NOT NULL,
  window_ended_at text NOT NULL,
  packets_sent bigint NOT NULL,
  packets_received bigint NOT NULL,
  packets_lost bigint NOT NULL,
  bytes_sent bigint NOT NULL,
  bytes_received bigint NOT NULL,
  packet_loss_basis_points integer NOT NULL,
  jitter_milliseconds integer NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  bitrate_bits_per_second bigint NOT NULL,
  source_kind text NOT NULL,
  source_rtcp_observation_id text,
  authority_evidence_sha256 text NOT NULL,
  received_at timestamptz NOT NULL,
  PRIMARY KEY (
    deployment_id, tenant_id, session_id, leg_id, observation_id
  ),
  UNIQUE (deployment_id, tenant_id, session_id, leg_id, sequence),
  FOREIGN KEY (deployment_id, tenant_id, session_id, leg_id)
    REFERENCES media.session_legs (
      deployment_id, tenant_id, session_id, leg_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (deployment_id, tenant_id, leg_authority_event_id)
    REFERENCES media.session_leg_authority_events (
      deployment_id, tenant_id, event_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, session_id, leg_id, source_rtcp_observation_id
  ) REFERENCES media.session_leg_rtcp_observations (
    deployment_id, tenant_id, session_id, leg_id, observation_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_quality_observation_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(observation_id)
    AND media.xms_valid_sha256_text(request_hash)
    AND media.xms_valid_opaque_text(leg_authority_event_id)
    AND media.xms_valid_sha256_text(leg_authority_request_hash)
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND generation >= 1 AND leg_version >= 1
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND sequence >= 1
    AND window_started_at_nanos > 0
    AND window_ended_at_nanos > window_started_at_nanos
    AND media.xms_timestamp_nanos(window_started_at) = window_started_at_nanos
    AND media.xms_timestamp_nanos(window_ended_at) = window_ended_at_nanos
    AND packets_sent >= 0 AND packets_received >= 0
    AND packets_lost >= 0 AND packets_lost <= packets_sent
    AND bytes_sent >= 0 AND bytes_received >= 0
    AND packet_loss_basis_points BETWEEN 0 AND 10000
    AND jitter_milliseconds BETWEEN 0 AND 60000
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND bitrate_bits_per_second BETWEEN 0 AND 1000000000000
    AND ((source_kind = 'authenticated_rtcp'
      AND source_rtcp_observation_id IS NOT NULL
      AND source_rtcp_observation_id = observation_id)
      OR (source_kind = 'authenticated_provider_leg_quality'
      AND source_rtcp_observation_id IS NULL))
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND pg_catalog.isfinite(received_at), false))
);

CREATE TABLE media.session_leg_quality (
  deployment_id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  leg_id text NOT NULL,
  last_observation_id text NOT NULL,
  last_request_hash text NOT NULL,
  last_leg_authority_event_id text NOT NULL,
  last_leg_authority_request_hash text NOT NULL,
  source_binding_version bigint NOT NULL,
  site_id text NOT NULL,
  deployment_epoch bigint NOT NULL,
  node_token text NOT NULL,
  generation bigint NOT NULL,
  leg_version bigint NOT NULL,
  ssrc_token text NOT NULL,
  ssrc_key_version integer NOT NULL,
  last_sequence bigint NOT NULL,
  quality_watermark_nanos bigint NOT NULL,
  observed_at text NOT NULL,
  packets_sent bigint NOT NULL,
  packets_received bigint NOT NULL,
  packets_lost bigint NOT NULL,
  bytes_sent bigint NOT NULL,
  bytes_received bigint NOT NULL,
  packet_loss_basis_points integer NOT NULL,
  jitter_milliseconds integer NOT NULL,
  round_trip_milliseconds integer NOT NULL,
  bitrate_bits_per_second bigint NOT NULL,
  source_kind text NOT NULL,
  source_rtcp_observation_id text,
  authority_evidence_sha256 text NOT NULL,
  observation_count bigint NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (deployment_id, tenant_id, session_id, leg_id),
  FOREIGN KEY (deployment_id, tenant_id, session_id, leg_id)
    REFERENCES media.session_legs (
      deployment_id, tenant_id, session_id, leg_id
    ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  FOREIGN KEY (
    deployment_id, tenant_id, session_id, leg_id, last_observation_id
  ) REFERENCES media.session_leg_quality_observations (
    deployment_id, tenant_id, session_id, leg_id, observation_id
  ) ON UPDATE RESTRICT ON DELETE RESTRICT,
  CONSTRAINT session_leg_quality_projection_valid CHECK (COALESCE(
    media.xms_valid_opaque_text(leg_id)
    AND media.xms_valid_opaque_text(last_observation_id)
    AND media.xms_valid_sha256_text(last_request_hash)
    AND media.xms_valid_opaque_text(last_leg_authority_event_id)
    AND media.xms_valid_sha256_text(last_leg_authority_request_hash)
    AND source_binding_version >= 1
    AND site_id ~ '^[a-z][a-z0-9-]{2,62}$'
    AND deployment_epoch >= 1
    AND media.xms_valid_opaque_text(node_token)
    AND generation >= 1 AND leg_version >= 1
    AND ssrc_token ~ '^[0-9a-f]{64}$'
    AND ssrc_token <> pg_catalog.repeat('0',64)
    AND ssrc_key_version >= 1
    AND last_sequence >= 1
    AND quality_watermark_nanos > 0
    AND media.xms_timestamp_nanos(observed_at) = quality_watermark_nanos
    AND packets_sent >= 0 AND packets_received >= 0
    AND packets_lost >= 0 AND packets_lost <= packets_sent
    AND bytes_sent >= 0 AND bytes_received >= 0
    AND packet_loss_basis_points BETWEEN 0 AND 10000
    AND jitter_milliseconds BETWEEN 0 AND 60000
    AND round_trip_milliseconds BETWEEN 0 AND 60000
    AND bitrate_bits_per_second BETWEEN 0 AND 1000000000000
    AND ((source_kind = 'authenticated_rtcp'
      AND source_rtcp_observation_id IS NOT NULL
      AND source_rtcp_observation_id = last_observation_id)
      OR (source_kind = 'authenticated_provider_leg_quality'
      AND source_rtcp_observation_id IS NULL))
    AND media.xms_valid_sha256_text(authority_evidence_sha256)
    AND observation_count >= 1
    AND pg_catalog.isfinite(created_at)
    AND pg_catalog.isfinite(updated_at)
    AND updated_at >= created_at, false))
);

CREATE INDEX session_leg_rtcp_observations_order_idx
  ON media.session_leg_rtcp_observations (
    deployment_id, tenant_id, session_id, leg_id, sequence, observation_id
  );
CREATE INDEX session_leg_quality_observations_order_idx
  ON media.session_leg_quality_observations (
    deployment_id, tenant_id, session_id, leg_id, sequence, observation_id
  );

ALTER TABLE media.session_leg_authority_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_authority_events FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_legs ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_legs FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_quality_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_quality_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_quality ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_quality FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_rtcp_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_rtcp_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_rtcp ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_rtcp FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_quality_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_quality_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_quality ENABLE ROW LEVEL SECURITY;
ALTER TABLE media.session_leg_quality FORCE ROW LEVEL SECURITY;

CREATE POLICY session_leg_authority_events_owner
  ON media.session_leg_authority_events FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_legs_owner
  ON media.session_legs FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_quality_observations_owner
  ON media.session_quality_observations FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_quality_owner
  ON media.session_quality FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_leg_rtcp_observations_owner
  ON media.session_leg_rtcp_observations FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_leg_rtcp_owner
  ON media.session_leg_rtcp FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_leg_quality_observations_owner
  ON media.session_leg_quality_observations FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));
CREATE POLICY session_leg_quality_owner
  ON media.session_leg_quality FOR ALL TO owner_media
  USING (media.context_matches(deployment_id,tenant_id))
  WITH CHECK (media.context_matches(deployment_id,tenant_id));


CREATE FUNCTION media.session_leg_authority_event_document_v1(
  v media.session_leg_authority_events
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'source_action_id',v.source_action_id,
  'source_attempt_id',v.source_attempt_id,'provider_id',v.provider_id,
  'profile_id',v.profile_id,'profile_snapshot_id',v.profile_snapshot_id,
  'codec_policy_snapshot_id',v.codec_policy_snapshot_id,
  'consent_policy_snapshot_id',v.consent_policy_snapshot_id,
  'route_policy_snapshot_id',v.route_policy_snapshot_id,
  'create_request_hash',v.create_request_hash,
  'authentication_evidence_id',v.authentication_evidence_id,
  'evidence_id',v.evidence_id,
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'source_binding_version',v.source_binding_version,'site_id',v.site_id,
  'deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'event_id',v.event_id,'request_hash',v.request_hash,'leg_id',v.leg_id,
  'leg_version',v.leg_version,'generation',v.generation,
  'event_kind',v.event_kind,'direction',v.direction,
  'media_kind',v.media_kind,'codec',v.codec,
  'rtp_clock_rate_hz',v.rtp_clock_rate_hz,
  'security_profile',v.security_profile,
  'source_endpoint_role',v.source_endpoint_role,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'occurred_at_nanos',v.occurred_at_nanos,'occurred_at',v.occurred_at,
  'source_lifecycle_event_id',v.source_lifecycle_event_id,
  'source_lifecycle_applied_version',v.source_lifecycle_applied_version,
  'source_lifecycle_watermark_nanos',v.source_lifecycle_watermark_nanos,
  'received_at',v.received_at
)
$function$;

CREATE FUNCTION media.session_leg_document_v1(v media.session_legs)
RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'leg_id',v.leg_id,
  'source_action_id',v.source_action_id,
  'source_attempt_id',v.source_attempt_id,'provider_id',v.provider_id,
  'profile_id',v.profile_id,'profile_snapshot_id',v.profile_snapshot_id,
  'codec_policy_snapshot_id',v.codec_policy_snapshot_id,
  'consent_policy_snapshot_id',v.consent_policy_snapshot_id,
  'route_policy_snapshot_id',v.route_policy_snapshot_id,
  'create_request_hash',v.create_request_hash,
  'authentication_evidence_id',v.authentication_evidence_id,
  'evidence_id',v.evidence_id,
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'state',v.state,'last_authority_event_id',v.last_authority_event_id,
  'last_authority_request_hash',v.last_authority_request_hash,
  'last_event_kind',v.last_event_kind,'leg_version',v.leg_version,
  'generation',v.generation,'direction',v.direction,
  'media_kind',v.media_kind,'codec',v.codec,
  'rtp_clock_rate_hz',v.rtp_clock_rate_hz,
  'security_profile',v.security_profile,
  'source_endpoint_role',v.source_endpoint_role,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'source_binding_version',v.source_binding_version,
  'observed_site_id',v.site_id,
  'observed_deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'source_lifecycle_event_id',v.source_lifecycle_event_id,
  'source_lifecycle_applied_version',v.source_lifecycle_applied_version,
  'source_lifecycle_watermark_nanos',v.source_lifecycle_watermark_nanos,
  'leg_watermark_nanos',v.leg_watermark_nanos,
  'started_at',v.started_at,'ended_at',pg_catalog.to_jsonb(v.ended_at),
  'created_at',v.created_at,'updated_at',v.updated_at
)
$function$;

CREATE FUNCTION media.session_quality_observation_document_v1(
  v media.session_quality_observations
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'provider_id',v.provider_id,
  'profile_id',v.profile_id,'source_event_id',v.source_event_id,
  'source_request_hash',v.source_request_hash,
  'source_applied_version',v.source_applied_version,
  'occurred_at_nanos',v.occurred_at_nanos,'occurred_at',v.occurred_at,
  'observed_site_id',v.site_id,
  'observed_deployment_epoch',v.deployment_epoch,
  'packet_loss_basis_points',v.packet_loss_basis_points,
  'jitter_milliseconds',v.jitter_milliseconds,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'received_at',v.received_at
)
$function$;

CREATE FUNCTION media.session_quality_document_v1(v media.session_quality)
RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'provider_id',v.provider_id,
  'profile_id',v.profile_id,'last_source_event_id',v.last_source_event_id,
  'last_source_request_hash',v.last_source_request_hash,
  'last_source_applied_version',v.last_source_applied_version,
  'quality_watermark_nanos',v.quality_watermark_nanos,
  'observed_at',v.observed_at,
  'packet_loss_basis_points',v.packet_loss_basis_points,
  'jitter_milliseconds',v.jitter_milliseconds,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'observation_count',v.observation_count,
  'created_at',v.created_at,'updated_at',v.updated_at
)
$function$;


CREATE FUNCTION media.session_leg_rtcp_observation_document_v1(
  v media.session_leg_rtcp_observations
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'leg_id',v.leg_id,
  'leg_authority_event_id',v.leg_authority_event_id,
  'leg_authority_request_hash',v.leg_authority_request_hash,
  'source_binding_version',v.source_binding_version,'site_id',v.site_id,
  'deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'observation_id',v.observation_id,'request_hash',v.request_hash,
  'generation',v.generation,'leg_version',v.leg_version,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'sequence',v.sequence,
  'window_started_at_nanos',v.window_started_at_nanos,
  'window_started_at',v.window_started_at,
  'window_ended_at_nanos',v.window_ended_at_nanos,
  'window_ended_at',v.window_ended_at,
  'packets_sent',v.packets_sent,'packets_received',v.packets_received,
  'packets_lost',v.packets_lost,'bytes_sent',v.bytes_sent,
  'bytes_received',v.bytes_received,
  'fraction_lost_256',v.fraction_lost_256,
  'cumulative_packets_lost',v.cumulative_packets_lost,
  'highest_extended_sequence',v.highest_extended_sequence,
  'interarrival_jitter_timestamp_units',v.interarrival_jitter_timestamp_units,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'received_at',v.received_at
)
$function$;

CREATE FUNCTION media.session_leg_rtcp_document_v1(v media.session_leg_rtcp)
RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'leg_id',v.leg_id,
  'last_observation_id',v.last_observation_id,
  'last_request_hash',v.last_request_hash,
  'last_leg_authority_event_id',v.last_leg_authority_event_id,
  'last_leg_authority_request_hash',v.last_leg_authority_request_hash,
  'source_binding_version',v.source_binding_version,
  'observed_site_id',v.site_id,
  'observed_deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'generation',v.generation,'leg_version',v.leg_version,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'last_sequence',v.last_sequence,
  'rtcp_watermark_nanos',v.rtcp_watermark_nanos,'observed_at',v.observed_at,
  'packets_sent',v.packets_sent,'packets_received',v.packets_received,
  'packets_lost',v.packets_lost,'bytes_sent',v.bytes_sent,
  'bytes_received',v.bytes_received,
  'fraction_lost_256',v.fraction_lost_256,
  'cumulative_packets_lost',v.cumulative_packets_lost,
  'highest_extended_sequence',v.highest_extended_sequence,
  'interarrival_jitter_timestamp_units',v.interarrival_jitter_timestamp_units,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'observation_count',v.observation_count,
  'created_at',v.created_at,'updated_at',v.updated_at
)
$function$;

CREATE FUNCTION media.session_leg_quality_observation_document_v1(
  v media.session_leg_quality_observations
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'leg_id',v.leg_id,
  'leg_authority_event_id',v.leg_authority_event_id,
  'leg_authority_request_hash',v.leg_authority_request_hash,
  'source_binding_version',v.source_binding_version,'site_id',v.site_id,
  'deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'observation_id',v.observation_id,'request_hash',v.request_hash,
  'generation',v.generation,'leg_version',v.leg_version,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'sequence',v.sequence,
  'window_started_at_nanos',v.window_started_at_nanos,
  'window_started_at',v.window_started_at,
  'window_ended_at_nanos',v.window_ended_at_nanos,
  'window_ended_at',v.window_ended_at,
  'packets_sent',v.packets_sent,'packets_received',v.packets_received,
  'packets_lost',v.packets_lost,'bytes_sent',v.bytes_sent,
  'bytes_received',v.bytes_received,
  'packet_loss_basis_points',v.packet_loss_basis_points,
  'jitter_milliseconds',v.jitter_milliseconds,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'bitrate_bits_per_second',v.bitrate_bits_per_second,
  'source_kind',v.source_kind,
  'source_rtcp_observation_id',pg_catalog.to_jsonb(v.source_rtcp_observation_id),
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'received_at',v.received_at
)
$function$;

CREATE FUNCTION media.session_leg_quality_document_v1(
  v media.session_leg_quality
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'leg_id',v.leg_id,
  'last_observation_id',v.last_observation_id,
  'last_request_hash',v.last_request_hash,
  'last_leg_authority_event_id',v.last_leg_authority_event_id,
  'last_leg_authority_request_hash',v.last_leg_authority_request_hash,
  'source_binding_version',v.source_binding_version,
  'observed_site_id',v.site_id,
  'observed_deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'generation',v.generation,'leg_version',v.leg_version,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'last_sequence',v.last_sequence,
  'quality_watermark_nanos',v.quality_watermark_nanos,
  'observed_at',v.observed_at,
  'packets_sent',v.packets_sent,'packets_received',v.packets_received,
  'packets_lost',v.packets_lost,'bytes_sent',v.bytes_sent,
  'bytes_received',v.bytes_received,
  'packet_loss_basis_points',v.packet_loss_basis_points,
  'jitter_milliseconds',v.jitter_milliseconds,
  'round_trip_milliseconds',v.round_trip_milliseconds,
  'bitrate_bits_per_second',v.bitrate_bits_per_second,
  'source_kind',v.source_kind,
  'source_rtcp_observation_id',pg_catalog.to_jsonb(v.source_rtcp_observation_id),
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'observation_count',v.observation_count,
  'created_at',v.created_at,'updated_at',v.updated_at
)
$function$;

CREATE FUNCTION media.guard_session_leg_telemetry_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  IF pg_catalog.current_setting(
       'app.media_leg_telemetry_writer', true
     ) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501',
      MESSAGE = 'media leg and quality tables are RPC/trigger-only';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION media.reject_session_leg_telemetry_delete_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = 'media leg and quality evidence is permanent';
END
$function$;

CREATE TRIGGER session_leg_authority_events_guard
  BEFORE INSERT OR UPDATE ON media.session_leg_authority_events
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_legs_guard
  BEFORE INSERT OR UPDATE ON media.session_legs
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_quality_observations_guard
  BEFORE INSERT OR UPDATE ON media.session_quality_observations
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_quality_guard
  BEFORE INSERT OR UPDATE ON media.session_quality
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_leg_rtcp_observations_guard
  BEFORE INSERT OR UPDATE ON media.session_leg_rtcp_observations
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_leg_rtcp_guard
  BEFORE INSERT OR UPDATE ON media.session_leg_rtcp
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_leg_quality_observations_guard
  BEFORE INSERT OR UPDATE ON media.session_leg_quality_observations
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();
CREATE TRIGGER session_leg_quality_guard
  BEFORE INSERT OR UPDATE ON media.session_leg_quality
  FOR EACH ROW EXECUTE FUNCTION media.guard_session_leg_telemetry_v1();

CREATE TRIGGER session_leg_authority_events_no_delete
  BEFORE DELETE ON media.session_leg_authority_events
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_legs_no_delete
  BEFORE DELETE ON media.session_legs
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_quality_observations_no_delete
  BEFORE DELETE ON media.session_quality_observations
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_quality_no_delete
  BEFORE DELETE ON media.session_quality
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_leg_rtcp_observations_no_delete
  BEFORE DELETE ON media.session_leg_rtcp_observations
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_leg_rtcp_no_delete
  BEFORE DELETE ON media.session_leg_rtcp
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_leg_quality_observations_no_delete
  BEFORE DELETE ON media.session_leg_quality_observations
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();
CREATE TRIGGER session_leg_quality_no_delete
  BEFORE DELETE ON media.session_leg_quality
  FOR EACH ROW EXECUTE FUNCTION media.reject_session_leg_telemetry_delete_v1();


CREATE FUNCTION media.expected_session_quality_observation_v1(
  src media.xms_provider_events
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',src.deployment_id,
  'tenant_id',src.tenant_id,'session_id',src.session_id,
  'provider_id',src.provider_id,'profile_id',src.profile_id,
  'source_event_id',src.event_id,'source_request_hash',src.request_hash,
  'source_applied_version',src.applied_version,
  'occurred_at_nanos',src.occurred_at_nanos,
  'occurred_at',media.lifecycle_nanos_rfc3339_v1(src.occurred_at_nanos),
  'observed_site_id',src.event_document ->> 'site_id',
  'observed_deployment_epoch',
    (src.event_document ->> 'deployment_epoch')::bigint,
  'packet_loss_basis_points',
    (src.event_document ->> 'packet_loss_basis_points')::integer,
  'jitter_milliseconds',
    (src.event_document ->> 'jitter_milliseconds')::integer,
  'round_trip_milliseconds',
    (src.event_document ->> 'round_trip_milliseconds')::integer,
  'received_at',src.applied_at
)
$function$;

CREATE FUNCTION media.expected_session_quality_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  latest media.session_quality_observations%ROWTYPE;
  first_received timestamptz;
  last_received timestamptz;
  total bigint;
BEGIN
  SELECT observation.*
    INTO latest
    FROM media.session_quality_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id
   ORDER BY observation.source_applied_version DESC,
            observation.source_event_id DESC
   LIMIT 1;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  SELECT pg_catalog.min(observation.received_at),
         pg_catalog.max(observation.received_at),
         pg_catalog.count(*)
    INTO first_received,last_received,total
    FROM media.session_quality_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id;

  RETURN pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',latest.deployment_id,
    'tenant_id',latest.tenant_id,'session_id',latest.session_id,
    'provider_id',latest.provider_id,'profile_id',latest.profile_id,
    'last_source_event_id',latest.source_event_id,
    'last_source_request_hash',latest.source_request_hash,
    'last_source_applied_version',latest.source_applied_version,
    'quality_watermark_nanos',latest.occurred_at_nanos,
    'observed_at',latest.occurred_at,
    'packet_loss_basis_points',latest.packet_loss_basis_points,
    'jitter_milliseconds',latest.jitter_milliseconds,
    'round_trip_milliseconds',latest.round_trip_milliseconds,
    'observation_count',total,
    'created_at',first_received,'updated_at',last_received
  );
END
$function$;

CREATE FUNCTION media.verify_session_quality_source_v1(
  src media.xms_provider_events
) RETURNS void
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE
  binding media.xms_session_bindings%ROWTYPE;
  core media.sessions%ROWTYPE;
BEGIN
  IF src.event_type IS DISTINCT FROM 'media_quality' THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality source type conflict';
  END IF;

  SELECT candidate.*
    INTO STRICT binding
    FROM media.xms_session_bindings AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.session_id = src.session_id;

  SELECT candidate.*
    INTO STRICT core
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.id = src.session_id;

  IF core.provider_id IS DISTINCT FROM src.provider_id
     OR core.profile_id IS DISTINCT FROM src.profile_id
     OR binding.provider_id IS DISTINCT FROM src.provider_id
     OR binding.profile_id IS DISTINCT FROM src.profile_id
     OR binding.created_binding_document IS NULL
     OR binding.binding_document IS NULL
     OR binding.version < src.applied_version
     OR binding.created_binding_document #>> '{session,deployment_id}'
          IS DISTINCT FROM src.deployment_id::text
     OR binding.created_binding_document #>> '{session,tenant_id}'
          IS DISTINCT FROM src.tenant_id::text
     OR binding.created_binding_document #>> '{session,session_id}'
          IS DISTINCT FROM src.session_id::text
     OR binding.binding_document #>> '{session,deployment_id}'
          IS DISTINCT FROM src.deployment_id::text
     OR binding.binding_document #>> '{session,tenant_id}'
          IS DISTINCT FROM src.tenant_id::text
     OR binding.binding_document #>> '{session,session_id}'
          IS DISTINCT FROM src.session_id::text THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality source identity conflict';
  END IF;

  IF media.xms_valid_document_v1(src.event_document,'event') IS NOT TRUE
     OR media.xms_valid_document_v1(
          src.result_document,'event_result'
        ) IS NOT TRUE
     OR src.event_document ->> 'deployment_id'
          IS DISTINCT FROM src.deployment_id::text
     OR src.event_document ->> 'tenant_id'
          IS DISTINCT FROM src.tenant_id::text
     OR src.event_document ->> 'session_id'
          IS DISTINCT FROM src.session_id::text
     OR src.event_document ->> 'aggregate_id'
          IS DISTINCT FROM src.session_id::text
     OR src.event_document ->> 'provider_id'
          IS DISTINCT FROM src.provider_id
     OR src.event_document ->> 'profile_id'
          IS DISTINCT FROM src.profile_id
     OR src.event_document ->> 'event_id' IS DISTINCT FROM src.event_id
     OR src.event_document ->> 'idempotency_key' IS DISTINCT FROM src.event_id
     OR src.event_document ->> 'request_hash' IS DISTINCT FROM src.request_hash
     OR src.event_document ->> 'type' IS DISTINCT FROM 'media_quality'
     OR media.xms_timestamp_nanos(src.event_document ->> 'occurred_at')
          IS DISTINCT FROM src.occurred_at_nanos
     OR src.result_document ->> 'event_id' IS DISTINCT FROM src.event_id
     OR src.result_document #>> '{quality,tenant_id}'
          IS DISTINCT FROM src.tenant_id::text
     OR src.result_document #>> '{quality,session_id}'
          IS DISTINCT FROM src.session_id::text
     OR src.result_document #>> '{quality,event_id}'
          IS DISTINCT FROM src.event_id
     OR src.result_document #>> '{quality,occurred_at}'
          IS DISTINCT FROM src.event_document ->> 'occurred_at'
     OR src.result_document #>> '{quality,packet_loss_basis_points}'
          IS DISTINCT FROM src.event_document ->> 'packet_loss_basis_points'
     OR src.result_document #>> '{quality,jitter_milliseconds}'
          IS DISTINCT FROM src.event_document ->> 'jitter_milliseconds'
     OR src.result_document #>> '{quality,round_trip_milliseconds}'
          IS DISTINCT FROM src.event_document ->> 'round_trip_milliseconds'
     OR media.xms_event_result_matches(
          src.result_document,src.event_document,binding.binding_document
        ) IS NOT TRUE THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality source parity conflict';
  END IF;
END
$function$;

CREATE FUNCTION media.apply_session_quality_source_v1(
  src media.xms_provider_events
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE
  observation media.session_quality_observations%ROWTYPE;
  projection media.session_quality%ROWTYPE;
  had_projection boolean;
BEGIN
  IF src.event_type IS DISTINCT FROM 'media_quality' THEN
    RETURN;
  END IF;

  PERFORM media.verify_session_quality_source_v1(src);

  SELECT candidate.*
    INTO observation
    FROM media.session_quality_observations AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.provider_id = src.provider_id
     AND candidate.profile_id = src.profile_id
     AND candidate.source_event_id = src.event_id;

  IF FOUND THEN
    IF media.session_quality_observation_document_v1(observation)
         IS DISTINCT FROM media.expected_session_quality_observation_v1(src) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514', MESSAGE = 'session quality exact replay conflict';
    END IF;
    SELECT candidate.*
      INTO STRICT projection
      FROM media.session_quality AS candidate
     WHERE candidate.deployment_id = src.deployment_id
       AND candidate.tenant_id = src.tenant_id
       AND candidate.session_id = src.session_id;
    IF media.session_quality_document_v1(projection) IS DISTINCT FROM
       media.expected_session_quality_v1(
         src.deployment_id,src.tenant_id,src.session_id
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514', MESSAGE = 'session quality replay aggregate conflict';
    END IF;
    RETURN;
  END IF;

  SELECT candidate.*
    INTO projection
    FROM media.session_quality AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.session_id = src.session_id
   FOR UPDATE;
  had_projection := FOUND;

  IF had_projection AND (
       media.session_quality_document_v1(projection) IS DISTINCT FROM
         media.expected_session_quality_v1(
           src.deployment_id,src.tenant_id,src.session_id
         )
       OR src.applied_version <= projection.last_source_applied_version
       OR src.occurred_at_nanos <= projection.quality_watermark_nanos
     ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality monotonicity conflict';
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','on',true);

  INSERT INTO media.session_quality_observations (
    deployment_id,tenant_id,provider_id,profile_id,source_event_id,
    session_id,source_request_hash,source_applied_version,
    occurred_at_nanos,occurred_at,site_id,deployment_epoch,
    packet_loss_basis_points,jitter_milliseconds,round_trip_milliseconds,
    received_at
  ) VALUES (
    src.deployment_id,src.tenant_id,src.provider_id,src.profile_id,src.event_id,
    src.session_id,src.request_hash,src.applied_version,
    src.occurred_at_nanos,
    media.lifecycle_nanos_rfc3339_v1(src.occurred_at_nanos),
    src.event_document ->> 'site_id',
    (src.event_document ->> 'deployment_epoch')::bigint,
    (src.event_document ->> 'packet_loss_basis_points')::integer,
    (src.event_document ->> 'jitter_milliseconds')::integer,
    (src.event_document ->> 'round_trip_milliseconds')::integer,
    src.applied_at
  );

  IF had_projection THEN
    UPDATE media.session_quality
       SET last_source_event_id = src.event_id,
           last_source_request_hash = src.request_hash,
           last_source_applied_version = src.applied_version,
           quality_watermark_nanos = src.occurred_at_nanos,
           observed_at = media.lifecycle_nanos_rfc3339_v1(
             src.occurred_at_nanos
           ),
           packet_loss_basis_points =
             (src.event_document ->> 'packet_loss_basis_points')::integer,
           jitter_milliseconds =
             (src.event_document ->> 'jitter_milliseconds')::integer,
           round_trip_milliseconds =
             (src.event_document ->> 'round_trip_milliseconds')::integer,
           observation_count = projection.observation_count + 1,
           created_at = LEAST(projection.created_at,src.applied_at),
           updated_at = GREATEST(projection.updated_at,src.applied_at)
     WHERE deployment_id = src.deployment_id
       AND tenant_id = src.tenant_id
       AND session_id = src.session_id;
  ELSE
    INSERT INTO media.session_quality (
      deployment_id,tenant_id,session_id,provider_id,profile_id,
      last_source_event_id,last_source_request_hash,last_source_applied_version,
      quality_watermark_nanos,observed_at,packet_loss_basis_points,
      jitter_milliseconds,round_trip_milliseconds,observation_count,
      created_at,updated_at
    ) VALUES (
      src.deployment_id,src.tenant_id,src.session_id,
      src.provider_id,src.profile_id,src.event_id,src.request_hash,
      src.applied_version,src.occurred_at_nanos,
      media.lifecycle_nanos_rfc3339_v1(src.occurred_at_nanos),
      (src.event_document ->> 'packet_loss_basis_points')::integer,
      (src.event_document ->> 'jitter_milliseconds')::integer,
      (src.event_document ->> 'round_trip_milliseconds')::integer,
      1,src.applied_at,src.applied_at
    );
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','',true);

  SELECT candidate.*
    INTO STRICT observation
    FROM media.session_quality_observations AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.provider_id = src.provider_id
     AND candidate.profile_id = src.profile_id
     AND candidate.source_event_id = src.event_id;
  SELECT candidate.*
    INTO STRICT projection
    FROM media.session_quality AS candidate
   WHERE candidate.deployment_id = src.deployment_id
     AND candidate.tenant_id = src.tenant_id
     AND candidate.session_id = src.session_id;

  IF media.session_quality_observation_document_v1(observation)
       IS DISTINCT FROM media.expected_session_quality_observation_v1(src)
     OR media.session_quality_document_v1(projection) IS DISTINCT FROM
       media.expected_session_quality_v1(
         src.deployment_id,src.tenant_id,src.session_id
       ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality projection postcondition conflict';
  END IF;
END
$function$;

CREATE FUNCTION media.project_xms_session_quality_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  PERFORM media.apply_session_quality_source_v1(NEW);
  RETURN NULL;
END
$function$;

CREATE TRIGGER xms_provider_event_session_quality
  AFTER INSERT ON media.xms_provider_events
  FOR EACH ROW EXECUTE FUNCTION media.project_xms_session_quality_v1();

RESET ROLE;

DO $backfill$
DECLARE
  source_row media.xms_provider_events%ROWTYPE;
  expected_observations bigint;
  expected_sessions bigint;
BEGIN
  SELECT pg_catalog.count(*),
         pg_catalog.count(DISTINCT (deployment_id,tenant_id,session_id))
    INTO expected_observations,expected_sessions
    FROM media.xms_provider_events
   WHERE event_type = 'media_quality';

  FOR source_row IN
    SELECT event.*
      FROM media.xms_provider_events AS event
     WHERE event.event_type = 'media_quality'
     ORDER BY event.deployment_id,event.tenant_id,event.session_id,
              event.applied_version,event.event_id
  LOOP
    PERFORM media.apply_session_quality_source_v1(source_row);
  END LOOP;

  IF (SELECT pg_catalog.count(*) FROM media.session_quality_observations)
       <> expected_observations
     OR (SELECT pg_catalog.count(*) FROM media.session_quality)
       <> expected_sessions THEN
    RAISE EXCEPTION '068 session quality backfill count mismatch';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM media.xms_provider_events AS source
      LEFT JOIN media.session_quality_observations AS observation
        ON observation.deployment_id = source.deployment_id
       AND observation.tenant_id = source.tenant_id
       AND observation.provider_id = source.provider_id
       AND observation.profile_id = source.profile_id
       AND observation.source_event_id = source.event_id
     WHERE source.event_type = 'media_quality'
       AND (
         observation.source_event_id IS NULL
         OR media.session_quality_observation_document_v1(observation)
            IS DISTINCT FROM media.expected_session_quality_observation_v1(source)
       )
  ) THEN
    RAISE EXCEPTION '068 session quality backfill observation mismatch';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM media.session_quality AS projection
     WHERE media.session_quality_document_v1(projection) IS DISTINCT FROM
       media.expected_session_quality_v1(
         projection.deployment_id,projection.tenant_id,projection.session_id
       )
  ) THEN
    RAISE EXCEPTION '068 session quality backfill projection mismatch';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM media.xms_session_bindings AS binding
     WHERE binding.quality_watermark_nanos IS DISTINCT FROM (
       SELECT pg_catalog.max(source.occurred_at_nanos)
         FROM media.xms_provider_events AS source
        WHERE source.deployment_id = binding.deployment_id
          AND source.tenant_id = binding.tenant_id
          AND source.session_id = binding.session_id
          AND source.event_type = 'media_quality'
     )
  ) THEN
    RAISE EXCEPTION '068 binding quality watermark parity mismatch';
  END IF;

  IF (SELECT pg_catalog.count(*) FROM media.session_leg_authority_events) <> 0
     OR (SELECT pg_catalog.count(*) FROM media.session_legs) <> 0
     OR (SELECT pg_catalog.count(*) FROM media.session_leg_rtcp_observations) <> 0
     OR (SELECT pg_catalog.count(*) FROM media.session_leg_rtcp) <> 0
     OR (SELECT pg_catalog.count(*) FROM media.session_leg_quality_observations) <> 0
     OR (SELECT pg_catalog.count(*) FROM media.session_leg_quality) <> 0 THEN
    RAISE EXCEPTION '068 historical backfill synthesized session legs';
  END IF;
END
$backfill$;

SET LOCAL ROLE owner_media;


CREATE FUNCTION media.session_leg_authority_input_document_v1(
  v media.session_leg_authority_events
) RETURNS jsonb
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
SELECT pg_catalog.jsonb_build_object(
  'schema_version',1,'deployment_id',v.deployment_id,'tenant_id',v.tenant_id,
  'session_id',v.session_id,'source_action_id',v.source_action_id,
  'source_attempt_id',v.source_attempt_id,'provider_id',v.provider_id,
  'profile_id',v.profile_id,'profile_snapshot_id',v.profile_snapshot_id,
  'codec_policy_snapshot_id',v.codec_policy_snapshot_id,
  'consent_policy_snapshot_id',v.consent_policy_snapshot_id,
  'route_policy_snapshot_id',v.route_policy_snapshot_id,
  'create_request_hash',v.create_request_hash,
  'authentication_evidence_id',v.authentication_evidence_id,
  'evidence_id',v.evidence_id,
  'authority_evidence_sha256',v.authority_evidence_sha256,
  'source_binding_version',v.source_binding_version,'site_id',v.site_id,
  'deployment_epoch',v.deployment_epoch,'node_token',v.node_token,
  'event_id',v.event_id,'request_hash',v.request_hash,'leg_id',v.leg_id,
  'leg_version',v.leg_version,'generation',v.generation,
  'event_kind',v.event_kind,'direction',v.direction,
  'media_kind',v.media_kind,'codec',v.codec,
  'rtp_clock_rate_hz',v.rtp_clock_rate_hz,
  'security_profile',v.security_profile,
  'source_endpoint_role',v.source_endpoint_role,
  'ssrc_token',v.ssrc_token,'ssrc_key_version',v.ssrc_key_version,
  'occurred_at_nanos',v.occurred_at_nanos,'occurred_at',v.occurred_at
)
$function$;

CREATE FUNCTION media.expected_session_leg_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  first_event media.session_leg_authority_events%ROWTYPE;
  latest_event media.session_leg_authority_events%ROWTYPE;
  first_received timestamptz;
  last_received timestamptz;
BEGIN
  SELECT event.*
    INTO first_event
    FROM media.session_leg_authority_events AS event
   WHERE event.deployment_id = p_deployment_id
     AND event.tenant_id = p_tenant_id
     AND event.session_id = p_session_id
     AND event.leg_id = p_leg_id
   ORDER BY event.leg_version,event.event_id
   LIMIT 1;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  SELECT event.*
    INTO STRICT latest_event
    FROM media.session_leg_authority_events AS event
   WHERE event.deployment_id = p_deployment_id
     AND event.tenant_id = p_tenant_id
     AND event.session_id = p_session_id
     AND event.leg_id = p_leg_id
   ORDER BY event.leg_version DESC,event.event_id DESC
   LIMIT 1;

  SELECT pg_catalog.min(event.received_at),
         pg_catalog.max(event.received_at)
    INTO first_received,last_received
    FROM media.session_leg_authority_events AS event
   WHERE event.deployment_id = p_deployment_id
     AND event.tenant_id = p_tenant_id
     AND event.session_id = p_session_id
     AND event.leg_id = p_leg_id;

  RETURN pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',latest_event.deployment_id,
    'tenant_id',latest_event.tenant_id,'session_id',latest_event.session_id,
    'leg_id',latest_event.leg_id,
    'source_action_id',latest_event.source_action_id,
    'source_attempt_id',latest_event.source_attempt_id,
    'provider_id',latest_event.provider_id,
    'profile_id',latest_event.profile_id,
    'profile_snapshot_id',latest_event.profile_snapshot_id,
    'codec_policy_snapshot_id',latest_event.codec_policy_snapshot_id,
    'consent_policy_snapshot_id',latest_event.consent_policy_snapshot_id,
    'route_policy_snapshot_id',latest_event.route_policy_snapshot_id,
    'create_request_hash',latest_event.create_request_hash,
    'authentication_evidence_id',latest_event.authentication_evidence_id,
    'evidence_id',latest_event.evidence_id,
    'authority_evidence_sha256',latest_event.authority_evidence_sha256,
    'state',CASE WHEN latest_event.event_kind = 'leg_ended'
                 THEN 'ended' ELSE 'active' END,
    'last_authority_event_id',latest_event.event_id,
    'last_authority_request_hash',latest_event.request_hash,
    'last_event_kind',latest_event.event_kind,
    'leg_version',latest_event.leg_version,
    'generation',latest_event.generation,
    'direction',latest_event.direction,'media_kind',latest_event.media_kind,
    'codec',latest_event.codec,
    'rtp_clock_rate_hz',latest_event.rtp_clock_rate_hz,
    'security_profile',latest_event.security_profile,
    'source_endpoint_role',latest_event.source_endpoint_role,
    'ssrc_token',latest_event.ssrc_token,
    'ssrc_key_version',latest_event.ssrc_key_version,
    'source_binding_version',latest_event.source_binding_version,
    'observed_site_id',latest_event.site_id,
    'observed_deployment_epoch',latest_event.deployment_epoch,
    'node_token',latest_event.node_token,
    'source_lifecycle_event_id',latest_event.source_lifecycle_event_id,
    'source_lifecycle_applied_version',
      latest_event.source_lifecycle_applied_version,
    'source_lifecycle_watermark_nanos',
      latest_event.source_lifecycle_watermark_nanos,
    'leg_watermark_nanos',latest_event.occurred_at_nanos,
    'started_at',first_event.occurred_at,
    'ended_at',CASE WHEN latest_event.event_kind = 'leg_ended'
                    THEN pg_catalog.to_jsonb(latest_event.occurred_at)
                    ELSE 'null'::jsonb END,
    'created_at',first_received,'updated_at',last_received
  );
END
$function$;

CREATE FUNCTION media.valid_session_leg_authority_document_v1(
  document jsonb
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE
  media_kind text;
  codec text;
  direction text;
  source_role text;
  event_kind text;
BEGIN
  IF media.xms_json_keys_exact(document,ARRAY[
       'schema_version','deployment_id','tenant_id','session_id',
       'source_action_id','source_attempt_id','provider_id','profile_id',
       'profile_snapshot_id','codec_policy_snapshot_id',
       'consent_policy_snapshot_id','route_policy_snapshot_id',
       'create_request_hash','authentication_evidence_id','evidence_id',
       'authority_evidence_sha256','source_binding_version','site_id',
       'deployment_epoch','node_token','event_id','request_hash','leg_id',
       'leg_version','generation','event_kind','direction','media_kind',
       'codec','rtp_clock_rate_hz','security_profile',
       'source_endpoint_role','ssrc_token','ssrc_key_version',
       'occurred_at_nanos','occurred_at'
     ]::text[]) IS NOT TRUE
     OR media.xms_document_keys_safe(document) IS NOT TRUE
     OR media.xms_json_uint_between(document -> 'schema_version',1,1)
          IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'deployment_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'tenant_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'session_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'source_action_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'source_attempt_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'profile_snapshot_id') IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'codec_policy_snapshot_id')
          IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'consent_policy_snapshot_id')
          IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'route_policy_snapshot_id')
          IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'authentication_evidence_id')
          IS NOT TRUE
     OR media.valid_uuid_token(document ->> 'evidence_id') IS NOT TRUE
     OR media.xms_valid_opaque_text(document ->> 'provider_id') IS NOT TRUE
     OR media.xms_valid_opaque_text(document ->> 'profile_id') IS NOT TRUE
     OR media.xms_valid_sha256_text(document ->> 'create_request_hash')
          IS NOT TRUE
     OR media.xms_valid_sha256_text(document ->> 'authority_evidence_sha256')
          IS NOT TRUE
     OR media.xms_json_uint_between(
          document -> 'source_binding_version',1,9223372036854775807
        ) IS NOT TRUE
     OR document ->> 'site_id' !~ '^[a-z][a-z0-9-]{2,62}$'
     OR media.xms_json_uint_between(
          document -> 'deployment_epoch',1,9223372036854775807
        ) IS NOT TRUE
     OR media.xms_valid_opaque_text(document ->> 'node_token') IS NOT TRUE
     OR media.xms_valid_opaque_text(document ->> 'event_id') IS NOT TRUE
     OR media.xms_valid_sha256_text(document ->> 'request_hash') IS NOT TRUE
     OR media.xms_valid_opaque_text(document ->> 'leg_id') IS NOT TRUE
     OR media.xms_json_uint_between(document -> 'leg_version',1,2)
          IS NOT TRUE
     OR media.xms_json_uint_between(
          document -> 'generation',1,9223372036854775807
        ) IS NOT TRUE
     OR media.xms_json_uint_between(
          document -> 'rtp_clock_rate_hz',8000,90000
        ) IS NOT TRUE
     OR document ->> 'security_profile' NOT IN ('srtp_sdes','dtls_srtp')
     OR document ->> 'ssrc_token' !~ '^[0-9a-f]{64}$'
     OR document ->> 'ssrc_token' = pg_catalog.repeat('0',64)
     OR media.xms_json_uint_between(
          document -> 'ssrc_key_version',1,2147483647
        ) IS NOT TRUE
     OR media.xms_json_uint_between(
          document -> 'occurred_at_nanos',1,9223372036854775807
        ) IS NOT TRUE
     OR media.xms_timestamp_nanos(document ->> 'occurred_at')
          IS DISTINCT FROM (document ->> 'occurred_at_nanos')::bigint THEN
    RETURN false;
  END IF;

  media_kind := document ->> 'media_kind';
  codec := document ->> 'codec';
  direction := document ->> 'direction';
  source_role := document ->> 'source_endpoint_role';
  event_kind := document ->> 'event_kind';

  RETURN event_kind IN ('leg_started','leg_ended')
    AND ((event_kind = 'leg_started' AND document ->> 'leg_version' = '1')
      OR (event_kind = 'leg_ended' AND document ->> 'leg_version' = '2'))
    AND direction IN ('offerer_to_answerer','answerer_to_offerer')
    AND source_role IN ('offerer','answerer')
    AND ((direction = 'offerer_to_answerer' AND source_role = 'offerer')
      OR (direction = 'answerer_to_offerer' AND source_role = 'answerer'))
    AND media_kind IN ('audio','video')
    AND ((media_kind = 'audio' AND codec IN ('pcmu','pcma','opus','g722'))
      OR (media_kind = 'video' AND codec IN ('h264','vp8','vp9','av1')))
    AND ((codec IN ('pcmu','pcma','g722')
          AND document ->> 'rtp_clock_rate_hz' = '8000')
      OR (codec = 'opus' AND document ->> 'rtp_clock_rate_hz' = '48000')
      OR (codec IN ('h264','vp8','vp9','av1')
          AND document ->> 'rtp_clock_rate_hz' = '90000'));
END
$function$;

CREATE FUNCTION media.apply_session_leg_authority_v1(
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text,
  p_event_id text,
  p_request_hash text,
  p_authority_document jsonb,
  p_received_at timestamptz
) RETURNS TABLE(decision text,leg_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  context_tenant uuid := private.current_tenant_id();
  context_actor uuid := private.current_actor_id();
  context_request uuid := private.current_request_id();
  core media.sessions%ROWTYPE;
  attempt media.session_attempts%ROWTYPE;
  action media.session_actions%ROWTYPE;
  binding media.xms_session_bindings%ROWTYPE;
  lifecycle media.session_lifecycle%ROWTYPE;
  lifecycle_event media.session_lifecycle_events%ROWTYPE;
  lifecycle_source media.xms_provider_events%ROWTYPE;
  stored_event media.session_leg_authority_events%ROWTYPE;
  leg media.session_legs%ROWTYPE;
  previous_dimension media.session_legs%ROWTYPE;
  event_kind text;
  direction_value text;
  media_value text;
  codec_value text;
  occurred_nanos bigint;
  occurred_text text;
  had_leg boolean;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR context_actor IS NULL OR context_request IS NULL
     OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid media leg authority context';
  END IF;

  IF p_session_id IS NULL OR p_leg_id IS NULL OR p_event_id IS NULL
     OR p_request_hash IS NULL OR p_received_at IS NULL
     OR media.valid_session_leg_authority_document_v1(
          p_authority_document
        ) IS NOT TRUE
     OR p_authority_document ->> 'deployment_id'
          IS DISTINCT FROM context_deployment::text
     OR p_authority_document ->> 'tenant_id'
          IS DISTINCT FROM p_tenant_id::text
     OR p_authority_document ->> 'session_id'
          IS DISTINCT FROM p_session_id::text
     OR p_authority_document ->> 'leg_id' IS DISTINCT FROM p_leg_id
     OR p_authority_document ->> 'event_id' IS DISTINCT FROM p_event_id
     OR p_authority_document ->> 'request_hash' IS DISTINCT FROM p_request_hash
     OR media.xms_valid_opaque_text(p_leg_id) IS NOT TRUE
     OR media.xms_valid_opaque_text(p_event_id) IS NOT TRUE
     OR media.xms_valid_sha256_text(p_request_hash) IS NOT TRUE THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg authority input';
  END IF;

  occurred_nanos := (p_authority_document ->> 'occurred_at_nanos')::bigint;
  occurred_text := p_authority_document ->> 'occurred_at';
  event_kind := p_authority_document ->> 'event_kind';
  direction_value := p_authority_document ->> 'direction';
  media_value := p_authority_document ->> 'media_kind';
  codec_value := p_authority_document ->> 'codec';

  -- Global order: dimension, authority event idempotency, then shared leg.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text
      || ':media-leg-dimension:' || p_session_id::text || ':'
      || direction_value || ':' || media_value,
    491889588020680002::bigint
  ));
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text
      || ':media-leg-authority-event:' || p_event_id,
    491889588020680004::bigint
  ));
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text || ':media-leg:'
      || p_session_id::text || ':' || p_leg_id,
    491889588020680001::bigint
  ));

  SELECT candidate.*
    INTO stored_event
    FROM media.session_leg_authority_events AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.event_id = p_event_id
   FOR UPDATE;

  IF FOUND THEN
    IF stored_event.session_id IS DISTINCT FROM p_session_id
       OR stored_event.leg_id IS DISTINCT FROM p_leg_id
       OR stored_event.request_hash IS DISTINCT FROM p_request_hash
       OR stored_event.received_at IS DISTINCT FROM p_received_at
       OR media.session_leg_authority_input_document_v1(stored_event)
          IS DISTINCT FROM p_authority_document THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg authority exact replay conflict';
    END IF;
    SELECT candidate.*
      INTO STRICT leg
      FROM media.session_legs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
       AND candidate.leg_id = p_leg_id;
    IF media.session_leg_document_v1(leg) IS DISTINCT FROM
       media.expected_session_leg_v1(
         context_deployment,p_tenant_id,p_session_id,p_leg_id
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg authority replay aggregate conflict';
    END IF;
    RETURN QUERY
      SELECT 'replay'::text,media.session_leg_document_v1(leg);
    RETURN;
  END IF;

  -- Serialize every new authority write with the 065 binding/failover
  -- authority. Exact historical replay deliberately returns before this lock.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text
      || ':xms-binding:' || p_session_id::text,
    491889588020650004::bigint
  ));

  IF media.xms_valid_write_time(p_received_at) IS NOT TRUE
     OR media.xms_nanos_in_write_window(occurred_nanos) IS NOT TRUE
     OR p_received_at < occurred_text::timestamptz THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg authority time';
  END IF;

  SELECT candidate.*
    INTO core
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = p_session_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session core not found';
  END IF;

  SELECT candidate.*
    INTO STRICT action
    FROM media.session_actions AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = core.source_action_id;
  SELECT candidate.*
    INTO STRICT attempt
    FROM media.session_attempts AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = (
       p_authority_document ->> 'source_attempt_id'
     )::uuid;
  PERFORM media.verify_session_action_projection_v1(action);

  SELECT candidate.*
    INTO STRICT binding
    FROM media.xms_session_bindings AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
   FOR SHARE;
  SELECT candidate.*
    INTO STRICT lifecycle
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;
  SELECT candidate.*
    INTO STRICT lifecycle_event
    FROM media.session_lifecycle_events AS candidate
   WHERE candidate.deployment_id = lifecycle.deployment_id
     AND candidate.tenant_id = lifecycle.tenant_id
     AND candidate.provider_id = lifecycle.provider_id
     AND candidate.profile_id = lifecycle.profile_id
     AND candidate.event_id = lifecycle.last_source_event_id;
  SELECT candidate.*
    INTO STRICT lifecycle_source
    FROM media.xms_provider_events AS candidate
   WHERE candidate.deployment_id = lifecycle_event.deployment_id
     AND candidate.tenant_id = lifecycle_event.tenant_id
     AND candidate.provider_id = lifecycle_event.provider_id
     AND candidate.profile_id = lifecycle_event.profile_id
     AND candidate.event_id = lifecycle_event.event_id;
  PERFORM media.verify_session_lifecycle_source_v1(lifecycle_source);

  IF action.state IS DISTINCT FROM 'completed'
     OR action.result_document ->> 'outcome' IS DISTINCT FROM 'accepted'
     OR attempt.state IS DISTINCT FROM 'completed'
     OR attempt.outcome IS DISTINCT FROM 'accepted'
     OR attempt.id IS DISTINCT FROM
          (p_authority_document ->> 'source_attempt_id')::uuid
     OR attempt.session_id IS DISTINCT FROM p_session_id
     OR attempt.source_action_id IS DISTINCT FROM core.source_action_id
     OR p_authority_document ->> 'source_action_id'
          IS DISTINCT FROM core.source_action_id::text
     OR p_authority_document ->> 'provider_id'
          IS DISTINCT FROM core.provider_id
     OR p_authority_document ->> 'profile_id'
          IS DISTINCT FROM core.profile_id
     OR p_authority_document ->> 'profile_snapshot_id'
          IS DISTINCT FROM core.profile_snapshot_id::text
     OR p_authority_document ->> 'codec_policy_snapshot_id'
          IS DISTINCT FROM core.codec_policy_snapshot_id::text
     OR p_authority_document ->> 'consent_policy_snapshot_id'
          IS DISTINCT FROM core.consent_policy_snapshot_id::text
     OR p_authority_document ->> 'route_policy_snapshot_id'
          IS DISTINCT FROM core.route_policy_snapshot_id::text
     OR p_authority_document ->> 'create_request_hash'
          IS DISTINCT FROM core.create_request_hash
     OR p_authority_document ->> 'authentication_evidence_id'
          IS DISTINCT FROM action.action_document ->> 'authentication_evidence_id'
     OR p_authority_document ->> 'evidence_id'
          IS DISTINCT FROM action.action_document ->> 'evidence_id'
     OR ((core.media_kind = 'audio' AND media_value <> 'audio')
       OR (core.media_kind = 'video' AND media_value <> 'video')
       OR core.media_kind NOT IN ('audio','video','audio_video'))
     OR (media_value = 'audio' AND codec_value IS DISTINCT FROM core.audio_codec)
     OR (media_value = 'video' AND codec_value IS DISTINCT FROM core.video_codec)
     OR p_authority_document ->> 'security_profile'
          IS DISTINCT FROM core.security_profile THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg authority core correlation conflict';
  END IF;

  IF binding.version IS DISTINCT FROM
       (p_authority_document ->> 'source_binding_version')::bigint
     OR binding.provider_id IS DISTINCT FROM core.provider_id
     OR binding.profile_id IS DISTINCT FROM core.profile_id
     OR binding.binding_document IS NULL
     OR (event_kind = 'leg_started'
       AND binding.binding_document #>> '{session,state}'
         IS DISTINCT FROM 'active')
     OR binding.binding_document #>> '{session,site_id}'
          IS DISTINCT FROM p_authority_document ->> 'site_id'
     OR binding.binding_document #>> '{session,deployment_epoch}'
          IS DISTINCT FROM p_authority_document ->> 'deployment_epoch'
     OR binding.binding_document #>> '{session,node_token}'
          IS DISTINCT FROM p_authority_document ->> 'node_token'
     OR lifecycle.provider_id IS DISTINCT FROM core.provider_id
     OR lifecycle.profile_id IS DISTINCT FROM core.profile_id
     OR lifecycle.site_id IS DISTINCT FROM p_authority_document ->> 'site_id'
     OR lifecycle.deployment_epoch IS DISTINCT FROM
          (p_authority_document ->> 'deployment_epoch')::bigint
     OR lifecycle.node_token IS DISTINCT FROM
          p_authority_document ->> 'node_token'
     OR lifecycle_event.session_id IS DISTINCT FROM p_session_id
     OR lifecycle_event.applied_version IS DISTINCT FROM
          lifecycle.last_source_applied_version
     OR lifecycle_event.occurred_at_nanos IS DISTINCT FROM
          lifecycle.lifecycle_watermark_nanos
     OR media.session_lifecycle_document_v1(lifecycle) IS DISTINCT FROM
          media.expected_session_lifecycle_v1(
            context_deployment,p_tenant_id,p_session_id
          )
     OR (event_kind = 'leg_started' AND lifecycle.confirmed_state <> 'active')
     OR (event_kind = 'leg_ended'
          AND lifecycle.confirmed_state NOT IN ('active','ended'))
     OR occurred_nanos < binding.lifecycle_watermark_nanos
     OR occurred_nanos < lifecycle.lifecycle_watermark_nanos THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'media leg authority fence conflict';
  END IF;

  SELECT candidate.*
    INTO leg
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
   FOR UPDATE;
  had_leg := FOUND;

  IF had_leg AND media.session_leg_document_v1(leg) IS DISTINCT FROM
       media.expected_session_leg_v1(
         context_deployment,p_tenant_id,p_session_id,p_leg_id
       ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg authority projection precondition conflict';
  END IF;

  SELECT candidate.*
    INTO previous_dimension
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.direction = direction_value
     AND candidate.media_kind = media_value
   ORDER BY candidate.generation DESC,candidate.leg_id DESC
   LIMIT 1
   FOR UPDATE;

  IF event_kind = 'leg_started' THEN
    IF had_leg
       OR (FOUND AND (
         previous_dimension.state <> 'ended'
         OR previous_dimension.leg_id = p_leg_id
         OR (p_authority_document ->> 'generation')::bigint
              <> previous_dimension.generation + 1
         OR occurred_nanos <= previous_dimension.leg_watermark_nanos
       ))
       OR (NOT FOUND
         AND (p_authority_document ->> 'generation')::bigint <> 1) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514', MESSAGE = 'media leg authority generation conflict';
    END IF;
  ELSE
    IF NOT had_leg OR leg.state <> 'active'
       OR (p_authority_document ->> 'leg_version')::bigint
            <> leg.leg_version + 1
       OR (p_authority_document ->> 'generation')::bigint
            IS DISTINCT FROM leg.generation
       OR direction_value IS DISTINCT FROM leg.direction
       OR media_value IS DISTINCT FROM leg.media_kind
       OR codec_value IS DISTINCT FROM leg.codec
       OR (p_authority_document ->> 'rtp_clock_rate_hz')::integer
            IS DISTINCT FROM leg.rtp_clock_rate_hz
       OR p_authority_document ->> 'security_profile'
            IS DISTINCT FROM leg.security_profile
       OR p_authority_document ->> 'source_endpoint_role'
            IS DISTINCT FROM leg.source_endpoint_role
       OR p_authority_document ->> 'ssrc_token'
            IS DISTINCT FROM leg.ssrc_token
       OR (p_authority_document ->> 'ssrc_key_version')::integer
            IS DISTINCT FROM leg.ssrc_key_version
       OR occurred_nanos <= leg.leg_watermark_nanos
       OR EXISTS (
         SELECT 1
           FROM media.session_leg_quality AS current_quality
          WHERE current_quality.deployment_id = context_deployment
            AND current_quality.tenant_id = p_tenant_id
            AND current_quality.session_id = p_session_id
            AND current_quality.leg_id = p_leg_id
            AND current_quality.quality_watermark_nanos > occurred_nanos
       )
       OR EXISTS (
         SELECT 1
           FROM media.session_leg_rtcp AS current_rtcp
          WHERE current_rtcp.deployment_id = context_deployment
            AND current_rtcp.tenant_id = p_tenant_id
            AND current_rtcp.session_id = p_session_id
            AND current_rtcp.leg_id = p_leg_id
            AND current_rtcp.rtcp_watermark_nanos > occurred_nanos
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg authority monotonicity conflict';
    END IF;
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','on',true);

  INSERT INTO media.session_leg_authority_events (
    deployment_id,tenant_id,session_id,leg_id,event_id,request_hash,
    source_action_id,source_attempt_id,provider_id,profile_id,
    profile_snapshot_id,codec_policy_snapshot_id,consent_policy_snapshot_id,
    route_policy_snapshot_id,create_request_hash,authentication_evidence_id,
    evidence_id,authority_evidence_sha256,source_binding_version,site_id,
    deployment_epoch,node_token,source_lifecycle_event_id,
    source_lifecycle_applied_version,source_lifecycle_watermark_nanos,
    leg_version,generation,event_kind,direction,media_kind,codec,
    rtp_clock_rate_hz,security_profile,source_endpoint_role,ssrc_token,
    ssrc_key_version,occurred_at_nanos,occurred_at,received_at
  ) VALUES (
    context_deployment,p_tenant_id,p_session_id,p_leg_id,p_event_id,
    p_request_hash,(p_authority_document ->> 'source_action_id')::uuid,
    (p_authority_document ->> 'source_attempt_id')::uuid,
    p_authority_document ->> 'provider_id',
    p_authority_document ->> 'profile_id',
    (p_authority_document ->> 'profile_snapshot_id')::uuid,
    (p_authority_document ->> 'codec_policy_snapshot_id')::uuid,
    (p_authority_document ->> 'consent_policy_snapshot_id')::uuid,
    (p_authority_document ->> 'route_policy_snapshot_id')::uuid,
    p_authority_document ->> 'create_request_hash',
    (p_authority_document ->> 'authentication_evidence_id')::uuid,
    (p_authority_document ->> 'evidence_id')::uuid,
    p_authority_document ->> 'authority_evidence_sha256',
    (p_authority_document ->> 'source_binding_version')::bigint,
    p_authority_document ->> 'site_id',
    (p_authority_document ->> 'deployment_epoch')::bigint,
    p_authority_document ->> 'node_token',
    lifecycle.last_source_event_id,lifecycle.last_source_applied_version,
    lifecycle.lifecycle_watermark_nanos,
    (p_authority_document ->> 'leg_version')::bigint,
    (p_authority_document ->> 'generation')::bigint,event_kind,
    direction_value,media_value,codec_value,
    (p_authority_document ->> 'rtp_clock_rate_hz')::integer,
    p_authority_document ->> 'security_profile',
    p_authority_document ->> 'source_endpoint_role',
    p_authority_document ->> 'ssrc_token',
    (p_authority_document ->> 'ssrc_key_version')::integer,
    occurred_nanos,occurred_text,p_received_at
  );

  IF event_kind = 'leg_started' THEN
    INSERT INTO media.session_legs (
      deployment_id,tenant_id,session_id,leg_id,source_action_id,
      source_attempt_id,provider_id,profile_id,profile_snapshot_id,
      codec_policy_snapshot_id,consent_policy_snapshot_id,
      route_policy_snapshot_id,create_request_hash,
      authentication_evidence_id,evidence_id,authority_evidence_sha256,
      state,last_authority_event_id,last_authority_request_hash,
      last_event_kind,leg_version,generation,direction,media_kind,codec,
      rtp_clock_rate_hz,security_profile,source_endpoint_role,ssrc_token,
      ssrc_key_version,source_binding_version,site_id,deployment_epoch,
      node_token,source_lifecycle_event_id,
      source_lifecycle_applied_version,source_lifecycle_watermark_nanos,
      leg_watermark_nanos,started_at,ended_at,created_at,updated_at
    ) VALUES (
      context_deployment,p_tenant_id,p_session_id,p_leg_id,
      (p_authority_document ->> 'source_action_id')::uuid,
      (p_authority_document ->> 'source_attempt_id')::uuid,
      core.provider_id,core.profile_id,core.profile_snapshot_id,
      core.codec_policy_snapshot_id,core.consent_policy_snapshot_id,
      core.route_policy_snapshot_id,core.create_request_hash,
      (p_authority_document ->> 'authentication_evidence_id')::uuid,
      (p_authority_document ->> 'evidence_id')::uuid,
      p_authority_document ->> 'authority_evidence_sha256',
      'active',p_event_id,p_request_hash,event_kind,1,
      (p_authority_document ->> 'generation')::bigint,direction_value,
      media_value,codec_value,
      (p_authority_document ->> 'rtp_clock_rate_hz')::integer,
      core.security_profile,p_authority_document ->> 'source_endpoint_role',
      p_authority_document ->> 'ssrc_token',
      (p_authority_document ->> 'ssrc_key_version')::integer,
      binding.version,p_authority_document ->> 'site_id',
      (p_authority_document ->> 'deployment_epoch')::bigint,
      p_authority_document ->> 'node_token',
      lifecycle.last_source_event_id,lifecycle.last_source_applied_version,
      lifecycle.lifecycle_watermark_nanos,occurred_nanos,occurred_text,NULL,
      p_received_at,p_received_at
    );
  ELSE
    UPDATE media.session_legs
       SET authority_evidence_sha256 =
             p_authority_document ->> 'authority_evidence_sha256',
           state = 'ended',
           last_authority_event_id = p_event_id,
           last_authority_request_hash = p_request_hash,
           last_event_kind = event_kind,
           leg_version = (p_authority_document ->> 'leg_version')::bigint,
           source_binding_version = binding.version,
           site_id = p_authority_document ->> 'site_id',
           deployment_epoch =
             (p_authority_document ->> 'deployment_epoch')::bigint,
           node_token = p_authority_document ->> 'node_token',
           source_lifecycle_event_id = lifecycle.last_source_event_id,
           source_lifecycle_applied_version =
             lifecycle.last_source_applied_version,
           source_lifecycle_watermark_nanos =
             lifecycle.lifecycle_watermark_nanos,
           leg_watermark_nanos = occurred_nanos,
           ended_at = occurred_text,
           updated_at = GREATEST(leg.updated_at,p_received_at)
     WHERE deployment_id = context_deployment
       AND tenant_id = p_tenant_id
       AND session_id = p_session_id
       AND leg_id = p_leg_id;
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','',true);

  SELECT candidate.*
    INTO STRICT stored_event
    FROM media.session_leg_authority_events AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.event_id = p_event_id;
  SELECT candidate.*
    INTO STRICT leg
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;

  IF media.session_leg_authority_input_document_v1(stored_event)
       IS DISTINCT FROM p_authority_document
     OR stored_event.received_at IS DISTINCT FROM p_received_at
     OR media.session_leg_document_v1(leg) IS DISTINCT FROM
       media.expected_session_leg_v1(
         context_deployment,p_tenant_id,p_session_id,p_leg_id
       ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg authority projection postcondition conflict';
  END IF;

  RETURN QUERY SELECT 'applied'::text,media.session_leg_document_v1(leg);
END
$function$;


CREATE FUNCTION media.valid_session_leg_rtcp_document_v1(document jsonb)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  RETURN COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','deployment_id','tenant_id','session_id','leg_id',
      'leg_authority_event_id','leg_authority_request_hash',
      'source_binding_version','site_id','deployment_epoch','node_token',
      'observation_id','request_hash','generation','leg_version',
      'ssrc_token','ssrc_key_version','sequence',
      'window_started_at_nanos','window_started_at',
      'window_ended_at_nanos','window_ended_at',
      'packets_sent','packets_received','packets_lost',
      'bytes_sent','bytes_received','fraction_lost_256',
      'cumulative_packets_lost','highest_extended_sequence',
      'interarrival_jitter_timestamp_units','round_trip_milliseconds',
      'authority_evidence_sha256'
    ]::text[])
    AND media.xms_document_keys_safe(document)
    AND media.xms_json_uint_between(document -> 'schema_version',1,1)
    AND media.valid_uuid_token(document ->> 'deployment_id')
    AND media.valid_uuid_token(document ->> 'tenant_id')
    AND media.valid_uuid_token(document ->> 'session_id')
    AND media.xms_valid_opaque_text(document ->> 'leg_id')
    AND media.xms_valid_opaque_text(document ->> 'leg_authority_event_id')
    AND media.xms_valid_sha256_text(
      document ->> 'leg_authority_request_hash'
    )
    AND media.xms_json_uint_between(
      document -> 'source_binding_version',1,9223372036854775807
    )
    AND document ->> 'site_id' ~ '^[a-z][a-z0-9-]{2,62}$'
    AND media.xms_json_uint_between(
      document -> 'deployment_epoch',1,9223372036854775807
    )
    AND media.xms_valid_opaque_text(document ->> 'node_token')
    AND media.xms_valid_opaque_text(document ->> 'observation_id')
    AND media.xms_valid_sha256_text(document ->> 'request_hash')
    AND media.xms_json_uint_between(
      document -> 'generation',1,9223372036854775807
    )
    AND media.xms_json_uint_between(document -> 'leg_version',1,2)
    AND document ->> 'ssrc_token' ~ '^[0-9a-f]{64}$'
    AND document ->> 'ssrc_token' <> pg_catalog.repeat('0',64)
    AND media.xms_json_uint_between(
      document -> 'ssrc_key_version',1,2147483647
    )
    AND media.xms_json_uint_between(
      document -> 'sequence',1,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'window_started_at_nanos',1,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'window_ended_at_nanos',1,9223372036854775807
    )
    AND (document ->> 'window_ended_at_nanos')::bigint
      > (document ->> 'window_started_at_nanos')::bigint
    AND media.xms_timestamp_nanos(document ->> 'window_started_at')
      = (document ->> 'window_started_at_nanos')::bigint
    AND media.xms_timestamp_nanos(document ->> 'window_ended_at')
      = (document ->> 'window_ended_at_nanos')::bigint
    AND media.xms_json_uint_between(
      document -> 'packets_sent',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'packets_received',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'packets_lost',0,9223372036854775807
    )
    AND (document ->> 'packets_lost')::numeric
      <= (document ->> 'packets_sent')::numeric
    AND media.xms_json_uint_between(
      document -> 'bytes_sent',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'bytes_received',0,9223372036854775807
    )
    AND media.xms_json_uint_between(document -> 'fraction_lost_256',0,255)
    AND pg_catalog.jsonb_typeof(document -> 'cumulative_packets_lost')
      = 'number'
    AND (document ->> 'cumulative_packets_lost')::numeric
      BETWEEN -8388608 AND 8388607
    AND (document ->> 'cumulative_packets_lost')
      ~ '^-?(0|[1-9][0-9]*)$'
    AND media.xms_json_uint_between(
      document -> 'highest_extended_sequence',0,4294967295
    )
    AND media.xms_json_uint_between(
      document -> 'interarrival_jitter_timestamp_units',0,4294967295
    )
    AND media.xms_json_uint_between(
      document -> 'round_trip_milliseconds',0,60000
    )
    AND media.xms_valid_sha256_text(
      document ->> 'authority_evidence_sha256'
    ),false
  );
END
$function$;

CREATE FUNCTION media.valid_session_leg_quality_document_v1(document jsonb)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = ''
AS $function$
BEGIN
  RETURN COALESCE(
    media.xms_json_keys_exact(document,ARRAY[
      'schema_version','deployment_id','tenant_id','session_id','leg_id',
      'leg_authority_event_id','leg_authority_request_hash',
      'source_binding_version','site_id','deployment_epoch','node_token',
      'observation_id','request_hash','generation','leg_version',
      'ssrc_token','ssrc_key_version','sequence',
      'window_started_at_nanos','window_started_at',
      'window_ended_at_nanos','window_ended_at',
      'packets_sent','packets_received','packets_lost',
      'bytes_sent','bytes_received','packet_loss_basis_points',
      'jitter_milliseconds','round_trip_milliseconds',
      'bitrate_bits_per_second','source_kind',
      'source_rtcp_observation_id','authority_evidence_sha256'
    ]::text[])
    AND media.xms_document_keys_safe(document)
    AND media.xms_json_uint_between(document -> 'schema_version',1,1)
    AND media.valid_uuid_token(document ->> 'deployment_id')
    AND media.valid_uuid_token(document ->> 'tenant_id')
    AND media.valid_uuid_token(document ->> 'session_id')
    AND media.xms_valid_opaque_text(document ->> 'leg_id')
    AND media.xms_valid_opaque_text(document ->> 'leg_authority_event_id')
    AND media.xms_valid_sha256_text(
      document ->> 'leg_authority_request_hash'
    )
    AND media.xms_json_uint_between(
      document -> 'source_binding_version',1,9223372036854775807
    )
    AND document ->> 'site_id' ~ '^[a-z][a-z0-9-]{2,62}$'
    AND media.xms_json_uint_between(
      document -> 'deployment_epoch',1,9223372036854775807
    )
    AND media.xms_valid_opaque_text(document ->> 'node_token')
    AND media.xms_valid_opaque_text(document ->> 'observation_id')
    AND media.xms_valid_sha256_text(document ->> 'request_hash')
    AND media.xms_json_uint_between(
      document -> 'generation',1,9223372036854775807
    )
    AND media.xms_json_uint_between(document -> 'leg_version',1,2)
    AND document ->> 'ssrc_token' ~ '^[0-9a-f]{64}$'
    AND document ->> 'ssrc_token' <> pg_catalog.repeat('0',64)
    AND media.xms_json_uint_between(
      document -> 'ssrc_key_version',1,2147483647
    )
    AND media.xms_json_uint_between(
      document -> 'sequence',1,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'window_started_at_nanos',1,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'window_ended_at_nanos',1,9223372036854775807
    )
    AND (document ->> 'window_ended_at_nanos')::bigint
      > (document ->> 'window_started_at_nanos')::bigint
    AND media.xms_timestamp_nanos(document ->> 'window_started_at')
      = (document ->> 'window_started_at_nanos')::bigint
    AND media.xms_timestamp_nanos(document ->> 'window_ended_at')
      = (document ->> 'window_ended_at_nanos')::bigint
    AND media.xms_json_uint_between(
      document -> 'packets_sent',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'packets_received',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'packets_lost',0,9223372036854775807
    )
    AND (document ->> 'packets_lost')::numeric
      <= (document ->> 'packets_sent')::numeric
    AND media.xms_json_uint_between(
      document -> 'bytes_sent',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'bytes_received',0,9223372036854775807
    )
    AND media.xms_json_uint_between(
      document -> 'packet_loss_basis_points',0,10000
    )
    AND media.xms_json_uint_between(
      document -> 'jitter_milliseconds',0,60000
    )
    AND media.xms_json_uint_between(
      document -> 'round_trip_milliseconds',0,60000
    )
    AND media.xms_json_uint_between(
      document -> 'bitrate_bits_per_second',0,1000000000000
    )
    AND document ->> 'source_kind' IN (
      'authenticated_rtcp','authenticated_provider_leg_quality'
    )
    AND (
      (document ->> 'source_kind' = 'authenticated_rtcp'
       AND pg_catalog.jsonb_typeof(
         document -> 'source_rtcp_observation_id'
       ) = 'string'
       AND media.xms_valid_opaque_text(
         document ->> 'source_rtcp_observation_id'
       ))
      OR
      (document ->> 'source_kind' = 'authenticated_provider_leg_quality'
       AND document -> 'source_rtcp_observation_id' = 'null'::jsonb)
    )
    AND media.xms_valid_sha256_text(
      document ->> 'authority_evidence_sha256'
    ),false
  );
END
$function$;

CREATE FUNCTION media.verify_session_leg_telemetry_fence_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text,
  document jsonb
) RETURNS media.session_legs
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = ''
AS $function$
DECLARE
  leg media.session_legs%ROWTYPE;
  binding media.xms_session_bindings%ROWTYPE;
  lifecycle media.session_lifecycle%ROWTYPE;
BEGIN
  SELECT candidate.*
    INTO leg
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session leg not found';
  END IF;

  SELECT candidate.*
    INTO STRICT binding
    FROM media.xms_session_bindings AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
   FOR SHARE;
  SELECT candidate.*
    INTO STRICT lifecycle
    FROM media.session_lifecycle AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;

  IF media.session_leg_document_v1(leg) IS DISTINCT FROM
       media.expected_session_leg_v1(
         p_deployment_id,p_tenant_id,p_session_id,p_leg_id
       )
     OR leg.state <> 'active'
     OR lifecycle.confirmed_state <> 'active'
     OR binding.binding_document #>> '{session,state}'
          IS DISTINCT FROM 'active'
     OR (document ->> 'window_started_at_nanos')::bigint
          < binding.lifecycle_watermark_nanos
     OR leg.provider_id IS DISTINCT FROM binding.provider_id
     OR leg.profile_id IS DISTINCT FROM binding.profile_id
     OR leg.provider_id IS DISTINCT FROM lifecycle.provider_id
     OR leg.profile_id IS DISTINCT FROM lifecycle.profile_id
     OR binding.version < leg.source_binding_version
     OR leg.site_id IS DISTINCT FROM
          binding.binding_document #>> '{session,site_id}'
     OR leg.deployment_epoch IS DISTINCT FROM
          (binding.binding_document #>> '{session,deployment_epoch}')::bigint
     OR leg.node_token IS DISTINCT FROM
          binding.binding_document #>> '{session,node_token}'
     OR leg.site_id IS DISTINCT FROM lifecycle.site_id
     OR leg.deployment_epoch IS DISTINCT FROM lifecycle.deployment_epoch
     OR leg.node_token IS DISTINCT FROM lifecycle.node_token
     OR leg.source_lifecycle_event_id IS DISTINCT FROM
          lifecycle.last_source_event_id
     OR leg.source_lifecycle_applied_version IS DISTINCT FROM
          lifecycle.last_source_applied_version
     OR leg.source_lifecycle_watermark_nanos IS DISTINCT FROM
          lifecycle.lifecycle_watermark_nanos
     OR media.session_lifecycle_document_v1(lifecycle) IS DISTINCT FROM
          media.expected_session_lifecycle_v1(
            p_deployment_id,p_tenant_id,p_session_id
          )
     OR (document ->> 'window_started_at_nanos')::bigint
          < lifecycle.lifecycle_watermark_nanos
     OR document ->> 'deployment_id' IS DISTINCT FROM p_deployment_id::text
     OR document ->> 'tenant_id' IS DISTINCT FROM p_tenant_id::text
     OR document ->> 'session_id' IS DISTINCT FROM p_session_id::text
     OR document ->> 'leg_id' IS DISTINCT FROM p_leg_id
     OR document ->> 'leg_authority_event_id'
          IS DISTINCT FROM leg.last_authority_event_id
     OR document ->> 'leg_authority_request_hash'
          IS DISTINCT FROM leg.last_authority_request_hash
     OR (document ->> 'source_binding_version')::bigint
          IS DISTINCT FROM leg.source_binding_version
     OR document ->> 'site_id'
          IS DISTINCT FROM binding.binding_document #>> '{session,site_id}'
     OR (document ->> 'deployment_epoch')::bigint IS DISTINCT FROM
          (binding.binding_document #>> '{session,deployment_epoch}')::bigint
     OR document ->> 'node_token'
          IS DISTINCT FROM binding.binding_document #>> '{session,node_token}'
     OR lifecycle.site_id IS DISTINCT FROM document ->> 'site_id'
     OR lifecycle.deployment_epoch IS DISTINCT FROM
          (document ->> 'deployment_epoch')::bigint
     OR lifecycle.node_token IS DISTINCT FROM document ->> 'node_token'
     OR (document ->> 'generation')::bigint IS DISTINCT FROM leg.generation
     OR (document ->> 'leg_version')::bigint IS DISTINCT FROM leg.leg_version
     OR document ->> 'ssrc_token' IS DISTINCT FROM leg.ssrc_token
     OR (document ->> 'ssrc_key_version')::integer
          IS DISTINCT FROM leg.ssrc_key_version
     OR document ->> 'authority_evidence_sha256'
          IS DISTINCT FROM leg.authority_evidence_sha256
     OR (document ->> 'window_started_at_nanos')::bigint
          < media.xms_timestamp_nanos(leg.started_at) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'media leg telemetry fence conflict';
  END IF;

  RETURN leg;
END
$function$;


CREATE FUNCTION media.expected_session_leg_quality_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  latest media.session_leg_quality_observations%ROWTYPE;
  first_received timestamptz;
  last_received timestamptz;
  total bigint;
BEGIN
  SELECT observation.*
    INTO latest
    FROM media.session_leg_quality_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id
     AND observation.leg_id = p_leg_id
   ORDER BY observation.sequence DESC,observation.observation_id DESC
   LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;

  SELECT pg_catalog.min(observation.received_at),
         pg_catalog.max(observation.received_at),pg_catalog.count(*)
    INTO first_received,last_received,total
    FROM media.session_leg_quality_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id
     AND observation.leg_id = p_leg_id;

  RETURN pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',latest.deployment_id,
    'tenant_id',latest.tenant_id,'session_id',latest.session_id,
    'leg_id',latest.leg_id,'last_observation_id',latest.observation_id,
    'last_request_hash',latest.request_hash,
    'last_leg_authority_event_id',latest.leg_authority_event_id,
    'last_leg_authority_request_hash',latest.leg_authority_request_hash,
    'source_binding_version',latest.source_binding_version,
    'observed_site_id',latest.site_id,
    'observed_deployment_epoch',latest.deployment_epoch,
    'node_token',latest.node_token,'generation',latest.generation,
    'leg_version',latest.leg_version,'ssrc_token',latest.ssrc_token,
    'ssrc_key_version',latest.ssrc_key_version,
    'last_sequence',latest.sequence,
    'quality_watermark_nanos',latest.window_ended_at_nanos,
    'observed_at',latest.window_ended_at,
    'packets_sent',latest.packets_sent,
    'packets_received',latest.packets_received,
    'packets_lost',latest.packets_lost,
    'bytes_sent',latest.bytes_sent,'bytes_received',latest.bytes_received,
    'packet_loss_basis_points',latest.packet_loss_basis_points,
    'jitter_milliseconds',latest.jitter_milliseconds,
    'round_trip_milliseconds',latest.round_trip_milliseconds,
    'bitrate_bits_per_second',latest.bitrate_bits_per_second,
    'source_kind',latest.source_kind,
    'source_rtcp_observation_id',
      pg_catalog.to_jsonb(latest.source_rtcp_observation_id),
    'authority_evidence_sha256',latest.authority_evidence_sha256,
    'observation_count',total,'created_at',first_received,
    'updated_at',last_received
  );
END
$function$;

CREATE FUNCTION media.expected_session_leg_rtcp_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  latest media.session_leg_rtcp_observations%ROWTYPE;
  first_received timestamptz;
  last_received timestamptz;
  total bigint;
BEGIN
  SELECT observation.*
    INTO latest
    FROM media.session_leg_rtcp_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id
     AND observation.leg_id = p_leg_id
   ORDER BY observation.sequence DESC,observation.observation_id DESC
   LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;

  SELECT pg_catalog.min(observation.received_at),
         pg_catalog.max(observation.received_at),pg_catalog.count(*)
    INTO first_received,last_received,total
    FROM media.session_leg_rtcp_observations AS observation
   WHERE observation.deployment_id = p_deployment_id
     AND observation.tenant_id = p_tenant_id
     AND observation.session_id = p_session_id
     AND observation.leg_id = p_leg_id;

  RETURN pg_catalog.jsonb_build_object(
    'schema_version',1,'deployment_id',latest.deployment_id,
    'tenant_id',latest.tenant_id,'session_id',latest.session_id,
    'leg_id',latest.leg_id,'last_observation_id',latest.observation_id,
    'last_request_hash',latest.request_hash,
    'last_leg_authority_event_id',latest.leg_authority_event_id,
    'last_leg_authority_request_hash',latest.leg_authority_request_hash,
    'source_binding_version',latest.source_binding_version,
    'observed_site_id',latest.site_id,
    'observed_deployment_epoch',latest.deployment_epoch,
    'node_token',latest.node_token,'generation',latest.generation,
    'leg_version',latest.leg_version,'ssrc_token',latest.ssrc_token,
    'ssrc_key_version',latest.ssrc_key_version,
    'last_sequence',latest.sequence,
    'rtcp_watermark_nanos',latest.window_ended_at_nanos,
    'observed_at',latest.window_ended_at,
    'packets_sent',latest.packets_sent,
    'packets_received',latest.packets_received,
    'packets_lost',latest.packets_lost,
    'bytes_sent',latest.bytes_sent,'bytes_received',latest.bytes_received,
    'fraction_lost_256',latest.fraction_lost_256,
    'cumulative_packets_lost',latest.cumulative_packets_lost,
    'highest_extended_sequence',latest.highest_extended_sequence,
    'interarrival_jitter_timestamp_units',
      latest.interarrival_jitter_timestamp_units,
    'round_trip_milliseconds',latest.round_trip_milliseconds,
    'authority_evidence_sha256',latest.authority_evidence_sha256,
    'observation_count',total,'created_at',first_received,
    'updated_at',last_received
  );
END
$function$;

CREATE FUNCTION media.apply_session_leg_quality_document_v1(
  p_deployment_id uuid,
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text,
  p_observation_id text,
  p_request_hash text,
  p_quality_document jsonb,
  p_received_at timestamptz,
  p_required_source_kind text
) RETURNS TABLE(decision text,quality_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  leg media.session_legs%ROWTYPE;
  observation media.session_leg_quality_observations%ROWTYPE;
  projection media.session_leg_quality%ROWTYPE;
  had_projection boolean;
BEGIN
  IF media.valid_session_leg_quality_document_v1(p_quality_document)
       IS NOT TRUE
     OR p_required_source_kind NOT IN (
       'authenticated_rtcp','authenticated_provider_leg_quality'
     )
     OR p_quality_document ->> 'source_kind'
          IS DISTINCT FROM p_required_source_kind
     OR p_quality_document ->> 'deployment_id'
          IS DISTINCT FROM p_deployment_id::text
     OR p_quality_document ->> 'tenant_id'
          IS DISTINCT FROM p_tenant_id::text
     OR p_quality_document ->> 'session_id'
          IS DISTINCT FROM p_session_id::text
     OR p_quality_document ->> 'leg_id' IS DISTINCT FROM p_leg_id
     OR p_quality_document ->> 'observation_id'
          IS DISTINCT FROM p_observation_id
     OR p_quality_document ->> 'request_hash' IS DISTINCT FROM p_request_hash
     OR p_received_at IS NULL THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg quality input';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    p_deployment_id::text || ':' || p_tenant_id::text
      || ':media-leg:' || p_session_id::text || ':' || p_leg_id,
    491889588020680001::bigint
  ));

  SELECT candidate.*
    INTO observation
    FROM media.session_leg_quality_observations AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
     AND candidate.observation_id = p_observation_id
   FOR UPDATE;

  IF FOUND THEN
    IF observation.request_hash IS DISTINCT FROM p_request_hash
       OR observation.received_at IS DISTINCT FROM p_received_at
       OR media.session_leg_quality_observation_document_v1(observation)
            - 'received_at' IS DISTINCT FROM p_quality_document THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg quality exact replay conflict';
    END IF;
    SELECT candidate.*
      INTO STRICT projection
      FROM media.session_leg_quality AS candidate
     WHERE candidate.deployment_id = p_deployment_id
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
       AND candidate.leg_id = p_leg_id;
    IF media.session_leg_quality_document_v1(projection) IS DISTINCT FROM
       media.expected_session_leg_quality_v1(
         p_deployment_id,p_tenant_id,p_session_id,p_leg_id
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg quality replay aggregate conflict';
    END IF;
    RETURN QUERY
      SELECT 'replay'::text,media.session_leg_quality_document_v1(projection);
    RETURN;
  END IF;

  -- New quality writes share the 065 tenant binding lock so a failover cannot
  -- commit between current-fence verification and this transaction's commit.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    p_deployment_id::text || ':' || p_tenant_id::text
      || ':xms-binding:' || p_session_id::text,
    491889588020650004::bigint
  ));

  IF media.xms_valid_write_time(p_received_at) IS NOT TRUE
     OR media.xms_nanos_in_write_window(
          (p_quality_document ->> 'window_ended_at_nanos')::bigint
        ) IS NOT TRUE
     OR p_received_at < (
          p_quality_document ->> 'window_ended_at'
        )::timestamptz THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg quality input';
  END IF;

  leg := media.verify_session_leg_telemetry_fence_v1(
    p_deployment_id,p_tenant_id,p_session_id,p_leg_id,p_quality_document
  );

  SELECT candidate.*
    INTO projection
    FROM media.session_leg_quality AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
   FOR UPDATE;
  had_projection := FOUND;

  IF had_projection AND (
       media.session_leg_quality_document_v1(projection) IS DISTINCT FROM
         media.expected_session_leg_quality_v1(
           p_deployment_id,p_tenant_id,p_session_id,p_leg_id
         )
       OR (p_quality_document ->> 'sequence')::bigint
            <= projection.last_sequence
       OR (p_quality_document ->> 'window_ended_at_nanos')::bigint
            <= projection.quality_watermark_nanos
     ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg quality monotonicity conflict';
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','on',true);

  INSERT INTO media.session_leg_quality_observations (
    deployment_id,tenant_id,session_id,leg_id,observation_id,request_hash,
    leg_authority_event_id,leg_authority_request_hash,source_binding_version,
    site_id,deployment_epoch,node_token,generation,leg_version,ssrc_token,
    ssrc_key_version,sequence,window_started_at_nanos,window_started_at,
    window_ended_at_nanos,window_ended_at,packets_sent,packets_received,
    packets_lost,bytes_sent,bytes_received,packet_loss_basis_points,
    jitter_milliseconds,round_trip_milliseconds,bitrate_bits_per_second,
    source_kind,source_rtcp_observation_id,authority_evidence_sha256,
    received_at
  ) VALUES (
    p_deployment_id,p_tenant_id,p_session_id,p_leg_id,p_observation_id,
    p_request_hash,p_quality_document ->> 'leg_authority_event_id',
    p_quality_document ->> 'leg_authority_request_hash',
    (p_quality_document ->> 'source_binding_version')::bigint,
    p_quality_document ->> 'site_id',
    (p_quality_document ->> 'deployment_epoch')::bigint,
    p_quality_document ->> 'node_token',
    (p_quality_document ->> 'generation')::bigint,
    (p_quality_document ->> 'leg_version')::bigint,
    p_quality_document ->> 'ssrc_token',
    (p_quality_document ->> 'ssrc_key_version')::integer,
    (p_quality_document ->> 'sequence')::bigint,
    (p_quality_document ->> 'window_started_at_nanos')::bigint,
    p_quality_document ->> 'window_started_at',
    (p_quality_document ->> 'window_ended_at_nanos')::bigint,
    p_quality_document ->> 'window_ended_at',
    (p_quality_document ->> 'packets_sent')::bigint,
    (p_quality_document ->> 'packets_received')::bigint,
    (p_quality_document ->> 'packets_lost')::bigint,
    (p_quality_document ->> 'bytes_sent')::bigint,
    (p_quality_document ->> 'bytes_received')::bigint,
    (p_quality_document ->> 'packet_loss_basis_points')::integer,
    (p_quality_document ->> 'jitter_milliseconds')::integer,
    (p_quality_document ->> 'round_trip_milliseconds')::integer,
    (p_quality_document ->> 'bitrate_bits_per_second')::bigint,
    p_required_source_kind,
    NULLIF(p_quality_document ->> 'source_rtcp_observation_id',''),
    p_quality_document ->> 'authority_evidence_sha256',p_received_at
  );

  IF had_projection THEN
    UPDATE media.session_leg_quality
       SET last_observation_id = p_observation_id,
           last_request_hash = p_request_hash,
           last_leg_authority_event_id =
             p_quality_document ->> 'leg_authority_event_id',
           last_leg_authority_request_hash =
             p_quality_document ->> 'leg_authority_request_hash',
           source_binding_version =
             (p_quality_document ->> 'source_binding_version')::bigint,
           site_id = p_quality_document ->> 'site_id',
           deployment_epoch =
             (p_quality_document ->> 'deployment_epoch')::bigint,
           node_token = p_quality_document ->> 'node_token',
           generation = (p_quality_document ->> 'generation')::bigint,
           leg_version = (p_quality_document ->> 'leg_version')::bigint,
           ssrc_token = p_quality_document ->> 'ssrc_token',
           ssrc_key_version =
             (p_quality_document ->> 'ssrc_key_version')::integer,
           last_sequence = (p_quality_document ->> 'sequence')::bigint,
           quality_watermark_nanos =
             (p_quality_document ->> 'window_ended_at_nanos')::bigint,
           observed_at = p_quality_document ->> 'window_ended_at',
           packets_sent = (p_quality_document ->> 'packets_sent')::bigint,
           packets_received =
             (p_quality_document ->> 'packets_received')::bigint,
           packets_lost = (p_quality_document ->> 'packets_lost')::bigint,
           bytes_sent = (p_quality_document ->> 'bytes_sent')::bigint,
           bytes_received =
             (p_quality_document ->> 'bytes_received')::bigint,
           packet_loss_basis_points =
             (p_quality_document ->> 'packet_loss_basis_points')::integer,
           jitter_milliseconds =
             (p_quality_document ->> 'jitter_milliseconds')::integer,
           round_trip_milliseconds =
             (p_quality_document ->> 'round_trip_milliseconds')::integer,
           bitrate_bits_per_second =
             (p_quality_document ->> 'bitrate_bits_per_second')::bigint,
           source_kind = p_required_source_kind,
           source_rtcp_observation_id =
             NULLIF(p_quality_document ->> 'source_rtcp_observation_id',''),
           authority_evidence_sha256 =
             p_quality_document ->> 'authority_evidence_sha256',
           observation_count = projection.observation_count + 1,
           created_at = LEAST(projection.created_at,p_received_at),
           updated_at = GREATEST(projection.updated_at,p_received_at)
     WHERE deployment_id = p_deployment_id AND tenant_id = p_tenant_id
       AND session_id = p_session_id AND leg_id = p_leg_id;
  ELSE
    INSERT INTO media.session_leg_quality (
      deployment_id,tenant_id,session_id,leg_id,last_observation_id,
      last_request_hash,last_leg_authority_event_id,
      last_leg_authority_request_hash,source_binding_version,site_id,
      deployment_epoch,node_token,generation,leg_version,ssrc_token,
      ssrc_key_version,last_sequence,quality_watermark_nanos,observed_at,
      packets_sent,packets_received,packets_lost,bytes_sent,bytes_received,
      packet_loss_basis_points,jitter_milliseconds,round_trip_milliseconds,
      bitrate_bits_per_second,source_kind,source_rtcp_observation_id,
      authority_evidence_sha256,observation_count,created_at,updated_at
    ) VALUES (
      p_deployment_id,p_tenant_id,p_session_id,p_leg_id,p_observation_id,
      p_request_hash,p_quality_document ->> 'leg_authority_event_id',
      p_quality_document ->> 'leg_authority_request_hash',
      (p_quality_document ->> 'source_binding_version')::bigint,
      p_quality_document ->> 'site_id',
      (p_quality_document ->> 'deployment_epoch')::bigint,
      p_quality_document ->> 'node_token',
      (p_quality_document ->> 'generation')::bigint,
      (p_quality_document ->> 'leg_version')::bigint,
      p_quality_document ->> 'ssrc_token',
      (p_quality_document ->> 'ssrc_key_version')::integer,
      (p_quality_document ->> 'sequence')::bigint,
      (p_quality_document ->> 'window_ended_at_nanos')::bigint,
      p_quality_document ->> 'window_ended_at',
      (p_quality_document ->> 'packets_sent')::bigint,
      (p_quality_document ->> 'packets_received')::bigint,
      (p_quality_document ->> 'packets_lost')::bigint,
      (p_quality_document ->> 'bytes_sent')::bigint,
      (p_quality_document ->> 'bytes_received')::bigint,
      (p_quality_document ->> 'packet_loss_basis_points')::integer,
      (p_quality_document ->> 'jitter_milliseconds')::integer,
      (p_quality_document ->> 'round_trip_milliseconds')::integer,
      (p_quality_document ->> 'bitrate_bits_per_second')::bigint,
      p_required_source_kind,
      NULLIF(p_quality_document ->> 'source_rtcp_observation_id',''),
      p_quality_document ->> 'authority_evidence_sha256',
      1,p_received_at,p_received_at
    );
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','',true);

  SELECT candidate.*
    INTO STRICT observation
    FROM media.session_leg_quality_observations AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
     AND candidate.observation_id = p_observation_id;
  SELECT candidate.*
    INTO STRICT projection
    FROM media.session_leg_quality AS candidate
   WHERE candidate.deployment_id = p_deployment_id
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;

  IF media.session_leg_quality_observation_document_v1(observation)
       - 'received_at' IS DISTINCT FROM p_quality_document
     OR observation.received_at IS DISTINCT FROM p_received_at
     OR media.session_leg_quality_document_v1(projection) IS DISTINCT FROM
       media.expected_session_leg_quality_v1(
         p_deployment_id,p_tenant_id,p_session_id,p_leg_id
       ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg quality projection postcondition conflict';
  END IF;

  RETURN QUERY
    SELECT 'applied'::text,media.session_leg_quality_document_v1(projection);
END
$function$;

CREATE FUNCTION media.apply_session_leg_quality_observation_v1(
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text,
  p_observation_id text,
  p_request_hash text,
  p_quality_document jsonb,
  p_received_at timestamptz
) RETURNS TABLE(decision text,quality_document jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  context_tenant uuid := private.current_tenant_id();
  result record;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid media leg quality context';
  END IF;
  IF p_session_id IS NULL OR p_leg_id IS NULL OR p_observation_id IS NULL
     OR p_request_hash IS NULL
     OR media.xms_valid_opaque_text(p_leg_id) IS NOT TRUE
     OR media.xms_valid_opaque_text(p_observation_id) IS NOT TRUE
     OR media.xms_valid_sha256_text(p_request_hash) IS NOT TRUE THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg quality input';
  END IF;

  SELECT applied.*
    INTO STRICT result
    FROM media.apply_session_leg_quality_document_v1(
      context_deployment,p_tenant_id,p_session_id,p_leg_id,
      p_observation_id,p_request_hash,p_quality_document,p_received_at,
      'authenticated_provider_leg_quality'
    ) AS applied;

  RETURN QUERY SELECT result.decision,result.quality_document;
END
$function$;


CREATE FUNCTION media.apply_session_leg_rtcp_observation_v1(
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text,
  p_observation_id text,
  p_request_hash text,
  p_rtcp_document jsonb,
  p_quality_document jsonb,
  p_received_at timestamptz
) RETURNS TABLE(
  decision text,
  rtcp_document jsonb,
  quality_document jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  context_tenant uuid := private.current_tenant_id();
  observation media.session_leg_rtcp_observations%ROWTYPE;
  projection media.session_leg_rtcp%ROWTYPE;
  quality_result record;
  had_projection boolean;
  shared_key text;
  expected_loss numeric;
  expected_jitter numeric;
  expected_bitrate numeric;
  window_nanos numeric;
BEGIN
  IF context_deployment IS NULL OR context_tenant IS NULL
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR context_tenant IS DISTINCT FROM p_tenant_id
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid media leg RTCP context';
  END IF;

  IF p_session_id IS NULL OR p_leg_id IS NULL OR p_observation_id IS NULL
     OR p_request_hash IS NULL
     OR media.xms_valid_opaque_text(p_leg_id) IS NOT TRUE
     OR media.xms_valid_opaque_text(p_observation_id) IS NOT TRUE
     OR media.xms_valid_sha256_text(p_request_hash) IS NOT TRUE
     OR media.valid_session_leg_rtcp_document_v1(p_rtcp_document)
          IS NOT TRUE
     OR media.valid_session_leg_quality_document_v1(p_quality_document)
          IS NOT TRUE
     OR p_rtcp_document ->> 'deployment_id'
          IS DISTINCT FROM context_deployment::text
     OR p_rtcp_document ->> 'tenant_id'
          IS DISTINCT FROM p_tenant_id::text
     OR p_rtcp_document ->> 'session_id'
          IS DISTINCT FROM p_session_id::text
     OR p_rtcp_document ->> 'leg_id' IS DISTINCT FROM p_leg_id
     OR p_rtcp_document ->> 'observation_id'
          IS DISTINCT FROM p_observation_id
     OR p_rtcp_document ->> 'request_hash' IS DISTINCT FROM p_request_hash
     OR p_quality_document ->> 'source_kind'
          IS DISTINCT FROM 'authenticated_rtcp'
     OR p_quality_document ->> 'source_rtcp_observation_id'
          IS DISTINCT FROM p_observation_id
     OR p_received_at IS NULL THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg RTCP input';
  END IF;

  FOREACH shared_key IN ARRAY ARRAY[
    'deployment_id','tenant_id','session_id','leg_id',
    'leg_authority_event_id','leg_authority_request_hash',
    'source_binding_version','site_id','deployment_epoch','node_token',
    'observation_id','request_hash','generation','leg_version',
    'ssrc_token','ssrc_key_version','sequence',
    'window_started_at_nanos','window_started_at',
    'window_ended_at_nanos','window_ended_at',
    'packets_sent','packets_received','packets_lost',
    'bytes_sent','bytes_received','round_trip_milliseconds',
    'authority_evidence_sha256'
  ]::text[]
  LOOP
    IF p_rtcp_document -> shared_key
         IS DISTINCT FROM p_quality_document -> shared_key THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg RTCP quality correlation conflict';
    END IF;
  END LOOP;

  expected_loss := CASE
    WHEN (p_rtcp_document ->> 'packets_sent')::numeric = 0 THEN 0
    ELSE pg_catalog.floor(
      (p_rtcp_document ->> 'packets_lost')::numeric * 10000
      / (p_rtcp_document ->> 'packets_sent')::numeric
    )
  END;
  SELECT leg.rtp_clock_rate_hz
    INTO STRICT expected_jitter
    FROM media.session_legs AS leg
   WHERE leg.deployment_id = context_deployment
     AND leg.tenant_id = p_tenant_id
     AND leg.session_id = p_session_id
     AND leg.leg_id = p_leg_id;
  expected_jitter := pg_catalog.floor(
    (p_rtcp_document ->> 'interarrival_jitter_timestamp_units')::numeric
      * 1000 / expected_jitter
  );
  window_nanos :=
    (p_rtcp_document ->> 'window_ended_at_nanos')::numeric
    - (p_rtcp_document ->> 'window_started_at_nanos')::numeric;
  expected_bitrate := pg_catalog.floor(
    (p_rtcp_document ->> 'bytes_received')::numeric
      * 8 * 1000000000 / window_nanos
  );

  IF (p_quality_document ->> 'packet_loss_basis_points')::numeric
       IS DISTINCT FROM expected_loss
     OR (p_quality_document ->> 'jitter_milliseconds')::numeric
       IS DISTINCT FROM expected_jitter
     OR (p_quality_document ->> 'bitrate_bits_per_second')::numeric
       IS DISTINCT FROM expected_bitrate THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg RTCP derived quality conflict';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text
      || ':media-leg:' || p_session_id::text || ':' || p_leg_id,
    491889588020680001::bigint
  ));
  SELECT candidate.*
    INTO observation
    FROM media.session_leg_rtcp_observations AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
     AND candidate.observation_id = p_observation_id
   FOR UPDATE;

  IF FOUND THEN
    IF observation.request_hash IS DISTINCT FROM p_request_hash
       OR observation.received_at IS DISTINCT FROM p_received_at
       OR media.session_leg_rtcp_observation_document_v1(observation)
            - 'received_at' IS DISTINCT FROM p_rtcp_document THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514', MESSAGE = 'media leg RTCP exact replay conflict';
    END IF;
    SELECT candidate.*
      INTO STRICT projection
      FROM media.session_leg_rtcp AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
       AND candidate.leg_id = p_leg_id;
    IF media.session_leg_rtcp_document_v1(projection) IS DISTINCT FROM
       media.expected_session_leg_rtcp_v1(
         context_deployment,p_tenant_id,p_session_id,p_leg_id
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg RTCP replay aggregate conflict';
    END IF;

    SELECT applied.*
      INTO STRICT quality_result
      FROM media.apply_session_leg_quality_document_v1(
        context_deployment,p_tenant_id,p_session_id,p_leg_id,
        p_observation_id,p_request_hash,p_quality_document,p_received_at,
        'authenticated_rtcp'
      ) AS applied;
    IF quality_result.decision IS DISTINCT FROM 'replay' THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'media leg RTCP quality replay parity conflict';
    END IF;

    RETURN QUERY SELECT
      'replay'::text,media.session_leg_rtcp_document_v1(projection),
      quality_result.quality_document;
    RETURN;
  END IF;

  -- New RTCP writes share the 065 tenant binding lock; the nested quality
  -- write re-enters the same transaction lock after the RTCP row is written.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    context_deployment::text || ':' || p_tenant_id::text
      || ':xms-binding:' || p_session_id::text,
    491889588020650004::bigint
  ));

  IF media.xms_valid_write_time(p_received_at) IS NOT TRUE
     OR media.xms_nanos_in_write_window(
          (p_rtcp_document ->> 'window_ended_at_nanos')::bigint
        ) IS NOT TRUE
     OR p_received_at < (
          p_rtcp_document ->> 'window_ended_at'
        )::timestamptz THEN
    RAISE EXCEPTION USING
      ERRCODE = '22023', MESSAGE = 'invalid media leg RTCP input';
  END IF;

  PERFORM media.verify_session_leg_telemetry_fence_v1(
    context_deployment,p_tenant_id,p_session_id,p_leg_id,p_rtcp_document
  );

  SELECT candidate.*
    INTO projection
    FROM media.session_leg_rtcp AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
   FOR UPDATE;
  had_projection := FOUND;

  IF had_projection AND (
       media.session_leg_rtcp_document_v1(projection) IS DISTINCT FROM
         media.expected_session_leg_rtcp_v1(
           context_deployment,p_tenant_id,p_session_id,p_leg_id
         )
       OR (p_rtcp_document ->> 'sequence')::bigint
            <= projection.last_sequence
       OR (p_rtcp_document ->> 'window_ended_at_nanos')::bigint
            <= projection.rtcp_watermark_nanos
     ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'media leg RTCP monotonicity conflict';
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','on',true);

  INSERT INTO media.session_leg_rtcp_observations (
    deployment_id,tenant_id,session_id,leg_id,observation_id,request_hash,
    leg_authority_event_id,leg_authority_request_hash,source_binding_version,
    site_id,deployment_epoch,node_token,generation,leg_version,ssrc_token,
    ssrc_key_version,sequence,window_started_at_nanos,window_started_at,
    window_ended_at_nanos,window_ended_at,packets_sent,packets_received,
    packets_lost,bytes_sent,bytes_received,fraction_lost_256,
    cumulative_packets_lost,highest_extended_sequence,
    interarrival_jitter_timestamp_units,round_trip_milliseconds,
    authority_evidence_sha256,received_at
  ) VALUES (
    context_deployment,p_tenant_id,p_session_id,p_leg_id,p_observation_id,
    p_request_hash,p_rtcp_document ->> 'leg_authority_event_id',
    p_rtcp_document ->> 'leg_authority_request_hash',
    (p_rtcp_document ->> 'source_binding_version')::bigint,
    p_rtcp_document ->> 'site_id',
    (p_rtcp_document ->> 'deployment_epoch')::bigint,
    p_rtcp_document ->> 'node_token',
    (p_rtcp_document ->> 'generation')::bigint,
    (p_rtcp_document ->> 'leg_version')::bigint,
    p_rtcp_document ->> 'ssrc_token',
    (p_rtcp_document ->> 'ssrc_key_version')::integer,
    (p_rtcp_document ->> 'sequence')::bigint,
    (p_rtcp_document ->> 'window_started_at_nanos')::bigint,
    p_rtcp_document ->> 'window_started_at',
    (p_rtcp_document ->> 'window_ended_at_nanos')::bigint,
    p_rtcp_document ->> 'window_ended_at',
    (p_rtcp_document ->> 'packets_sent')::bigint,
    (p_rtcp_document ->> 'packets_received')::bigint,
    (p_rtcp_document ->> 'packets_lost')::bigint,
    (p_rtcp_document ->> 'bytes_sent')::bigint,
    (p_rtcp_document ->> 'bytes_received')::bigint,
    (p_rtcp_document ->> 'fraction_lost_256')::integer,
    (p_rtcp_document ->> 'cumulative_packets_lost')::bigint,
    (p_rtcp_document ->> 'highest_extended_sequence')::bigint,
    (p_rtcp_document ->> 'interarrival_jitter_timestamp_units')::bigint,
    (p_rtcp_document ->> 'round_trip_milliseconds')::integer,
    p_rtcp_document ->> 'authority_evidence_sha256',p_received_at
  );

  IF had_projection THEN
    UPDATE media.session_leg_rtcp
       SET last_observation_id = p_observation_id,
           last_request_hash = p_request_hash,
           last_leg_authority_event_id =
             p_rtcp_document ->> 'leg_authority_event_id',
           last_leg_authority_request_hash =
             p_rtcp_document ->> 'leg_authority_request_hash',
           source_binding_version =
             (p_rtcp_document ->> 'source_binding_version')::bigint,
           site_id = p_rtcp_document ->> 'site_id',
           deployment_epoch =
             (p_rtcp_document ->> 'deployment_epoch')::bigint,
           node_token = p_rtcp_document ->> 'node_token',
           generation = (p_rtcp_document ->> 'generation')::bigint,
           leg_version = (p_rtcp_document ->> 'leg_version')::bigint,
           ssrc_token = p_rtcp_document ->> 'ssrc_token',
           ssrc_key_version =
             (p_rtcp_document ->> 'ssrc_key_version')::integer,
           last_sequence = (p_rtcp_document ->> 'sequence')::bigint,
           rtcp_watermark_nanos =
             (p_rtcp_document ->> 'window_ended_at_nanos')::bigint,
           observed_at = p_rtcp_document ->> 'window_ended_at',
           packets_sent = (p_rtcp_document ->> 'packets_sent')::bigint,
           packets_received =
             (p_rtcp_document ->> 'packets_received')::bigint,
           packets_lost = (p_rtcp_document ->> 'packets_lost')::bigint,
           bytes_sent = (p_rtcp_document ->> 'bytes_sent')::bigint,
           bytes_received = (p_rtcp_document ->> 'bytes_received')::bigint,
           fraction_lost_256 =
             (p_rtcp_document ->> 'fraction_lost_256')::integer,
           cumulative_packets_lost =
             (p_rtcp_document ->> 'cumulative_packets_lost')::bigint,
           highest_extended_sequence =
             (p_rtcp_document ->> 'highest_extended_sequence')::bigint,
           interarrival_jitter_timestamp_units =
             (p_rtcp_document
               ->> 'interarrival_jitter_timestamp_units')::bigint,
           round_trip_milliseconds =
             (p_rtcp_document ->> 'round_trip_milliseconds')::integer,
           authority_evidence_sha256 =
             p_rtcp_document ->> 'authority_evidence_sha256',
           observation_count = projection.observation_count + 1,
           created_at = LEAST(projection.created_at,p_received_at),
           updated_at = GREATEST(projection.updated_at,p_received_at)
     WHERE deployment_id = context_deployment AND tenant_id = p_tenant_id
       AND session_id = p_session_id AND leg_id = p_leg_id;
  ELSE
    INSERT INTO media.session_leg_rtcp (
      deployment_id,tenant_id,session_id,leg_id,last_observation_id,
      last_request_hash,last_leg_authority_event_id,
      last_leg_authority_request_hash,source_binding_version,site_id,
      deployment_epoch,node_token,generation,leg_version,ssrc_token,
      ssrc_key_version,last_sequence,rtcp_watermark_nanos,observed_at,
      packets_sent,packets_received,packets_lost,bytes_sent,bytes_received,
      fraction_lost_256,cumulative_packets_lost,highest_extended_sequence,
      interarrival_jitter_timestamp_units,round_trip_milliseconds,
      authority_evidence_sha256,observation_count,created_at,updated_at
    ) VALUES (
      context_deployment,p_tenant_id,p_session_id,p_leg_id,p_observation_id,
      p_request_hash,p_rtcp_document ->> 'leg_authority_event_id',
      p_rtcp_document ->> 'leg_authority_request_hash',
      (p_rtcp_document ->> 'source_binding_version')::bigint,
      p_rtcp_document ->> 'site_id',
      (p_rtcp_document ->> 'deployment_epoch')::bigint,
      p_rtcp_document ->> 'node_token',
      (p_rtcp_document ->> 'generation')::bigint,
      (p_rtcp_document ->> 'leg_version')::bigint,
      p_rtcp_document ->> 'ssrc_token',
      (p_rtcp_document ->> 'ssrc_key_version')::integer,
      (p_rtcp_document ->> 'sequence')::bigint,
      (p_rtcp_document ->> 'window_ended_at_nanos')::bigint,
      p_rtcp_document ->> 'window_ended_at',
      (p_rtcp_document ->> 'packets_sent')::bigint,
      (p_rtcp_document ->> 'packets_received')::bigint,
      (p_rtcp_document ->> 'packets_lost')::bigint,
      (p_rtcp_document ->> 'bytes_sent')::bigint,
      (p_rtcp_document ->> 'bytes_received')::bigint,
      (p_rtcp_document ->> 'fraction_lost_256')::integer,
      (p_rtcp_document ->> 'cumulative_packets_lost')::bigint,
      (p_rtcp_document ->> 'highest_extended_sequence')::bigint,
      (p_rtcp_document
        ->> 'interarrival_jitter_timestamp_units')::bigint,
      (p_rtcp_document ->> 'round_trip_milliseconds')::integer,
      p_rtcp_document ->> 'authority_evidence_sha256',
      1,p_received_at,p_received_at
    );
  END IF;

  PERFORM pg_catalog.set_config('app.media_leg_telemetry_writer','',true);

  SELECT applied.*
    INTO STRICT quality_result
    FROM media.apply_session_leg_quality_document_v1(
      context_deployment,p_tenant_id,p_session_id,p_leg_id,p_observation_id,
      p_request_hash,p_quality_document,p_received_at,'authenticated_rtcp'
    ) AS applied;
  IF quality_result.decision IS DISTINCT FROM 'applied' THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg RTCP quality apply parity conflict';
  END IF;

  SELECT candidate.*
    INTO STRICT observation
    FROM media.session_leg_rtcp_observations AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id
     AND candidate.observation_id = p_observation_id;
  SELECT candidate.*
    INTO STRICT projection
    FROM media.session_leg_rtcp AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;

  IF media.session_leg_rtcp_observation_document_v1(observation)
       - 'received_at' IS DISTINCT FROM p_rtcp_document
     OR observation.received_at IS DISTINCT FROM p_received_at
     OR media.session_leg_rtcp_document_v1(projection) IS DISTINCT FROM
       media.expected_session_leg_rtcp_v1(
         context_deployment,p_tenant_id,p_session_id,p_leg_id
       ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'media leg RTCP projection postcondition conflict';
  END IF;

  RETURN QUERY SELECT
    'applied'::text,media.session_leg_rtcp_document_v1(projection),
    quality_result.quality_document;
END
$function$;



CREATE FUNCTION media.lookup_session_quality_v1(
  p_tenant_id uuid,
  p_session_id uuid
) RETURNS TABLE(
  quality_document jsonb,
  latest_observation_document jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  core media.sessions%ROWTYPE;
  projection media.session_quality%ROWTYPE;
  observation media.session_quality_observations%ROWTYPE;
  source media.xms_provider_events%ROWTYPE;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR p_session_id IS NULL
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid session quality lookup context';
  END IF;

  SELECT candidate.*
    INTO core
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = p_session_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session core not found';
  END IF;

  SELECT candidate.*
    INTO projection
    FROM media.session_quality AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM media.session_quality_observations AS candidate
       WHERE candidate.deployment_id = context_deployment
         AND candidate.tenant_id = p_tenant_id
         AND candidate.session_id = p_session_id
    ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'session quality lookup orphan observation conflict';
    END IF;
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'session quality not found';
  END IF;

  SELECT candidate.*
    INTO STRICT observation
    FROM media.session_quality_observations AS candidate
   WHERE candidate.deployment_id = projection.deployment_id
     AND candidate.tenant_id = projection.tenant_id
     AND candidate.provider_id = projection.provider_id
     AND candidate.profile_id = projection.profile_id
     AND candidate.source_event_id = projection.last_source_event_id;
  SELECT candidate.*
    INTO STRICT source
    FROM media.xms_provider_events AS candidate
   WHERE candidate.deployment_id = observation.deployment_id
     AND candidate.tenant_id = observation.tenant_id
     AND candidate.provider_id = observation.provider_id
     AND candidate.profile_id = observation.profile_id
     AND candidate.event_id = observation.source_event_id;
  PERFORM media.verify_session_quality_source_v1(source);

  IF core.provider_id IS DISTINCT FROM projection.provider_id
     OR core.profile_id IS DISTINCT FROM projection.profile_id
     OR media.session_quality_observation_document_v1(observation)
          IS DISTINCT FROM media.expected_session_quality_observation_v1(source)
     OR media.session_quality_document_v1(projection) IS DISTINCT FROM
          media.expected_session_quality_v1(
            context_deployment,p_tenant_id,p_session_id
          ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514', MESSAGE = 'session quality lookup integrity conflict';
  END IF;

  RETURN QUERY SELECT
    media.session_quality_document_v1(projection),
    media.session_quality_observation_document_v1(observation);
END
$function$;

CREATE FUNCTION media.lookup_session_legs_v1(
  p_tenant_id uuid,
  p_session_id uuid
) RETURNS TABLE(legs_document jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  core media.sessions%ROWTYPE;
  leg media.session_legs%ROWTYPE;
  event media.session_leg_authority_events%ROWTYPE;
  documents jsonb;
  leg_count bigint;
  document_bytes bigint;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR p_session_id IS NULL
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid session legs lookup context';
  END IF;

  SELECT candidate.*
    INTO core
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = p_session_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session core not found';
  END IF;

  SELECT pg_catalog.count(*)
    INTO leg_count
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;
  IF leg_count > 256 THEN
    RAISE EXCEPTION USING
      ERRCODE = '54000',
      MESSAGE = 'session legs lookup resource limit exceeded';
  END IF;

  -- Bound the exact serialized array size before jsonb_agg allocates it.
  SELECT 2
           + COALESCE(pg_catalog.sum(pg_catalog.octet_length(
               media.session_leg_document_v1(candidate)::text
             )),0)
           + GREATEST(leg_count - 1,0) * 2
    INTO document_bytes
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;
  IF document_bytes > 1048576 THEN
    RAISE EXCEPTION USING
      ERRCODE = '54000',
      MESSAGE = 'session legs lookup resource limit exceeded';
  END IF;

  FOR leg IN
    SELECT candidate.*
      FROM media.session_legs AS candidate
     WHERE candidate.deployment_id = context_deployment
       AND candidate.tenant_id = p_tenant_id
       AND candidate.session_id = p_session_id
     ORDER BY candidate.direction,candidate.media_kind,
              candidate.generation,candidate.leg_id
  LOOP
    SELECT candidate.*
      INTO STRICT event
      FROM media.session_leg_authority_events AS candidate
     WHERE candidate.deployment_id = leg.deployment_id
       AND candidate.tenant_id = leg.tenant_id
       AND candidate.event_id = leg.last_authority_event_id;
    IF event.session_id IS DISTINCT FROM leg.session_id
       OR event.leg_id IS DISTINCT FROM leg.leg_id
       OR event.request_hash IS DISTINCT FROM leg.last_authority_request_hash
       OR event.leg_version IS DISTINCT FROM leg.leg_version
       OR event.generation IS DISTINCT FROM leg.generation
       OR media.session_leg_document_v1(leg) IS DISTINCT FROM
          media.expected_session_leg_v1(
            leg.deployment_id,leg.tenant_id,leg.session_id,leg.leg_id
          ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514', MESSAGE = 'session legs lookup integrity conflict';
    END IF;
  END LOOP;

  SELECT COALESCE(
           pg_catalog.jsonb_agg(
             media.session_leg_document_v1(candidate)
             ORDER BY candidate.direction,candidate.media_kind,
                      candidate.generation,candidate.leg_id
           ),
           '[]'::jsonb
         )
    INTO documents
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id;

  IF pg_catalog.octet_length(documents::text) > 1048576 THEN
    RAISE EXCEPTION USING
      ERRCODE = '54000',
      MESSAGE = 'session legs lookup resource limit exceeded';
  END IF;

  RETURN QUERY SELECT documents;
END
$function$;

CREATE FUNCTION media.lookup_session_leg_telemetry_v1(
  p_tenant_id uuid,
  p_session_id uuid,
  p_leg_id text
) RETURNS TABLE(
  leg_document jsonb,
  quality_document jsonb,
  latest_quality_observation_document jsonb,
  rtcp_document jsonb,
  latest_rtcp_observation_document jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = '' SET TimeZone = 'UTC'
AS $function$
DECLARE
  context_deployment uuid := private.current_deployment_id();
  core media.sessions%ROWTYPE;
  leg media.session_legs%ROWTYPE;
  authority_event media.session_leg_authority_events%ROWTYPE;
  quality media.session_leg_quality%ROWTYPE;
  quality_observation media.session_leg_quality_observations%ROWTYPE;
  quality_authority_event media.session_leg_authority_events%ROWTYPE;
  rtcp media.session_leg_rtcp%ROWTYPE;
  rtcp_observation media.session_leg_rtcp_observations%ROWTYPE;
  rtcp_authority_event media.session_leg_authority_events%ROWTYPE;
  quality_output jsonb;
  quality_observation_output jsonb;
  rtcp_output jsonb;
  rtcp_observation_output jsonb;
BEGIN
  IF context_deployment IS NULL
     OR private.current_tenant_id() IS DISTINCT FROM p_tenant_id
     OR private.current_actor_id() IS NULL
     OR private.current_request_id() IS NULL
     OR p_tenant_id IS NULL OR p_session_id IS NULL OR p_leg_id IS NULL
     OR media.xms_valid_opaque_text(p_leg_id) IS NOT TRUE
     OR NOT pg_catalog.pg_has_role(
          session_user,'svc_media_gateway','USAGE'
        ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '42501', MESSAGE = 'invalid session leg telemetry lookup context';
  END IF;

  SELECT candidate.*
    INTO core
    FROM media.sessions AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.id = p_session_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session core not found';
  END IF;

  SELECT candidate.*
    INTO leg
    FROM media.session_legs AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0002', MESSAGE = 'media session leg not found';
  END IF;

  SELECT candidate.*
    INTO STRICT authority_event
    FROM media.session_leg_authority_events AS candidate
   WHERE candidate.deployment_id = leg.deployment_id
     AND candidate.tenant_id = leg.tenant_id
     AND candidate.event_id = leg.last_authority_event_id;
  IF authority_event.session_id IS DISTINCT FROM leg.session_id
     OR authority_event.leg_id IS DISTINCT FROM leg.leg_id
     OR authority_event.request_hash
          IS DISTINCT FROM leg.last_authority_request_hash
     OR media.session_leg_document_v1(leg) IS DISTINCT FROM
          media.expected_session_leg_v1(
            context_deployment,p_tenant_id,p_session_id,p_leg_id
          ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '23514',
      MESSAGE = 'session leg telemetry lookup authority conflict';
  END IF;

  SELECT candidate.*
    INTO quality
    FROM media.session_leg_quality AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;
  IF FOUND THEN
    SELECT candidate.*
      INTO STRICT quality_observation
      FROM media.session_leg_quality_observations AS candidate
     WHERE candidate.deployment_id = quality.deployment_id
       AND candidate.tenant_id = quality.tenant_id
       AND candidate.session_id = quality.session_id
       AND candidate.leg_id = quality.leg_id
       AND candidate.observation_id = quality.last_observation_id;
    SELECT candidate.*
      INTO STRICT quality_authority_event
      FROM media.session_leg_authority_events AS candidate
     WHERE candidate.deployment_id = quality_observation.deployment_id
       AND candidate.tenant_id = quality_observation.tenant_id
       AND candidate.event_id =
             quality_observation.leg_authority_event_id;
    IF quality_authority_event.session_id IS DISTINCT FROM
         quality_observation.session_id
       OR quality_authority_event.leg_id IS DISTINCT FROM
         quality_observation.leg_id
       OR quality_authority_event.request_hash IS DISTINCT FROM
         quality_observation.leg_authority_request_hash
       OR quality_authority_event.source_binding_version IS DISTINCT FROM
         quality_observation.source_binding_version
       OR quality_authority_event.site_id IS DISTINCT FROM
         quality_observation.site_id
       OR quality_authority_event.deployment_epoch IS DISTINCT FROM
         quality_observation.deployment_epoch
       OR quality_authority_event.node_token IS DISTINCT FROM
         quality_observation.node_token
       OR quality_authority_event.generation IS DISTINCT FROM
         quality_observation.generation
       OR quality_authority_event.leg_version IS DISTINCT FROM
         quality_observation.leg_version
       OR quality_authority_event.ssrc_token IS DISTINCT FROM
         quality_observation.ssrc_token
       OR quality_authority_event.ssrc_key_version IS DISTINCT FROM
         quality_observation.ssrc_key_version
       OR quality_authority_event.authority_evidence_sha256 IS DISTINCT FROM
         quality_observation.authority_evidence_sha256
       OR quality_authority_event.occurred_at_nanos >
         quality_observation.window_started_at_nanos
       OR (leg.state = 'ended'
         AND quality_observation.window_ended_at_nanos >
           leg.leg_watermark_nanos)
       OR media.session_leg_quality_document_v1(quality) IS DISTINCT FROM
         media.expected_session_leg_quality_v1(
           context_deployment,p_tenant_id,p_session_id,p_leg_id
         ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'session leg telemetry lookup quality conflict';
    END IF;
    quality_output := media.session_leg_quality_document_v1(quality);
    quality_observation_output :=
      media.session_leg_quality_observation_document_v1(quality_observation);
  ELSE
    IF EXISTS (
      SELECT 1 FROM media.session_leg_quality_observations AS candidate
       WHERE candidate.deployment_id = context_deployment
         AND candidate.tenant_id = p_tenant_id
         AND candidate.session_id = p_session_id
         AND candidate.leg_id = p_leg_id
    ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'session leg telemetry lookup orphan quality conflict';
    END IF;
    quality_output := NULL;
    quality_observation_output := NULL;
  END IF;

  SELECT candidate.*
    INTO rtcp
    FROM media.session_leg_rtcp AS candidate
   WHERE candidate.deployment_id = context_deployment
     AND candidate.tenant_id = p_tenant_id
     AND candidate.session_id = p_session_id
     AND candidate.leg_id = p_leg_id;
  IF FOUND THEN
    SELECT candidate.*
      INTO STRICT rtcp_observation
      FROM media.session_leg_rtcp_observations AS candidate
     WHERE candidate.deployment_id = rtcp.deployment_id
       AND candidate.tenant_id = rtcp.tenant_id
       AND candidate.session_id = rtcp.session_id
       AND candidate.leg_id = rtcp.leg_id
       AND candidate.observation_id = rtcp.last_observation_id;
    SELECT candidate.*
      INTO STRICT rtcp_authority_event
      FROM media.session_leg_authority_events AS candidate
     WHERE candidate.deployment_id = rtcp_observation.deployment_id
       AND candidate.tenant_id = rtcp_observation.tenant_id
       AND candidate.event_id = rtcp_observation.leg_authority_event_id;
    IF rtcp_authority_event.session_id IS DISTINCT FROM
         rtcp_observation.session_id
       OR rtcp_authority_event.leg_id IS DISTINCT FROM
         rtcp_observation.leg_id
       OR rtcp_authority_event.request_hash IS DISTINCT FROM
         rtcp_observation.leg_authority_request_hash
       OR rtcp_authority_event.source_binding_version IS DISTINCT FROM
         rtcp_observation.source_binding_version
       OR rtcp_authority_event.site_id IS DISTINCT FROM
         rtcp_observation.site_id
       OR rtcp_authority_event.deployment_epoch IS DISTINCT FROM
         rtcp_observation.deployment_epoch
       OR rtcp_authority_event.node_token IS DISTINCT FROM
         rtcp_observation.node_token
       OR rtcp_authority_event.generation IS DISTINCT FROM
         rtcp_observation.generation
       OR rtcp_authority_event.leg_version IS DISTINCT FROM
         rtcp_observation.leg_version
       OR rtcp_authority_event.ssrc_token IS DISTINCT FROM
         rtcp_observation.ssrc_token
       OR rtcp_authority_event.ssrc_key_version IS DISTINCT FROM
         rtcp_observation.ssrc_key_version
       OR rtcp_authority_event.authority_evidence_sha256 IS DISTINCT FROM
         rtcp_observation.authority_evidence_sha256
       OR rtcp_authority_event.occurred_at_nanos >
         rtcp_observation.window_started_at_nanos
       OR (leg.state = 'ended'
         AND rtcp_observation.window_ended_at_nanos >
           leg.leg_watermark_nanos)
       OR media.session_leg_rtcp_document_v1(rtcp) IS DISTINCT FROM
         media.expected_session_leg_rtcp_v1(
           context_deployment,p_tenant_id,p_session_id,p_leg_id
         ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'session leg telemetry lookup RTCP conflict';
    END IF;
    rtcp_output := media.session_leg_rtcp_document_v1(rtcp);
    rtcp_observation_output :=
      media.session_leg_rtcp_observation_document_v1(rtcp_observation);
  ELSE
    IF EXISTS (
      SELECT 1 FROM media.session_leg_rtcp_observations AS candidate
       WHERE candidate.deployment_id = context_deployment
         AND candidate.tenant_id = p_tenant_id
         AND candidate.session_id = p_session_id
         AND candidate.leg_id = p_leg_id
    ) THEN
      RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'session leg telemetry lookup orphan RTCP conflict';
    END IF;
    rtcp_output := NULL;
    rtcp_observation_output := NULL;
  END IF;

  RETURN QUERY SELECT
    media.session_leg_document_v1(leg),quality_output,
    quality_observation_output,rtcp_output,rtcp_observation_output;
END
$function$;

RESET ROLE;

REVOKE ALL ON TABLE
  media.session_leg_authority_events,
  media.session_legs,
  media.session_quality_observations,
  media.session_quality,
  media.session_leg_rtcp_observations,
  media.session_leg_rtcp,
  media.session_leg_quality_observations,
  media.session_leg_quality
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  media.session_leg_authority_event_document_v1(
    media.session_leg_authority_events
  ),
  media.session_leg_authority_input_document_v1(
    media.session_leg_authority_events
  ),
  media.session_leg_document_v1(media.session_legs),
  media.session_quality_observation_document_v1(
    media.session_quality_observations
  ),
  media.session_quality_document_v1(media.session_quality),
  media.session_leg_rtcp_observation_document_v1(
    media.session_leg_rtcp_observations
  ),
  media.session_leg_rtcp_document_v1(media.session_leg_rtcp),
  media.session_leg_quality_observation_document_v1(
    media.session_leg_quality_observations
  ),
  media.session_leg_quality_document_v1(media.session_leg_quality),
  media.guard_session_leg_telemetry_v1(),
  media.reject_session_leg_telemetry_delete_v1(),
  media.expected_session_quality_observation_v1(media.xms_provider_events),
  media.expected_session_quality_v1(uuid,uuid,uuid),
  media.verify_session_quality_source_v1(media.xms_provider_events),
  media.apply_session_quality_source_v1(media.xms_provider_events),
  media.project_xms_session_quality_v1(),
  media.expected_session_leg_v1(uuid,uuid,uuid,text),
  media.valid_session_leg_authority_document_v1(jsonb),
  media.valid_session_leg_rtcp_document_v1(jsonb),
  media.valid_session_leg_quality_document_v1(jsonb),
  media.verify_session_leg_telemetry_fence_v1(
    uuid,uuid,uuid,text,jsonb
  ),
  media.expected_session_leg_quality_v1(uuid,uuid,uuid,text),
  media.expected_session_leg_rtcp_v1(uuid,uuid,uuid,text),
  media.apply_session_leg_quality_document_v1(
    uuid,uuid,uuid,text,text,text,jsonb,timestamptz,text
  )
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

REVOKE ALL ON FUNCTION
  media.apply_session_leg_authority_v1(
    uuid,uuid,text,text,text,jsonb,timestamptz
  ),
  media.apply_session_leg_rtcp_observation_v1(
    uuid,uuid,text,text,text,jsonb,jsonb,timestamptz
  ),
  media.apply_session_leg_quality_observation_v1(
    uuid,uuid,text,text,text,jsonb,timestamptz
  ),
  media.lookup_session_quality_v1(uuid,uuid),
  media.lookup_session_legs_v1(uuid,uuid),
  media.lookup_session_leg_telemetry_v1(uuid,uuid,text)
FROM PUBLIC,anon,authenticated,service_role,svc_control_api,svc_ingest,
  svc_compliance,svc_billing,svc_routing,svc_scheduler,svc_dlr,svc_archive,
  svc_audit_writer,svc_media_gateway;

GRANT USAGE ON SCHEMA media TO svc_media_gateway;
GRANT EXECUTE ON FUNCTION
  media.apply_session_leg_authority_v1(
    uuid,uuid,text,text,text,jsonb,timestamptz
  ),
  media.apply_session_leg_rtcp_observation_v1(
    uuid,uuid,text,text,text,jsonb,jsonb,timestamptz
  ),
  media.apply_session_leg_quality_observation_v1(
    uuid,uuid,text,text,text,jsonb,timestamptz
  ),
  media.lookup_session_quality_v1(uuid,uuid),
  media.lookup_session_legs_v1(uuid,uuid),
  media.lookup_session_leg_telemetry_v1(uuid,uuid,text)
TO svc_media_gateway;

COMMENT ON TABLE media.session_leg_authority_events IS
  'Append-only authenticated and fenced runtime leg authority; no raw endpoint, SDP, IP, vendor call ID, raw SSRC, RTP payload, credential, CDR, billing, or finality data.';
COMMENT ON TABLE media.session_quality_observations IS
  'Session-scoped authenticated XMS quality observations; never synthesizes leg, direction, or media identity.';
COMMENT ON TABLE media.session_leg_rtcp_observations IS
  'Authenticated RTCP summaries keyed only by opaque HMAC-like SSRC token; not CDR, billing, or finality truth.';
COMMENT ON TABLE media.session_leg_quality_observations IS
  'Authenticated leg-quality observations with independent watermark; RTCP-derived rows are transactionally paired.';
COMMENT ON FUNCTION media.lookup_session_legs_v1(uuid,uuid) IS
  'Strict single-row deterministic JSON array ordered by direction, media kind, generation, and authority-supplied leg ID.';

DO $postflight$
DECLARE
  protected_table_name text;
BEGIN
  FOREACH protected_table_name IN ARRAY ARRAY[
    'session_leg_authority_events','session_legs',
    'session_quality_observations','session_quality',
    'session_leg_rtcp_observations','session_leg_rtcp',
    'session_leg_quality_observations','session_leg_quality'
  ]::text[]
  LOOP
    IF NOT EXISTS (
      SELECT 1
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
       WHERE namespace.nspname = 'media'
         AND relation.relname = protected_table_name
         AND relation.relrowsecurity
         AND relation.relforcerowsecurity
    ) THEN
      RAISE EXCEPTION 'media.% is not FORCE RLS',protected_table_name;
    END IF;
    IF pg_catalog.has_table_privilege(
         'svc_media_gateway','media.' || protected_table_name,'SELECT'
       )
       OR pg_catalog.has_table_privilege(
         'svc_media_gateway','media.' || protected_table_name,'INSERT'
       )
       OR pg_catalog.has_table_privilege(
         'svc_media_gateway','media.' || protected_table_name,'UPDATE'
       )
       OR pg_catalog.has_table_privilege(
         'svc_media_gateway','media.' || protected_table_name,'DELETE'
       ) THEN
      RAISE EXCEPTION '068 direct table privilege leaked for %',protected_table_name;
    END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1
      FROM information_schema.columns
     WHERE table_schema = 'media'
       AND table_name IN (
         'session_leg_authority_events','session_legs',
         'session_quality_observations','session_quality',
         'session_leg_rtcp_observations','session_leg_rtcp',
         'session_leg_quality_observations','session_leg_quality'
       )
       AND (
         column_name ~ '(raw|payload|credential|password|secret|sdp|ip_address)'
         OR column_name IN (
           'endpoint','endpoint_uri','vendor_call_id','ssrc','cdr_id',
           'billing_id','finality'
         )
       )
  ) THEN
    RAISE EXCEPTION '068 forbidden raw or billing column detected';
  END IF;

  IF EXISTS (
       SELECT 1
         FROM pg_catalog.pg_proc AS routine
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = routine.pronamespace
         CROSS JOIN LATERAL pg_catalog.aclexplode(
           COALESCE(
             routine.proacl,
             pg_catalog.acldefault('f',routine.proowner)
           )
         ) AS privilege
        WHERE namespace.nspname = 'media'
          AND routine.proname IN (
            'apply_session_leg_authority_v1',
            'apply_session_leg_rtcp_observation_v1',
            'apply_session_leg_quality_observation_v1',
            'lookup_session_quality_v1',
            'lookup_session_legs_v1',
            'lookup_session_leg_telemetry_v1'
          )
          AND privilege.grantee = 0
          AND privilege.privilege_type = 'EXECUTE'
     )
     OR EXISTS (
       SELECT 1
         FROM pg_catalog.pg_proc AS routine
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = routine.pronamespace
        WHERE namespace.nspname = 'media'
          AND routine.proname IN (
            'apply_session_leg_authority_v1',
            'apply_session_leg_rtcp_observation_v1',
            'apply_session_leg_quality_observation_v1',
            'lookup_session_quality_v1',
            'lookup_session_legs_v1',
            'lookup_session_leg_telemetry_v1'
          )
          AND pg_catalog.has_function_privilege(
                'service_role',routine.oid,'EXECUTE'
              )
     ) THEN
    RAISE EXCEPTION '068 RPC execute privilege leaked';
  END IF;
END
$postflight$;

COMMIT;
















