BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;

SET LOCAL ROLE owner_messaging;

-- The caller key is hashed before persistence.  Correctness is scoped to
-- tenant + endpoint + key hash; principal_id is evidence, never part of a
-- caller-controlled tenant decision.
CREATE TABLE messaging.idempotency_records (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    endpoint text NOT NULL,
    key_hash bytea NOT NULL,
    principal_id uuid NOT NULL,
    request_hash bytea NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    response_code integer,
    response_body bytea,
    resource_id uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_at timestamptz,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, endpoint, key_hash),
    CONSTRAINT idempotency_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT idempotency_deployment_tenant_endpoint_key_uidx
        UNIQUE (deployment_id, tenant_id, endpoint, key_hash),
    CONSTRAINT idempotency_endpoint_format CHECK (endpoint ~ '^/[a-z0-9_./-]{2,127}$'),
    CONSTRAINT idempotency_hash_lengths CHECK (
        octet_length(key_hash) = 32 AND octet_length(request_hash) = 32
    ),
    CONSTRAINT idempotency_status CHECK (status IN ('pending', 'complete')),
    CONSTRAINT idempotency_response_size CHECK (
        response_body IS NULL OR octet_length(response_body) <= 262144
    ),
    CONSTRAINT idempotency_response_shape CHECK (
        (status = 'pending' AND response_code IS NULL AND response_body IS NULL
            AND resource_id IS NULL AND completed_at IS NULL)
        OR (
            status = 'complete'
            AND response_code BETWEEN 200 AND 599
            AND response_body IS NOT NULL
            AND completed_at IS NOT NULL
        )
    ),
    CONSTRAINT idempotency_expiry CHECK (
        expires_at >= created_at + interval '30 days'
        AND expires_at <= created_at + interval '10 years'
    )
);
CREATE INDEX idempotency_expiry_idx
    ON messaging.idempotency_records (deployment_id, expires_at, tenant_id);

CREATE TABLE messaging.outbox (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    aggregate_type text NOT NULL DEFAULT 'message',
    aggregate_id uuid NOT NULL,
    topic text NOT NULL,
    partition_key text NOT NULL,
    payload bytea NOT NULL,
    deployment_epoch bigint,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    available_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    attempt_count integer NOT NULL DEFAULT 0,
    claimed_by text,
    claimed_until timestamptz,
    published_at timestamptz,
    last_error_code text,
    dead_lettered_at timestamptz,
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT outbox_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT outbox_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT outbox_aggregate CHECK (
        aggregate_type IN ('message', 'attempt', 'delivery', 'inbound', 'webhook')
    ),
    CONSTRAINT outbox_topic CHECK (topic IN (
        'messages.accepted.v1', 'messages.cleared.v1', 'messages.quoted.v1',
        'messages.funded.v1', 'messages.dispatch.v1', 'messages.priority.otp.v1',
        'deliveries.received.v1', 'inbound.received.v1', 'consents.changed.v1',
        'audit.events.v1', 'webhooks.pending.v1'
    )),
    CONSTRAINT outbox_partition_key CHECK (
        partition_key ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    ),
    CONSTRAINT outbox_payload_size CHECK (
        octet_length(payload) BETWEEN 2 AND 1048576
    ),
    CONSTRAINT outbox_dispatch_epoch_shape CHECK (
        (topic IN ('messages.dispatch.v1', 'messages.priority.otp.v1') AND deployment_epoch >= 1)
        OR (topic NOT IN ('messages.dispatch.v1', 'messages.priority.otp.v1') AND deployment_epoch IS NULL)
    ),
    CONSTRAINT outbox_attempt_count CHECK (attempt_count BETWEEN 0 AND 100),
    CONSTRAINT outbox_claim_shape CHECK (
        (claimed_by IS NULL AND claimed_until IS NULL)
        OR (
            claimed_by ~ '^[A-Za-z0-9._:-]{1,128}$'
            AND claimed_until IS NOT NULL
        )
    ),
    CONSTRAINT outbox_terminal_shape CHECK (
        NOT (published_at IS NOT NULL AND dead_lettered_at IS NOT NULL)
    ),
    CONSTRAINT outbox_error_code CHECK (
        last_error_code IS NULL OR last_error_code ~ '^[A-Z][A-Z0-9_]{2,127}$'
    )
);
CREATE INDEX outbox_due_idx
    ON messaging.outbox (deployment_id, available_at, created_at, id)
    WHERE published_at IS NULL AND dead_lettered_at IS NULL;
CREATE INDEX outbox_lease_idx
    ON messaging.outbox (deployment_id, claimed_until, id)
    WHERE published_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE messaging.consumer_inbox (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    consumer text NOT NULL,
    event_id uuid NOT NULL,
    event_type text NOT NULL,
    schema_version integer NOT NULL,
    aggregate_id uuid NOT NULL,
    payload_hash bytea NOT NULL,
    processed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, consumer, event_id),
    CONSTRAINT consumer_inbox_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT consumer_inbox_tenant_consumer_event_uidx
        UNIQUE (tenant_id, consumer, event_id),
    CONSTRAINT consumer_inbox_consumer_format CHECK (consumer ~ '^[a-z][a-z0-9._-]{2,127}$'),
    CONSTRAINT consumer_inbox_event_type CHECK (event_type ~ '^[a-z][a-z0-9._-]{2,127}$'),
    CONSTRAINT consumer_inbox_schema_version CHECK (schema_version BETWEEN 1 AND 32767),
    CONSTRAINT consumer_inbox_payload_hash_length CHECK (octet_length(payload_hash) = 32)
);
CREATE INDEX consumer_inbox_processed_idx
    ON messaging.consumer_inbox (deployment_id, processed_at, tenant_id);

CREATE TABLE messaging.dead_letters (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    consumer text NOT NULL,
    event_id uuid,
    event_type text,
    schema_version integer,
    failure_class text NOT NULL,
    attempt_count integer NOT NULL DEFAULT 1,
    stack_fingerprint bytea,
    original_event bytea NOT NULL,
    first_failed_at timestamptz NOT NULL,
    last_failed_at timestamptz NOT NULL,
    replayed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (deployment_id, id),
    CONSTRAINT dead_letters_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT dead_letters_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT dead_letters_consumer_format CHECK (consumer ~ '^[a-z][a-z0-9._-]{2,127}$'),
    CONSTRAINT dead_letters_event_type CHECK (
        event_type IS NULL OR event_type ~ '^[a-z][a-z0-9._-]{2,127}$'
    ),
    CONSTRAINT dead_letters_schema_version CHECK (
        schema_version IS NULL OR schema_version BETWEEN 1 AND 32767
    ),
    CONSTRAINT dead_letters_failure_class CHECK (failure_class ~ '^[A-Z][A-Z0-9_]{2,127}$'),
    CONSTRAINT dead_letters_attempt_count CHECK (attempt_count BETWEEN 1 AND 1000),
    CONSTRAINT dead_letters_stack_fingerprint CHECK (
        stack_fingerprint IS NULL OR octet_length(stack_fingerprint) = 32
    ),
    CONSTRAINT dead_letters_event_size CHECK (
        octet_length(original_event) BETWEEN 1 AND 1048576
    ),
    CONSTRAINT dead_letters_times CHECK (
        last_failed_at >= first_failed_at
        AND (replayed_at IS NULL OR replayed_at >= first_failed_at)
    )
);
CREATE INDEX dead_letters_unreplayed_idx
    ON messaging.dead_letters (deployment_id, consumer, last_failed_at, id)
    WHERE replayed_at IS NULL;

ALTER TABLE messaging.idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.idempotency_records FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.consumer_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.consumer_inbox FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.dead_letters ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.dead_letters FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE messaging.idempotency_records IS
    'PostgreSQL source of truth for tenant+endpoint+key idempotency; Redis is never required';
COMMENT ON COLUMN messaging.idempotency_records.key_hash IS
    'SHA-256 of the caller Idempotency-Key; the raw key is not persisted';
COMMENT ON TABLE messaging.outbox IS
    'Transactional event source; publication is at-least-once and consumer inbox absorbs duplicates';
COMMENT ON COLUMN messaging.outbox.partition_key IS
    'PII-free tenant UUID + aggregate UUID key';
COMMENT ON COLUMN messaging.outbox.deployment_epoch IS
    'Persisted fencing claim; required only for provider dispatch events';
COMMENT ON TABLE messaging.consumer_inbox IS
    'Durable consumer dedupe claimed in the same transaction as domain effects';

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform FROM owner_messaging;

REVOKE ALL ON messaging.idempotency_records, messaging.outbox,
    messaging.consumer_inbox, messaging.dead_letters
    FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

COMMIT;
