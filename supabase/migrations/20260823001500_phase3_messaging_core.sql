BEGIN;

-- Phase 3 keeps message-plane data outside PostgREST/Supabase service_role.
-- owner_messaging already exists as NOLOGIN/NOBYPASSRLS (migration 011).
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000201', 'message.read', 'Messages: read', 'tenant', 'Read tokenized message status metadata'),
    ('10000000-0000-4000-8000-000000000202', 'message.send', 'Messages: send', 'tenant', 'Submit messages through the dedicated message API')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code,
    name = EXCLUDED.name,
    scope = EXCLUDED.scope,
    description = EXCLUDED.description;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
  FROM iam.roles AS role
 CROSS JOIN iam.permissions AS permission
 WHERE role.code = 'tenant_owner'
   AND role.tenant_id IS NULL
   AND role.is_system
   AND role.status = 'active'
   AND permission.code IN ('message.read', 'message.send')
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

GRANT USAGE ON SCHEMA platform, compliance TO owner_messaging;
GRANT REFERENCES ON TABLE platform.tenants TO owner_messaging;
GRANT REFERENCES ON TABLE compliance.sender_headers TO owner_messaging;

SET LOCAL ROLE owner_messaging;

CREATE TABLE messaging.batches (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    endpoint text NOT NULL,
    principal_id uuid NOT NULL,
    request_hash bytea NOT NULL,
    brand_id uuid NOT NULL,
    sender_header_id uuid NOT NULL,
    message_class text NOT NULL,
    duplicate_policy text NOT NULL DEFAULT 'prefer_no_duplicate',
    total_count integer NOT NULL,
    accepted_count integer NOT NULL,
    rejected_count integer NOT NULL,
    total_segments bigint NOT NULL,
    quoted_amount_minor bigint NOT NULL,
    quoted_currency text NOT NULL,
    state text NOT NULL DEFAULT 'accepted',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT batches_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT batches_sender_header_same_tenant_fk FOREIGN KEY (tenant_id, sender_header_id)
        REFERENCES compliance.sender_headers (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT batches_deployment_tenant_id_uidx UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT batches_endpoint_format CHECK (endpoint ~ '^/[a-z0-9_./-]{2,127}$'),
    CONSTRAINT batches_request_hash_length CHECK (octet_length(request_hash) = 32),
    CONSTRAINT batches_message_class CHECK (message_class IN ('commercial', 'transactional', 'otp')),
    CONSTRAINT batches_duplicate_policy CHECK (duplicate_policy IN ('prefer_no_duplicate', 'prefer_delivery')),
    CONSTRAINT batches_counts CHECK (
        total_count BETWEEN 1 AND 1000
        AND accepted_count BETWEEN 1 AND total_count
        AND rejected_count BETWEEN 0 AND total_count
        AND accepted_count + rejected_count = total_count
    ),
    CONSTRAINT batches_quote CHECK (
        total_segments >= accepted_count
        AND quoted_amount_minor >= 0
        AND quoted_currency ~ '^[A-Z]{3}$'
    ),
    CONSTRAINT batches_state CHECK (state IN ('accepted', 'cancelled', 'completed'))
);
CREATE INDEX batches_tenant_created_idx
    ON messaging.batches (tenant_id, created_at DESC, id);

CREATE TABLE messaging.messages (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    batch_id uuid,
    recipient_position integer,
    sender_header_id uuid,
    brand_id uuid,
    destination_token bytea NOT NULL,
    encrypted_destination_ref text NOT NULL,
    encrypted_body_ref text NOT NULL,
    message_class text NOT NULL,
    encoding text,
    encoded_units integer,
    segments integer,
    state text NOT NULL DEFAULT 'ACCEPTED',
    state_version bigint NOT NULL DEFAULT 0,
    deployment_epoch bigint,
    duplicate_policy text NOT NULL DEFAULT 'prefer_no_duplicate',
    request_hash bytea NOT NULL,
    client_reference text,
    route_id text,
    provider_id text,
    price_version text,
    quote_snapshot_hash bytea,
    quoted_amount_minor bigint,
    quoted_currency text,
    scheduled_at timestamptz,
    accepted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    terminal_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT messages_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT messages_batch_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, batch_id)
        REFERENCES messaging.batches (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT messages_sender_header_same_tenant_fk FOREIGN KEY (tenant_id, sender_header_id)
        REFERENCES compliance.sender_headers (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT messages_deployment_tenant_id_uidx UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT messages_destination_token_length CHECK (octet_length(destination_token) = 32),
    CONSTRAINT messages_encrypted_refs CHECK (
        octet_length(encrypted_destination_ref) BETWEEN 9 AND 512
        AND encrypted_destination_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
        AND octet_length(encrypted_body_ref) BETWEEN 9 AND 512
        AND encrypted_body_ref ~ '^(enc|vault)://[A-Za-z0-9._:/-][A-Za-z0-9._:/-][A-Za-z0-9._:/-]+$'
    ),
    CONSTRAINT messages_class CHECK (message_class IN ('commercial', 'transactional', 'otp')),
    CONSTRAINT messages_encoding CHECK (encoding IS NULL OR encoding IN ('gsm7', 'gsm7_tr_nli', 'ucs2')),
    CONSTRAINT messages_segment_shape CHECK (
        (encoding IS NULL AND encoded_units IS NULL AND segments IS NULL)
        OR (encoding IS NOT NULL AND encoded_units > 0 AND segments BETWEEN 1 AND 255)
    ),
    CONSTRAINT messages_state CHECK (state IN (
        'ACCEPTED', 'VALIDATED', 'INVALID', 'CLEARED', 'BLOCKED',
        'QUOTED', 'NO_ROUTE', 'FUNDED', 'INSUFFICIENT_BALANCE',
        'DISPATCH_READY', 'CANCELLED', 'REVOKED', 'SUBMITTING',
        'RETRY_PENDING', 'FAILED', 'ACCEPTED_BY_PROVIDER', 'DELIVERED',
        'UNDELIVERED', 'EXPIRED', 'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
    )),
    CONSTRAINT messages_state_version_nonnegative CHECK (state_version >= 0),
    CONSTRAINT messages_deployment_epoch CHECK (deployment_epoch IS NULL OR deployment_epoch >= 1),
    CONSTRAINT messages_dispatch_epoch_shape CHECK (
        (state IN (
            'DISPATCH_READY', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        ) AND deployment_epoch IS NOT NULL)
        OR state NOT IN (
            'DISPATCH_READY', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        )
    ),
    CONSTRAINT messages_duplicate_policy CHECK (duplicate_policy IN ('prefer_no_duplicate', 'prefer_delivery')),
    CONSTRAINT messages_request_hash_length CHECK (octet_length(request_hash) = 32),
    CONSTRAINT messages_client_reference CHECK (
        client_reference IS NULL OR (octet_length(client_reference) BETWEEN 1 AND 200 AND client_reference !~ '[[:cntrl:]]')
    ),
    CONSTRAINT messages_route_provider_format CHECK (
        (route_id IS NULL OR route_id ~ '^[A-Za-z0-9._:-]{1,128}$')
        AND (provider_id IS NULL OR provider_id ~ '^[A-Za-z0-9._:-]{1,128}$')
    ),
    CONSTRAINT messages_dispatch_route_shape CHECK (
        (state IN (
            'DISPATCH_READY', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        ) AND route_id IS NOT NULL AND provider_id IS NOT NULL)
        OR state NOT IN (
            'DISPATCH_READY', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        )
    ),
    CONSTRAINT messages_quote_shape CHECK (
        (quote_snapshot_hash IS NULL AND quoted_amount_minor IS NULL AND quoted_currency IS NULL)
        OR (
            octet_length(quote_snapshot_hash) = 32
            AND quoted_amount_minor >= 0
            AND quoted_currency ~ '^[A-Z]{3}$'
        )
    ),
    CONSTRAINT messages_terminal_shape CHECK (
        terminal_at IS NULL OR state IN (
            'INVALID', 'BLOCKED', 'NO_ROUTE', 'INSUFFICIENT_BALANCE',
            'CANCELLED', 'REVOKED', 'FAILED', 'DELIVERED', 'UNDELIVERED',
            'EXPIRED', 'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        )
    )
);
CREATE INDEX messages_tenant_state_idx
    ON messaging.messages (tenant_id, state, accepted_at, id);
CREATE INDEX messages_dispatch_idx
    ON messaging.messages (deployment_id, state, scheduled_at, accepted_at, id)
    WHERE state IN ('DISPATCH_READY', 'RETRY_PENDING');
CREATE INDEX messages_destination_status_idx
    ON messaging.messages (tenant_id, destination_token, accepted_at DESC, id);

CREATE TABLE messaging.message_lookup (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    message_id uuid NOT NULL,
    accepted_date date NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, message_id),
    CONSTRAINT message_lookup_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT message_lookup_date_matches CHECK (accepted_date <= created_at::date)
);

CREATE TABLE messaging.recipients (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    batch_id uuid NOT NULL,
    position integer NOT NULL,
    message_id uuid,
    destination_token bytea,
    external_reference text,
    outcome text NOT NULL,
    reason_code text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT recipients_batch_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, batch_id)
        REFERENCES messaging.batches (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipients_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipients_batch_position_uidx UNIQUE (tenant_id, batch_id, position),
    CONSTRAINT recipients_position CHECK (position BETWEEN 0 AND 999),
    CONSTRAINT recipients_destination_token_length CHECK (
        destination_token IS NULL OR octet_length(destination_token) = 32
    ),
    CONSTRAINT recipients_external_reference CHECK (
        external_reference IS NULL OR (octet_length(external_reference) BETWEEN 1 AND 128 AND external_reference !~ '[[:cntrl:]]')
    ),
    CONSTRAINT recipients_outcome CHECK (outcome IN ('accepted', 'invalid', 'ret', 'blocked')),
    CONSTRAINT recipients_outcome_shape CHECK (
        (outcome = 'accepted' AND message_id IS NOT NULL AND destination_token IS NOT NULL AND reason_code IS NULL)
        OR (
            outcome <> 'accepted'
            AND message_id IS NULL
            AND reason_code ~ '^[a-z][a-z0-9_.-]{1,127}$'
        )
    )
);
CREATE INDEX recipients_batch_idx
    ON messaging.recipients (tenant_id, batch_id, position);

CREATE TABLE messaging.message_status_history (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    message_id uuid NOT NULL,
    from_state text,
    to_state text NOT NULL,
    state_version bigint NOT NULL,
    reason_code text,
    event_id uuid,
    provider_occurred_at timestamptz,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT message_status_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT message_status_version_uidx UNIQUE (tenant_id, message_id, state_version),
    CONSTRAINT message_status_states CHECK (
        (from_state IS NULL OR from_state IN (
            'ACCEPTED', 'VALIDATED', 'INVALID', 'CLEARED', 'BLOCKED', 'QUOTED',
            'NO_ROUTE', 'FUNDED', 'INSUFFICIENT_BALANCE', 'DISPATCH_READY',
            'CANCELLED', 'REVOKED', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        ))
        AND to_state IN (
            'ACCEPTED', 'VALIDATED', 'INVALID', 'CLEARED', 'BLOCKED', 'QUOTED',
            'NO_ROUTE', 'FUNDED', 'INSUFFICIENT_BALANCE', 'DISPATCH_READY',
            'CANCELLED', 'REVOKED', 'SUBMITTING', 'RETRY_PENDING', 'FAILED',
            'ACCEPTED_BY_PROVIDER', 'DELIVERED', 'UNDELIVERED', 'EXPIRED',
            'REJECTED_BY_PROVIDER', 'DLR_TIMEOUT'
        )
    ),
    CONSTRAINT message_status_reason CHECK (
        reason_code IS NULL OR reason_code ~ '^[A-Za-z][A-Za-z0-9_.-]{1,127}$'
    ),
    CONSTRAINT message_status_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX message_status_history_message_idx
    ON messaging.message_status_history (tenant_id, message_id, state_version DESC);

CREATE TABLE messaging.submit_attempts (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    message_id uuid NOT NULL,
    attempt_number integer NOT NULL,
    deployment_epoch bigint NOT NULL,
    route_id text NOT NULL,
    provider_id text NOT NULL,
    request_hash bytea NOT NULL,
    state text NOT NULL DEFAULT 'CREATED',
    in_flight boolean NOT NULL DEFAULT false,
    duplicate_policy text NOT NULL,
    provider_message_id_raw text,
    provider_message_id_normalized text,
    canonical_error text,
    retry_at timestamptz,
    reconciliation_after timestamptz,
    submitting_at timestamptz,
    responded_at timestamptz,
    reconciled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT submit_attempt_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT submit_attempt_deployment_tenant_id_uidx UNIQUE (deployment_id, tenant_id, id),
    CONSTRAINT submit_attempt_number_uidx UNIQUE (tenant_id, message_id, attempt_number),
    CONSTRAINT submit_attempt_number CHECK (attempt_number BETWEEN 1 AND 16),
    CONSTRAINT submit_attempt_deployment_epoch CHECK (deployment_epoch >= 1),
    CONSTRAINT submit_attempt_route CHECK (
        route_id ~ '^[A-Za-z0-9._:-]{1,128}$' AND provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'
    ),
    CONSTRAINT submit_attempt_request_hash_length CHECK (octet_length(request_hash) = 32),
    CONSTRAINT submit_attempt_state CHECK (state IN (
        'CREATED', 'SUBMITTING', 'ACCEPTED', 'REJECTED', 'RETRY_PENDING',
        'AMBIGUOUS', 'RECONCILING', 'RECONCILED', 'FAILED'
    )),
    CONSTRAINT submit_attempt_duplicate_policy CHECK (duplicate_policy IN ('prefer_no_duplicate', 'prefer_delivery')),
    CONSTRAINT submit_attempt_provider_id_shape CHECK (
        (provider_message_id_raw IS NULL AND provider_message_id_normalized IS NULL)
        OR (
            provider_message_id_raw IS NOT NULL
            AND provider_message_id_normalized ~ '^[0-9]{1,128}$'
        )
    ),
    CONSTRAINT submit_attempt_error CHECK (
        canonical_error IS NULL OR canonical_error ~ '^[A-Z][A-Z0-9_]{2,127}$'
    ),
    CONSTRAINT submit_attempt_ambiguous_shape CHECK (
        state <> 'AMBIGUOUS' OR reconciliation_after IS NOT NULL
    )
);
CREATE INDEX submit_attempts_due_idx
    ON messaging.submit_attempts (deployment_id, state, retry_at, reconciliation_after, id)
    WHERE state IN ('RETRY_PENDING', 'AMBIGUOUS', 'RECONCILING');

CREATE TABLE messaging.provider_message_ids (
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider_id text NOT NULL,
    normalized_id text NOT NULL,
    raw_id text NOT NULL,
    message_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    bound_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (provider_id, normalized_id),
    CONSTRAINT provider_message_attempt_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, attempt_id)
        REFERENCES messaging.submit_attempts (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_message_message_same_tenant_fk FOREIGN KEY (deployment_id, tenant_id, message_id)
        REFERENCES messaging.messages (deployment_id, tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_message_provider_format CHECK (provider_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT provider_message_normalized_format CHECK (normalized_id ~ '^[0-9]{1,128}$'),
    CONSTRAINT provider_message_raw_format CHECK (
        octet_length(raw_id) BETWEEN 1 AND 128 AND raw_id !~ '[[:space:][:cntrl:]]'
    )
);
CREATE INDEX provider_message_tenant_message_idx
    ON messaging.provider_message_ids (tenant_id, message_id, attempt_id);

ALTER TABLE messaging.batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.batches FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.messages FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.message_lookup ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.message_lookup FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.recipients ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.recipients FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.message_status_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.message_status_history FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.submit_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.submit_attempts FORCE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_message_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE messaging.provider_message_ids FORCE ROW LEVEL SECURITY;

COMMENT ON SCHEMA messaging IS 'Durable tenant-scoped SMS data plane; never exposed through browser/PostgREST roles';
COMMENT ON COLUMN messaging.messages.destination_token IS 'Irreversible 32-byte destination token; raw MSISDN is prohibited';
COMMENT ON COLUMN messaging.messages.encrypted_body_ref IS 'Opaque encrypted payload reference; message plaintext is prohibited';
COMMENT ON COLUMN messaging.messages.deployment_epoch IS 'Fencing claim persisted before a message becomes dispatch-ready';
COMMENT ON COLUMN messaging.submit_attempts.deployment_epoch IS 'Immutable fencing claim copied from the logical message before provider I/O';
COMMENT ON TABLE messaging.message_status_history IS 'Append-only monotonic logical-message state history';

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_messaging;
REVOKE REFERENCES ON TABLE compliance.sender_headers FROM owner_messaging;
REVOKE USAGE ON SCHEMA platform, compliance FROM owner_messaging;

REVOKE ALL ON ALL TABLES IN SCHEMA messaging FROM PUBLIC, anon, authenticated, service_role, svc_control_api;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA messaging FROM PUBLIC, anon, authenticated, service_role, svc_control_api;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA messaging FROM PUBLIC, anon, authenticated, service_role, svc_control_api;

COMMIT;
