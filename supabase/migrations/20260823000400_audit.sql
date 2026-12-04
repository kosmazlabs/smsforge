BEGIN;
GRANT USAGE ON SCHEMA platform TO owner_audit;
GRANT REFERENCES ON TABLE platform.deployments, platform.tenants TO owner_audit;

-- Cross-owner FK construction grant; revoked after table creation.
SET LOCAL ROLE owner_audit;

CREATE TABLE audit.events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    actor_type text NOT NULL,
    actor_id uuid,
    event_type text NOT NULL,
    target_type text NOT NULL,
    target_id uuid,
    reason_code text,
    request_id uuid,
    before_hash bytea,
    after_hash bytea,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT audit_events_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT audit_events_tenant_same_deployment_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT audit_events_actor_type CHECK (actor_type IN ('user', 'service_account', 'system', 'operator')),
    CONSTRAINT audit_events_event_type_format CHECK (
        event_type ~ '^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$'
    ),
    CONSTRAINT audit_events_target_type_format CHECK (target_type ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT audit_events_reason_code_format CHECK (
        reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{1,62}$'
    ),
    CONSTRAINT audit_events_before_hash_length CHECK (before_hash IS NULL OR octet_length(before_hash) = 32),
    CONSTRAINT audit_events_after_hash_length CHECK (after_hash IS NULL OR octet_length(after_hash) = 32),
    CONSTRAINT audit_events_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT audit_events_recording_order CHECK (recorded_at >= occurred_at - interval '5 minutes')
);

CREATE INDEX audit_events_tenant_time_idx
    ON audit.events (tenant_id, occurred_at DESC, id) WHERE tenant_id IS NOT NULL;
CREATE INDEX audit_events_actor_time_idx
    ON audit.events (actor_type, actor_id, occurred_at DESC) WHERE actor_id IS NOT NULL;
CREATE INDEX audit_events_target_idx
    ON audit.events (target_type, target_id, occurred_at DESC) WHERE target_id IS NOT NULL;
CREATE INDEX audit_events_request_idx ON audit.events (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX audit_events_occurred_brin ON audit.events USING brin (occurred_at);

ALTER TABLE audit.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.events FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE audit.events IS 'Append-only audit event spine; payloads contain hashes and non-PII metadata only';
COMMENT ON COLUMN audit.events.id IS 'Application should supply UUIDv7; gen_random_uuid() is an unordered fallback';
COMMENT ON COLUMN audit.events.metadata IS 'Allowlisted operational metadata only; message bodies, raw identifiers, credentials, and documents are prohibited';

RESET ROLE;
REVOKE REFERENCES ON TABLE platform.deployments, platform.tenants FROM owner_audit;
REVOKE USAGE ON SCHEMA platform FROM owner_audit;
COMMIT;
