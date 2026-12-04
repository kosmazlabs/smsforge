BEGIN;

GRANT USAGE ON SCHEMA platform TO owner_billing, owner_reporting;
GRANT REFERENCES ON TABLE platform.tenants TO owner_billing, owner_reporting;
GRANT USAGE ON SCHEMA objectstore TO owner_reporting;
GRANT REFERENCES ON TABLE objectstore.objects TO owner_reporting;

SET LOCAL ROLE owner_billing;

CREATE TABLE billing.provider_costs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version integer NOT NULL,
    provider_code text NOT NULL,
    operator_code text NOT NULL,
    message_class text NOT NULL,
    unit_minor bigint NOT NULL,
    currency text NOT NULL,
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    approval_evidence_hash bytea NOT NULL,
    approved_by uuid NOT NULL,
    approved_at timestamptz NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT provider_costs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_costs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT provider_costs_version_uidx UNIQUE (
        tenant_id, provider_code, operator_code, message_class, version
    ),
    CONSTRAINT provider_costs_version_positive CHECK (version > 0),
    CONSTRAINT provider_costs_provider CHECK (provider_code ~ '^[a-z][a-z0-9_-]{1,31}$'),
    CONSTRAINT provider_costs_operator CHECK (operator_code ~ '^(\*|[A-Z0-9][A-Z0-9_-]{1,31})$'),
    CONSTRAINT provider_costs_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT provider_costs_amount_positive CHECK (unit_minor > 0),
    CONSTRAINT provider_costs_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT provider_costs_window CHECK (effective_until IS NULL OR effective_until > effective_from),
    CONSTRAINT provider_costs_approval CHECK (
        octet_length(approval_evidence_hash) = 32 AND approved_at <= created_at + interval '1 minute'
        AND btrim(created_reason) <> ''
    )
);
CREATE INDEX provider_costs_effective_idx
    ON billing.provider_costs (tenant_id, provider_code, operator_code, message_class, effective_from DESC);

CREATE TABLE billing.cdr_imports (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider_code text NOT NULL,
    source_object_hash bytea NOT NULL,
    source_object_reference text NOT NULL,
    idempotency_key text NOT NULL,
    status text NOT NULL DEFAULT 'processing',
    record_count bigint NOT NULL DEFAULT 0,
    accepted_count bigint NOT NULL DEFAULT 0,
    difference_count bigint NOT NULL DEFAULT 0,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    started_at timestamptz NOT NULL,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT cdr_imports_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT cdr_imports_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT cdr_imports_idempotency_uidx UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT cdr_imports_provider CHECK (provider_code ~ '^[a-z][a-z0-9_-]{1,31}$'),
    CONSTRAINT cdr_imports_source_hash CHECK (octet_length(source_object_hash) = 32),
    CONSTRAINT cdr_imports_source_reference CHECK (btrim(source_object_reference) <> ''),
    CONSTRAINT cdr_imports_idempotency CHECK (btrim(idempotency_key) <> ''),
    CONSTRAINT cdr_imports_status CHECK (status IN ('processing', 'completed', 'failed', 'requires_review')),
    CONSTRAINT cdr_imports_counts CHECK (
        record_count >= 0 AND accepted_count >= 0 AND difference_count >= 0
        AND accepted_count <= record_count AND difference_count <= record_count
    ),
    CONSTRAINT cdr_imports_reason_nonempty CHECK (btrim(reason_code) <> ''),
    CONSTRAINT cdr_imports_completion CHECK (
        (status = 'processing' AND completed_at IS NULL)
        OR (status <> 'processing' AND completed_at IS NOT NULL)
    )
);
CREATE INDEX cdr_imports_status_idx ON billing.cdr_imports (tenant_id, status, started_at, id);

CREATE TABLE billing.settlement_runs (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider_code text NOT NULL,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'processing',
    expected_minor bigint NOT NULL DEFAULT 0,
    reported_minor bigint NOT NULL DEFAULT 0,
    currency text NOT NULL,
    difference_count bigint NOT NULL DEFAULT 0,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    started_at timestamptz NOT NULL,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT settlement_runs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT settlement_runs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT settlement_runs_period_uidx UNIQUE (tenant_id, provider_code, period_start, period_end),
    CONSTRAINT settlement_runs_provider CHECK (provider_code ~ '^[a-z][a-z0-9_-]{1,31}$'),
    CONSTRAINT settlement_runs_period CHECK (period_end > period_start),
    CONSTRAINT settlement_runs_status CHECK (status IN ('processing', 'matched', 'requires_review', 'failed')),
    CONSTRAINT settlement_runs_amounts CHECK (expected_minor >= 0 AND reported_minor >= 0 AND difference_count >= 0),
    CONSTRAINT settlement_runs_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT settlement_runs_reason_nonempty CHECK (btrim(reason_code) <> ''),
    CONSTRAINT settlement_runs_completion CHECK (
        (status = 'processing' AND completed_at IS NULL)
        OR (status <> 'processing' AND completed_at IS NOT NULL)
    )
);
CREATE INDEX settlement_runs_status_idx ON billing.settlement_runs (tenant_id, status, period_end, id);

CREATE TABLE billing.provider_cdrs (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    cdr_import_id uuid NOT NULL,
    settlement_run_id uuid NOT NULL,
    provider_code text NOT NULL,
    external_cdr_reference text NOT NULL,
    attempt_reference text NOT NULL,
    quoted_segments integer NOT NULL,
    reported_segments integer NOT NULL,
    reported_cost_minor bigint NOT NULL,
    currency text NOT NULL,
    source_record_hash bytea NOT NULL,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT provider_cdrs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_cdrs_import_same_tenant_fk FOREIGN KEY (tenant_id, cdr_import_id)
        REFERENCES billing.cdr_imports (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_cdrs_run_same_tenant_fk FOREIGN KEY (tenant_id, settlement_run_id)
        REFERENCES billing.settlement_runs (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT provider_cdrs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT provider_cdrs_external_uidx UNIQUE (tenant_id, provider_code, external_cdr_reference),
    CONSTRAINT provider_cdrs_provider CHECK (provider_code ~ '^[a-z][a-z0-9_-]{1,31}$'),
    CONSTRAINT provider_cdrs_references CHECK (
        btrim(external_cdr_reference) <> '' AND btrim(attempt_reference) <> ''
    ),
    CONSTRAINT provider_cdrs_segments CHECK (quoted_segments > 0 AND reported_segments > 0),
    CONSTRAINT provider_cdrs_cost_nonnegative CHECK (reported_cost_minor >= 0),
    CONSTRAINT provider_cdrs_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT provider_cdrs_source_hash CHECK (octet_length(source_record_hash) = 32),
    CONSTRAINT provider_cdrs_time_order CHECK (received_at >= occurred_at - interval '1 day')
);
CREATE INDEX provider_cdrs_attempt_idx
    ON billing.provider_cdrs (tenant_id, attempt_reference, received_at, id);

CREATE TABLE billing.settlement_differences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    settlement_run_id uuid NOT NULL,
    provider_cdr_id uuid NOT NULL,
    attempt_reference text NOT NULL,
    difference_type text NOT NULL,
    expected_segments integer NOT NULL,
    actual_segments integer NOT NULL,
    delta_segments integer NOT NULL,
    expected_minor bigint,
    actual_minor bigint,
    delta_minor bigint,
    currency text NOT NULL,
    status text NOT NULL DEFAULT 'manual_review',
    resolution_reference text,
    resolved_by uuid,
    resolution_reason text,
    resolved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT settlement_differences_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT settlement_differences_run_same_tenant_fk FOREIGN KEY (tenant_id, settlement_run_id)
        REFERENCES billing.settlement_runs (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT settlement_differences_cdr_same_tenant_fk FOREIGN KEY (tenant_id, provider_cdr_id)
        REFERENCES billing.provider_cdrs (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT settlement_differences_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT settlement_differences_cdr_type_uidx UNIQUE (tenant_id, provider_cdr_id, difference_type),
    CONSTRAINT settlement_differences_reference_nonempty CHECK (btrim(attempt_reference) <> ''),
    CONSTRAINT settlement_differences_type CHECK (difference_type IN (
        'segment_mismatch', 'cost_mismatch', 'missing_attempt', 'missing_ledger', 'duplicate_cdr'
    )),
    CONSTRAINT settlement_differences_segments CHECK (
        expected_segments > 0 AND actual_segments > 0
        AND delta_segments = actual_segments - expected_segments
    ),
    CONSTRAINT settlement_differences_amount_shape CHECK (
        (expected_minor IS NULL AND actual_minor IS NULL AND delta_minor IS NULL)
        OR (expected_minor IS NOT NULL AND actual_minor IS NOT NULL
            AND delta_minor = actual_minor - expected_minor)
    ),
    CONSTRAINT settlement_differences_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT settlement_differences_status CHECK (status IN ('manual_review', 'accepted', 'disputed', 'corrected_by_reversal')),
    CONSTRAINT settlement_differences_resolution_shape CHECK (
        (status = 'manual_review' AND resolution_reference IS NULL AND resolved_by IS NULL
            AND resolution_reason IS NULL AND resolved_at IS NULL)
        OR
        (status <> 'manual_review' AND btrim(resolution_reference) <> '' AND resolved_by IS NOT NULL
            AND btrim(resolution_reason) <> '' AND resolved_at IS NOT NULL)
    )
);
CREATE INDEX settlement_differences_open_idx
    ON billing.settlement_differences (tenant_id, settlement_run_id, id)
    WHERE status = 'manual_review';

ALTER TABLE billing.provider_costs ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.provider_costs FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.cdr_imports ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.cdr_imports FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.settlement_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.settlement_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.provider_cdrs ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.provider_cdrs FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.settlement_differences ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.settlement_differences FORCE ROW LEVEL SECURITY;

CREATE TRIGGER provider_costs_immutable
BEFORE UPDATE OR DELETE ON billing.provider_costs
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER provider_cdrs_append_only
BEFORE UPDATE OR DELETE ON billing.provider_cdrs
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();

COMMENT ON TABLE billing.provider_cdrs IS 'Idempotent raw CDR facts; discrepancies create review rows and never rewrite the ledger';
COMMENT ON TABLE billing.settlement_differences IS 'Manual decision boundary; financial correction references an append-only reversal';

RESET ROLE;

SET LOCAL ROLE owner_reporting;

CREATE TABLE reporting.projection_definitions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    projection_code text NOT NULL,
    version integer NOT NULL,
    clickhouse_table text NOT NULL,
    primary_key_fields jsonb NOT NULL,
    event_types jsonb NOT NULL,
    definition_hash bytea NOT NULL,
    status text NOT NULL,
    approved_by uuid NOT NULL,
    approval_reason text NOT NULL,
    approved_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT projection_definitions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT projection_definitions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT projection_definitions_version_uidx UNIQUE (tenant_id, projection_code, version),
    CONSTRAINT projection_definitions_code CHECK (projection_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT projection_definitions_version_positive CHECK (version > 0),
    CONSTRAINT projection_definitions_table CHECK (clickhouse_table ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT projection_definitions_keys_array CHECK (jsonb_typeof(primary_key_fields) = 'array'),
    CONSTRAINT projection_definitions_events_array CHECK (jsonb_typeof(event_types) = 'array'),
    CONSTRAINT projection_definitions_hash CHECK (octet_length(definition_hash) = 32),
    CONSTRAINT projection_definitions_status CHECK (status IN ('approved', 'retired')),
    CONSTRAINT projection_definitions_reason CHECK (btrim(approval_reason) <> '')
);

CREATE TABLE reporting.projection_checkpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    projection_definition_id uuid NOT NULL,
    partition_key text NOT NULL,
    source_offset bigint NOT NULL,
    source_event_id text NOT NULL,
    source_event_hash bytea NOT NULL,
    projected_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT projection_checkpoints_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT projection_checkpoints_definition_same_tenant_fk FOREIGN KEY (tenant_id, projection_definition_id)
        REFERENCES reporting.projection_definitions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT projection_checkpoints_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT projection_checkpoints_partition_uidx UNIQUE (tenant_id, projection_definition_id, partition_key),
    CONSTRAINT projection_checkpoints_partition_nonempty CHECK (btrim(partition_key) <> ''),
    CONSTRAINT projection_checkpoints_offset_nonnegative CHECK (source_offset >= 0),
    CONSTRAINT projection_checkpoints_event_nonempty CHECK (btrim(source_event_id) <> ''),
    CONSTRAINT projection_checkpoints_hash CHECK (octet_length(source_event_hash) = 32)
);

CREATE TABLE reporting.clickhouse_insert_receipts (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    projection_definition_id uuid NOT NULL,
    insert_id text NOT NULL,
    batch_hash bytea NOT NULL,
    row_count bigint NOT NULL,
    first_event_id text NOT NULL,
    last_event_id text NOT NULL,
    inserted_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT clickhouse_insert_receipts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT clickhouse_insert_receipts_definition_same_tenant_fk FOREIGN KEY (tenant_id, projection_definition_id)
        REFERENCES reporting.projection_definitions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT clickhouse_insert_receipts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT clickhouse_insert_receipts_insert_uidx UNIQUE (tenant_id, projection_definition_id, insert_id),
    CONSTRAINT clickhouse_insert_receipts_insert_nonempty CHECK (btrim(insert_id) <> ''),
    CONSTRAINT clickhouse_insert_receipts_hash CHECK (octet_length(batch_hash) = 32),
    CONSTRAINT clickhouse_insert_receipts_count_positive CHECK (row_count > 0),
    CONSTRAINT clickhouse_insert_receipts_events_nonempty CHECK (
        btrim(first_event_id) <> '' AND btrim(last_event_id) <> ''
    )
);

CREATE TABLE reporting.export_schedules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    report_code text NOT NULL,
    format text NOT NULL,
    schedule_expression text NOT NULL,
    timezone text NOT NULL,
    filters jsonb NOT NULL,
    status text NOT NULL DEFAULT 'active',
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT export_schedules_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_schedules_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT export_schedules_name_uidx UNIQUE (tenant_id, name),
    CONSTRAINT export_schedules_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT export_schedules_report CHECK (report_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT export_schedules_format CHECK (format IN ('csv', 'xlsx', 'pdf', 'parquet')),
    CONSTRAINT export_schedules_expression CHECK (
        btrim(schedule_expression) <> '' AND length(schedule_expression) <= 120
    ),
    CONSTRAINT export_schedules_timezone CHECK (btrim(timezone) <> ''),
    CONSTRAINT export_schedules_filters_object CHECK (jsonb_typeof(filters) = 'object'),
    CONSTRAINT export_schedules_status CHECK (status IN ('active', 'paused', 'retired')),
    CONSTRAINT export_schedules_reason_nonempty CHECK (btrim(created_reason) <> '')
);

CREATE TABLE reporting.export_jobs (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    export_schedule_id uuid,
    report_code text NOT NULL,
    format text NOT NULL,
    filters jsonb NOT NULL,
    idempotency_key text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    requested_by uuid NOT NULL,
    request_reason text NOT NULL,
    request_id uuid NOT NULL,
    requested_at timestamptz NOT NULL,
    claimed_by uuid,
    claimed_at timestamptz,
    result_object_id uuid,
    result_content_hash bytea,
    delivery_token_hash bytea,
    safe_error_code text,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT export_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_jobs_schedule_same_tenant_fk FOREIGN KEY (tenant_id, export_schedule_id)
        REFERENCES reporting.export_schedules (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_jobs_object_same_tenant_fk FOREIGN KEY (tenant_id, result_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT export_jobs_idempotency_uidx UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT export_jobs_report CHECK (report_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT export_jobs_format CHECK (format IN ('csv', 'xlsx', 'pdf', 'parquet')),
    CONSTRAINT export_jobs_filters_object CHECK (jsonb_typeof(filters) = 'object'),
    CONSTRAINT export_jobs_idempotency_nonempty CHECK (btrim(idempotency_key) <> ''),
    CONSTRAINT export_jobs_status CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    CONSTRAINT export_jobs_reason_nonempty CHECK (btrim(request_reason) <> ''),
    CONSTRAINT export_jobs_claim_shape CHECK (
        (status = 'pending' AND claimed_by IS NULL AND claimed_at IS NULL)
        OR (status <> 'pending' AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL)
    ),
    CONSTRAINT export_jobs_result_shape CHECK (
        (status = 'completed' AND result_object_id IS NOT NULL
            AND octet_length(result_content_hash) = 32
            AND octet_length(delivery_token_hash) = 32
            AND completed_at IS NOT NULL AND safe_error_code IS NULL)
        OR
        (status = 'failed' AND result_object_id IS NULL AND result_content_hash IS NULL
            AND delivery_token_hash IS NULL AND completed_at IS NOT NULL
            AND safe_error_code ~ '^[a-z][a-z0-9_]{1,62}$')
        OR
        (status IN ('pending', 'running', 'cancelled') AND result_object_id IS NULL
            AND result_content_hash IS NULL AND delivery_token_hash IS NULL)
    )
);
CREATE INDEX export_jobs_claim_idx ON reporting.export_jobs (tenant_id, status, requested_at, id)
    WHERE status = 'pending';

ALTER TABLE reporting.projection_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.projection_definitions FORCE ROW LEVEL SECURITY;
ALTER TABLE reporting.projection_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.projection_checkpoints FORCE ROW LEVEL SECURITY;
ALTER TABLE reporting.clickhouse_insert_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.clickhouse_insert_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_schedules FORCE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE reporting.export_jobs FORCE ROW LEVEL SECURITY;

CREATE FUNCTION reporting.reject_reporting_fact_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'reporting fact is immutable';
END;
$$;
REVOKE ALL ON FUNCTION reporting.reject_reporting_fact_mutation() FROM PUBLIC;
CREATE TRIGGER projection_definitions_immutable
BEFORE UPDATE OR DELETE ON reporting.projection_definitions
FOR EACH ROW EXECUTE FUNCTION reporting.reject_reporting_fact_mutation();
CREATE TRIGGER clickhouse_receipts_append_only
BEFORE UPDATE OR DELETE ON reporting.clickhouse_insert_receipts
FOR EACH ROW EXECUTE FUNCTION reporting.reject_reporting_fact_mutation();

COMMENT ON TABLE reporting.clickhouse_insert_receipts IS 'PostgreSQL receipt for idempotent ClickHouse insert_id; PostgreSQL remains financial truth';
COMMENT ON COLUMN reporting.export_jobs.delivery_token_hash IS 'Opaque signed-object delivery token hash; raw or durable signed URLs are prohibited';

RESET ROLE;

GRANT SELECT, INSERT ON billing.provider_costs, billing.cdr_imports,
    billing.settlement_runs, billing.provider_cdrs, billing.settlement_differences
    TO app_authz_definer;
GRANT UPDATE (status, record_count, accepted_count, difference_count, completed_at)
    ON billing.cdr_imports TO app_authz_definer;
GRANT UPDATE (status, expected_minor, reported_minor, difference_count, completed_at)
    ON billing.settlement_runs TO app_authz_definer;
GRANT USAGE ON SCHEMA reporting TO app_authz_definer;
GRANT SELECT, INSERT ON reporting.projection_definitions, reporting.projection_checkpoints,
    reporting.clickhouse_insert_receipts, reporting.export_schedules, reporting.export_jobs
    TO app_authz_definer;
GRANT UPDATE (source_offset, source_event_id, source_event_hash, projected_at, updated_at)
    ON reporting.projection_checkpoints TO app_authz_definer;
GRANT UPDATE (status, claimed_by, claimed_at, result_object_id, result_content_hash,
    delivery_token_hash, safe_error_code, completed_at)
    ON reporting.export_jobs TO app_authz_definer;
GRANT CREATE ON SCHEMA billing, reporting TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION billing.settlement_open(
    requested_tenant uuid,
    settlement_run_id uuid,
    cdr_import_id uuid,
    provider_code text,
    period_start timestamptz,
    period_end timestamptz,
    currency text,
    source_object_hash bytea,
    source_object_reference text,
    import_idempotency_key text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing_id uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF provider_code !~ '^[a-z][a-z0-9_-]{1,31}$' OR period_end <= period_start
       OR octet_length(source_object_hash) <> 32 OR btrim(source_object_reference) = ''
       OR btrim(import_idempotency_key) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid settlement import';
    END IF;
    SELECT id INTO existing_id FROM billing.cdr_imports
     WHERE tenant_id = requested_tenant AND idempotency_key = import_idempotency_key;
    IF FOUND THEN
        IF existing_id <> cdr_import_id THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'CDR import idempotency conflict';
        END IF;
        RETURN true;
    END IF;
    INSERT INTO billing.cdr_imports (
        id, deployment_id, tenant_id, provider_code, source_object_hash,
        source_object_reference, idempotency_key, actor_id, reason_code,
        request_id, started_at
    ) VALUES (
        cdr_import_id, deployment, requested_tenant, provider_code, source_object_hash,
        source_object_reference, import_idempotency_key, requested_actor, requested_reason,
        request, requested_at
    );
    INSERT INTO billing.settlement_runs (
        id, deployment_id, tenant_id, provider_code, period_start, period_end,
        currency, actor_id, reason_code, request_id, started_at
    ) VALUES (
        settlement_run_id, deployment, requested_tenant, provider_code, period_start, period_end,
        currency, requested_actor, requested_reason, request, requested_at
    );
    RETURN false;
END;
$$;

CREATE FUNCTION billing.ingest_provider_cdr(
    requested_tenant uuid,
    cdr_id uuid,
    cdr_import_id uuid,
    settlement_run_id uuid,
    provider_code text,
    external_cdr_reference text,
    attempt_reference text,
    quoted_segments integer,
    reported_segments integer,
    reported_cost_minor bigint,
    currency text,
    source_record_hash bytea,
    occurred_at timestamptz,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_cdr_id uuid, difference_id uuid, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    existing billing.provider_cdrs%ROWTYPE;
    new_difference uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF provider_code !~ '^[a-z][a-z0-9_-]{1,31}$' OR btrim(external_cdr_reference) = ''
       OR btrim(attempt_reference) = '' OR quoted_segments <= 0 OR reported_segments <= 0
       OR reported_cost_minor < 0 OR octet_length(source_record_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid provider CDR';
    END IF;
    SELECT * INTO existing FROM billing.provider_cdrs
     WHERE tenant_id = requested_tenant
       AND provider_cdrs.provider_code = ingest_provider_cdr.provider_code
       AND provider_cdrs.external_cdr_reference = ingest_provider_cdr.external_cdr_reference;
    IF FOUND THEN
        IF existing.id <> cdr_id OR existing.source_record_hash <> ingest_provider_cdr.source_record_hash
           OR existing.attempt_reference <> ingest_provider_cdr.attempt_reference
           OR existing.reported_segments <> ingest_provider_cdr.reported_segments THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'CDR idempotency conflict';
        END IF;
        SELECT id INTO new_difference FROM billing.settlement_differences
         WHERE tenant_id = requested_tenant AND provider_cdr_id = existing.id
           AND difference_type = 'segment_mismatch';
        RETURN QUERY SELECT existing.id, new_difference, true;
        RETURN;
    END IF;
    PERFORM 1 FROM billing.settlement_runs
     WHERE tenant_id = requested_tenant AND id = settlement_run_id AND status = 'processing' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'settlement run is not open';
    END IF;
    INSERT INTO billing.provider_cdrs (
        id, deployment_id, tenant_id, cdr_import_id, settlement_run_id,
        provider_code, external_cdr_reference, attempt_reference, quoted_segments,
        reported_segments, reported_cost_minor, currency, source_record_hash,
        occurred_at, received_at
    ) VALUES (
        cdr_id, deployment, requested_tenant, cdr_import_id, settlement_run_id,
        provider_code, external_cdr_reference, attempt_reference, quoted_segments,
        reported_segments, reported_cost_minor, currency, source_record_hash,
        occurred_at, requested_at
    );
    IF quoted_segments <> reported_segments THEN
        new_difference := extensions.gen_random_uuid();
        INSERT INTO billing.settlement_differences (
            id, deployment_id, tenant_id, settlement_run_id, provider_cdr_id,
            attempt_reference, difference_type, expected_segments, actual_segments,
            delta_segments, currency
        ) VALUES (
            new_difference, deployment, requested_tenant, settlement_run_id, cdr_id,
            attempt_reference, 'segment_mismatch', quoted_segments, reported_segments,
            reported_segments - quoted_segments, currency
        );
    END IF;
    UPDATE billing.cdr_imports
       SET record_count = record_count + 1, accepted_count = accepted_count + 1,
           difference_count = difference_count + CASE WHEN new_difference IS NULL THEN 0 ELSE 1 END
     WHERE tenant_id = requested_tenant AND id = cdr_import_id;
    UPDATE billing.settlement_runs
       SET reported_minor = reported_minor + reported_cost_minor,
           difference_count = difference_count + CASE WHEN new_difference IS NULL THEN 0 ELSE 1 END
     WHERE tenant_id = requested_tenant AND id = settlement_run_id;
    RETURN QUERY SELECT cdr_id, new_difference, false;
END;
$$;

CREATE FUNCTION reporting.export_enqueue(
    requested_tenant uuid,
    export_job_id uuid,
    report_code text,
    export_format text,
    filters jsonb,
    idempotency_key text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_job_id uuid, status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing reporting.export_jobs%ROWTYPE;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF report_code !~ '^[a-z][a-z0-9_]{1,62}$'
       OR export_format NOT IN ('csv', 'xlsx', 'pdf', 'parquet')
       OR jsonb_typeof(filters) <> 'object' OR btrim(idempotency_key) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid export job';
    END IF;
    SELECT * INTO existing FROM reporting.export_jobs
     WHERE tenant_id = requested_tenant AND export_jobs.idempotency_key = export_enqueue.idempotency_key;
    IF FOUND THEN
        IF existing.id <> export_job_id OR existing.report_code <> export_enqueue.report_code
           OR existing.format <> export_format OR existing.filters <> export_enqueue.filters THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'export idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, existing.status, true;
        RETURN;
    END IF;
    INSERT INTO reporting.export_jobs (
        id, deployment_id, tenant_id, report_code, format, filters,
        idempotency_key, requested_by, request_reason, request_id, requested_at
    ) VALUES (
        export_job_id, deployment, requested_tenant, report_code, export_format, filters,
        idempotency_key, requested_actor, requested_reason, request, requested_at
    );
    RETURN QUERY SELECT export_job_id, 'pending'::text, false;
END;
$$;

CREATE FUNCTION reporting.export_claim(
    requested_tenant uuid,
    worker_actor uuid,
    worker_reason text,
    claim_at timestamptz
)
RETURNS TABLE(job_id uuid, report_code text, format text, filters jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    selected_id uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, worker_actor, worker_reason, claim_at);
    SELECT export.id INTO selected_id FROM reporting.export_jobs AS export
     WHERE export.tenant_id = requested_tenant AND export.status = 'pending'
     ORDER BY export.requested_at, export.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF selected_id IS NULL THEN
        RETURN;
    END IF;
    UPDATE reporting.export_jobs
       SET status = 'running', claimed_by = worker_actor, claimed_at = claim_at
     WHERE tenant_id = requested_tenant AND id = selected_id;
    RETURN QUERY
        SELECT export.id, export.report_code, export.format, export.filters
          FROM reporting.export_jobs AS export
         WHERE export.tenant_id = requested_tenant AND export.id = selected_id;
END;
$$;

CREATE FUNCTION reporting.export_complete(
    requested_tenant uuid,
    requested_export_job_id uuid,
    requested_object_id uuid,
    requested_content_hash bytea,
    requested_delivery_token_hash bytea,
    worker_actor uuid,
    worker_reason text,
    completion_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    job reporting.export_jobs%ROWTYPE;
    object_hash bytea;
    object_state text;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, worker_actor, worker_reason, completion_at);
    SELECT * INTO job FROM reporting.export_jobs
     WHERE tenant_id = requested_tenant AND id = requested_export_job_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'export job not found';
    END IF;
    IF job.status = 'completed' THEN
        IF job.result_object_id = requested_object_id AND job.result_content_hash = requested_content_hash
           AND job.delivery_token_hash = requested_delivery_token_hash THEN
            RETURN true;
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'export completion idempotency conflict';
    END IF;
    IF job.status <> 'running' OR job.claimed_by <> worker_actor
       OR octet_length(requested_content_hash) <> 32 OR octet_length(requested_delivery_token_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'export job cannot complete';
    END IF;
    SELECT content_sha256, state INTO object_hash, object_state FROM objectstore.objects
     WHERE tenant_id = requested_tenant AND id = requested_object_id;
    IF NOT FOUND OR object_state <> 'available' OR object_hash <> requested_content_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'export object/hash mismatch';
    END IF;
    UPDATE reporting.export_jobs
           SET status = 'completed', result_object_id = requested_object_id,
           result_content_hash = requested_content_hash, delivery_token_hash = requested_delivery_token_hash,
           completed_at = completion_at
     WHERE tenant_id = requested_tenant AND id = requested_export_job_id;
    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION
    billing.settlement_open(uuid, uuid, uuid, text, timestamptz, timestamptz, text, bytea, text, text, uuid, text, timestamptz),
    billing.ingest_provider_cdr(uuid, uuid, uuid, uuid, text, text, text, integer, integer, bigint, text, bytea, timestamptz, uuid, text, timestamptz),
    reporting.export_enqueue(uuid, uuid, text, text, jsonb, text, uuid, text, timestamptz),
    reporting.export_claim(uuid, uuid, text, timestamptz),
    reporting.export_complete(uuid, uuid, uuid, bytea, bytea, uuid, text, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;

RESET ROLE;
REVOKE CREATE ON SCHEMA billing, reporting FROM app_authz_definer;

GRANT USAGE ON SCHEMA reporting TO svc_billing, svc_archive;
GRANT EXECUTE ON FUNCTION
    billing.settlement_open(uuid, uuid, uuid, text, timestamptz, timestamptz, text, bytea, text, text, uuid, text, timestamptz),
    billing.ingest_provider_cdr(uuid, uuid, uuid, uuid, text, text, text, integer, integer, bigint, text, bytea, timestamptz, uuid, text, timestamptz),
    reporting.export_enqueue(uuid, uuid, text, text, jsonb, text, uuid, text, timestamptz)
    TO svc_billing;
GRANT EXECUTE ON FUNCTION
    reporting.export_claim(uuid, uuid, text, timestamptz),
    reporting.export_complete(uuid, uuid, uuid, bytea, bytea, uuid, text, timestamptz)
    TO svc_archive;

REVOKE REFERENCES ON TABLE objectstore.objects FROM owner_reporting;
REVOKE USAGE ON SCHEMA objectstore FROM owner_reporting;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_billing, owner_reporting;
REVOKE USAGE ON SCHEMA platform FROM owner_billing, owner_reporting;

COMMIT;
