BEGIN;

GRANT REFERENCES ON TABLE platform.tenants TO owner_iam;
GRANT USAGE ON SCHEMA objectstore TO owner_iam;
GRANT REFERENCES ON TABLE objectstore.objects TO owner_iam;

SET LOCAL ROLE owner_iam;

CREATE TABLE contacts.custom_field_definitions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    field_key text NOT NULL,
    display_name text NOT NULL,
    data_type text NOT NULL,
    validation_rules jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'active',
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT custom_fields_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT custom_fields_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT custom_fields_key_uidx UNIQUE (tenant_id, field_key),
    CONSTRAINT custom_fields_key_format CHECK (field_key ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT custom_fields_display_nonempty CHECK (btrim(display_name) <> ''),
    CONSTRAINT custom_fields_data_type CHECK (data_type IN ('text', 'number', 'boolean', 'date', 'enum')),
    CONSTRAINT custom_fields_validation_object CHECK (jsonb_typeof(validation_rules) = 'object'),
    CONSTRAINT custom_fields_status CHECK (status IN ('active', 'retired'))
);
CREATE INDEX custom_fields_tenant_status_idx
    ON contacts.custom_field_definitions (tenant_id, status, field_key);

CREATE TABLE contacts.contacts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    msisdn_ciphertext jsonb NOT NULL,
    msisdn_token bytea NOT NULL,
    first_name_ciphertext jsonb,
    last_name_ciphertext jsonb,
    attributes_ciphertext jsonb NOT NULL DEFAULT '{}'::jsonb,
    source text NOT NULL DEFAULT 'manual',
    status text NOT NULL DEFAULT 'active',
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT contacts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT contacts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT contacts_msisdn_uidx UNIQUE (tenant_id, msisdn_token),
    CONSTRAINT contacts_msisdn_ciphertext_object CHECK (jsonb_typeof(msisdn_ciphertext) = 'object'),
    CONSTRAINT contacts_msisdn_token_length CHECK (octet_length(msisdn_token) = 32),
    CONSTRAINT contacts_first_name_ciphertext_object CHECK (
        first_name_ciphertext IS NULL OR jsonb_typeof(first_name_ciphertext) = 'object'
    ),
    CONSTRAINT contacts_last_name_ciphertext_object CHECK (
        last_name_ciphertext IS NULL OR jsonb_typeof(last_name_ciphertext) = 'object'
    ),
    CONSTRAINT contacts_attributes_ciphertext_object CHECK (jsonb_typeof(attributes_ciphertext) = 'object'),
    CONSTRAINT contacts_source CHECK (source IN ('manual', 'csv', 'xlsx', 'api', 'sync')),
    CONSTRAINT contacts_status CHECK (status IN ('active', 'suppressed', 'deleted'))
);
CREATE INDEX contacts_tenant_status_idx ON contacts.contacts (tenant_id, status, updated_at DESC, id);

CREATE TABLE contacts.lists (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    name_normalized text NOT NULL,
    description text,
    status text NOT NULL DEFAULT 'active',
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT lists_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT lists_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT lists_name_uidx UNIQUE (tenant_id, name_normalized),
    CONSTRAINT lists_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT lists_name_normalized CHECK (name_normalized = lower(btrim(name_normalized)) AND btrim(name_normalized) <> ''),
    CONSTRAINT lists_status CHECK (status IN ('active', 'archived'))
);
CREATE INDEX lists_tenant_status_idx ON contacts.lists (tenant_id, status, updated_at DESC, id);

CREATE TABLE contacts.list_members (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    list_id uuid NOT NULL,
    contact_id uuid NOT NULL,
    added_by uuid,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT list_members_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT list_members_list_same_tenant_fk FOREIGN KEY (tenant_id, list_id)
        REFERENCES contacts.lists (tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT list_members_contact_same_tenant_fk FOREIGN KEY (tenant_id, contact_id)
        REFERENCES contacts.contacts (tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT list_members_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT list_members_pair_uidx UNIQUE (tenant_id, list_id, contact_id)
);
CREATE INDEX list_members_contact_idx ON contacts.list_members (tenant_id, contact_id, list_id);

CREATE TABLE contacts.tags (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    name_normalized text NOT NULL,
    color text,
    status text NOT NULL DEFAULT 'active',
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT tags_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT tags_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT tags_name_uidx UNIQUE (tenant_id, name_normalized),
    CONSTRAINT tags_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT tags_name_normalized CHECK (name_normalized = lower(btrim(name_normalized)) AND btrim(name_normalized) <> ''),
    CONSTRAINT tags_color_format CHECK (color IS NULL OR color ~ '^#[0-9A-Fa-f]{6}$'),
    CONSTRAINT tags_status CHECK (status IN ('active', 'retired'))
);
CREATE INDEX tags_tenant_status_idx ON contacts.tags (tenant_id, status, name_normalized);

CREATE TABLE contacts.contact_tags (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    contact_id uuid NOT NULL,
    tag_id uuid NOT NULL,
    added_by uuid,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT contact_tags_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT contact_tags_contact_same_tenant_fk FOREIGN KEY (tenant_id, contact_id)
        REFERENCES contacts.contacts (tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT contact_tags_tag_same_tenant_fk FOREIGN KEY (tenant_id, tag_id)
        REFERENCES contacts.tags (tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT contact_tags_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT contact_tags_pair_uidx UNIQUE (tenant_id, contact_id, tag_id)
);
CREATE INDEX contact_tags_tag_idx ON contacts.contact_tags (tenant_id, tag_id, contact_id);

CREATE TABLE contacts.suppressions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    msisdn_token bytea NOT NULL,
    reason_code text NOT NULL,
    source text NOT NULL,
    evidence_object_id uuid,
    starts_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz,
    lifted_at timestamptz,
    created_by uuid,
    lifted_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT suppressions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT suppressions_evidence_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT suppressions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT suppressions_msisdn_token_length CHECK (octet_length(msisdn_token) = 32),
    CONSTRAINT suppressions_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT suppressions_source CHECK (source IN ('manual', 'ret', 'iys', 'complaint', 'import', 'system')),
    CONSTRAINT suppressions_expiry_window CHECK (expires_at IS NULL OR expires_at > starts_at),
    CONSTRAINT suppressions_lift_window CHECK (lifted_at IS NULL OR lifted_at >= starts_at),
    CONSTRAINT suppressions_lift_actor CHECK (lifted_at IS NULL OR lifted_by IS NOT NULL)
);
CREATE UNIQUE INDEX suppressions_one_active_uidx
    ON contacts.suppressions (tenant_id, msisdn_token) WHERE lifted_at IS NULL;
CREATE INDEX suppressions_lookup_idx
    ON contacts.suppressions (tenant_id, msisdn_token, expires_at) WHERE lifted_at IS NULL;

CREATE TABLE contacts.import_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    source_object_id uuid NOT NULL,
    preview_object_id uuid,
    error_report_object_id uuid,
    format text NOT NULL,
    status text NOT NULL DEFAULT 'uploaded',
    mapping jsonb NOT NULL DEFAULT '{}'::jsonb,
    duplicate_policy text NOT NULL DEFAULT 'skip',
    total_rows bigint NOT NULL DEFAULT 0,
    accepted_rows bigint NOT NULL DEFAULT 0,
    rejected_rows bigint NOT NULL DEFAULT 0,
    duplicate_rows bigint NOT NULL DEFAULT 0,
    created_by uuid NOT NULL,
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT import_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT import_jobs_source_same_tenant_fk FOREIGN KEY (tenant_id, source_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT import_jobs_preview_same_tenant_fk FOREIGN KEY (tenant_id, preview_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT import_jobs_error_report_same_tenant_fk FOREIGN KEY (tenant_id, error_report_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT import_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT import_jobs_format CHECK (format IN ('csv', 'xlsx')),
    CONSTRAINT import_jobs_status CHECK (status IN (
        'uploaded', 'previewing', 'mapping_required', 'ready', 'running',
        'completed', 'failed', 'cancelled'
    )),
    CONSTRAINT import_jobs_mapping_object CHECK (jsonb_typeof(mapping) = 'object'),
    CONSTRAINT import_jobs_duplicate_policy CHECK (duplicate_policy IN ('skip', 'update', 'reject')),
    CONSTRAINT import_jobs_counters_nonnegative CHECK (
        total_rows >= 0 AND accepted_rows >= 0 AND rejected_rows >= 0 AND duplicate_rows >= 0
    ),
    CONSTRAINT import_jobs_counter_bounds CHECK (
        accepted_rows <= total_rows
        AND rejected_rows <= total_rows
        AND duplicate_rows <= total_rows
        AND accepted_rows + rejected_rows <= total_rows
    ),
    CONSTRAINT import_jobs_running_shape CHECK (status <> 'running' OR started_at IS NOT NULL),
    CONSTRAINT import_jobs_terminal_shape CHECK (
        status NOT IN ('completed', 'failed', 'cancelled') OR completed_at IS NOT NULL
    )
);
CREATE INDEX import_jobs_tenant_status_idx
    ON contacts.import_jobs (tenant_id, status, created_at DESC, id);

CREATE TABLE contacts.import_errors (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    import_job_id uuid NOT NULL,
    row_number bigint NOT NULL,
    column_key text,
    error_code text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT import_errors_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT import_errors_job_same_tenant_fk FOREIGN KEY (tenant_id, import_job_id)
        REFERENCES contacts.import_jobs (tenant_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT import_errors_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT import_errors_row_positive CHECK (row_number > 0),
    CONSTRAINT import_errors_column_format CHECK (
        column_key IS NULL OR column_key ~ '^[a-z][a-z0-9_]{1,62}$'
    ),
    CONSTRAINT import_errors_code_format CHECK (error_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT import_errors_row_code_uidx UNIQUE (tenant_id, import_job_id, row_number, error_code)
);
CREATE INDEX import_errors_job_row_idx
    ON contacts.import_errors (tenant_id, import_job_id, row_number, id);

CREATE TABLE contacts.export_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    output_object_id uuid,
    format text NOT NULL,
    status text NOT NULL DEFAULT 'queued',
    filter_ast jsonb NOT NULL DEFAULT '{}'::jsonb,
    row_count bigint NOT NULL DEFAULT 0,
    created_by uuid NOT NULL,
    reason_code text NOT NULL,
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT export_jobs_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_jobs_output_same_tenant_fk FOREIGN KEY (tenant_id, output_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT export_jobs_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT export_jobs_format CHECK (format IN ('csv', 'xlsx', 'jsonl')),
    CONSTRAINT export_jobs_status CHECK (status IN ('queued', 'running', 'completed', 'failed', 'expired')),
    CONSTRAINT export_jobs_filter_object CHECK (jsonb_typeof(filter_ast) = 'object'),
    CONSTRAINT export_jobs_row_count_nonnegative CHECK (row_count >= 0),
    CONSTRAINT export_jobs_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT export_jobs_terminal_shape CHECK (
        status NOT IN ('completed', 'failed', 'expired') OR completed_at IS NOT NULL
    ),
    CONSTRAINT export_jobs_output_shape CHECK (
        status <> 'completed' OR output_object_id IS NOT NULL
    )
);
CREATE INDEX export_jobs_tenant_status_idx
    ON contacts.export_jobs (tenant_id, status, created_at DESC, id);

ALTER TABLE contacts.custom_field_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.custom_field_definitions FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.contacts FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.lists ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.lists FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.list_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.list_members FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.tags FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.contact_tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.contact_tags FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.suppressions ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.suppressions FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.import_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.import_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.import_errors ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.import_errors FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.export_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.export_jobs FORCE ROW LEVEL SECURITY;

COMMENT ON COLUMN contacts.contacts.msisdn_token IS
    'Tenant-purpose HMAC-SHA256 lookup token; raw MSISDN and reversible tokens are prohibited';
COMMENT ON COLUMN contacts.contacts.msisdn_ciphertext IS 'AES-256-GCM envelope metadata/ciphertext object; never logged';
COMMENT ON TABLE contacts.import_errors IS
    'PII-free row diagnostics only; raw rows remain encrypted in the import quarantine object';

RESET ROLE;

REVOKE REFERENCES ON TABLE objectstore.objects FROM owner_iam;
REVOKE USAGE ON SCHEMA objectstore FROM owner_iam;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_iam;

COMMIT;
