BEGIN;

-- Temporary cross-owner FK privileges.  They are revoked at the end of this
-- migration; runtime roles never receive REFERENCES or ownership.
GRANT USAGE ON SCHEMA platform TO owner_private;
GRANT REFERENCES ON TABLE platform.tenants TO owner_private, owner_iam;

SET LOCAL ROLE owner_private;

CREATE TABLE objectstore.objects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    bucket text NOT NULL,
    category text NOT NULL,
    object_key text GENERATED ALWAYS AS (
        tenant_id::text || '/' || category || '/' || id::text
    ) STORED,
    declared_mime text,
    detected_mime text,
    byte_size bigint,
    content_sha256 bytea,
    scan_status text NOT NULL DEFAULT 'pending',
    state text NOT NULL DEFAULT 'upload_pending',
    encryption_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    retention_until timestamptz,
    legal_hold boolean NOT NULL DEFAULT false,
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT objects_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT objects_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT objects_bucket_key_uidx UNIQUE (bucket, object_key),
    CONSTRAINT objects_bucket_allowlist CHECK (bucket IN (
        'tenant-documents', 'imports-quarantine', 'exports',
        'kep-evidence', 'audit-evidence', 'branding'
    )),
    CONSTRAINT objects_category_format CHECK (category ~ '^[a-z][a-z0-9_-]{1,62}$'),
    CONSTRAINT objects_declared_mime_format CHECK (
        declared_mime IS NULL OR declared_mime ~ '^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$'
    ),
    CONSTRAINT objects_detected_mime_format CHECK (
        detected_mime IS NULL OR detected_mime ~ '^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$'
    ),
    CONSTRAINT objects_size_nonnegative CHECK (byte_size IS NULL OR byte_size >= 0),
    CONSTRAINT objects_hash_length CHECK (content_sha256 IS NULL OR octet_length(content_sha256) = 32),
    CONSTRAINT objects_scan_status CHECK (scan_status IN ('pending', 'clean', 'infected', 'error')),
    CONSTRAINT objects_state CHECK (state IN (
        'upload_pending', 'quarantined', 'available', 'rejected', 'deleted'
    )),
    CONSTRAINT objects_encryption_object CHECK (jsonb_typeof(encryption_metadata) = 'object'),
    CONSTRAINT objects_available_is_verified CHECK (
        state <> 'available'
        OR (scan_status = 'clean' AND detected_mime IS NOT NULL
            AND byte_size IS NOT NULL AND content_sha256 IS NOT NULL)
    ),
    CONSTRAINT objects_retention_after_creation CHECK (
        retention_until IS NULL OR retention_until > created_at
    )
);

CREATE INDEX objects_tenant_state_idx ON objectstore.objects (tenant_id, state, created_at DESC, id);
CREATE INDEX objects_scan_queue_idx ON objectstore.objects (scan_status, created_at, id)
    WHERE state = 'quarantined';
CREATE INDEX objects_retention_idx ON objectstore.objects (retention_until, id)
    WHERE retention_until IS NOT NULL AND NOT legal_hold;

CREATE TABLE objectstore.scan_results (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    object_id uuid NOT NULL,
    engine text NOT NULL,
    engine_version text NOT NULL,
    signature_version text NOT NULL,
    result text NOT NULL,
    result_code text NOT NULL,
    scanned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT scan_results_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT scan_results_object_same_tenant_fk FOREIGN KEY (tenant_id, object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT scan_results_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT scan_results_engine_nonempty CHECK (btrim(engine) <> ''),
    CONSTRAINT scan_results_engine_version_nonempty CHECK (btrim(engine_version) <> ''),
    CONSTRAINT scan_results_signature_version_nonempty CHECK (btrim(signature_version) <> ''),
    CONSTRAINT scan_results_result CHECK (result IN ('clean', 'infected', 'error')),
    CONSTRAINT scan_results_code_format CHECK (result_code ~ '^[a-z][a-z0-9_]{1,62}$')
);
CREATE INDEX scan_results_object_time_idx
    ON objectstore.scan_results (tenant_id, object_id, scanned_at DESC, id);

CREATE TABLE objectstore.signed_url_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    object_id uuid,
    requested_key_hash bytea NOT NULL,
    operation text NOT NULL,
    actor_type text NOT NULL,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    outcome text NOT NULL,
    expires_at timestamptz,
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id uuid,
    CONSTRAINT signed_url_requests_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT signed_url_requests_object_same_tenant_fk FOREIGN KEY (tenant_id, object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT signed_url_requests_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT signed_url_requests_key_hash_length CHECK (octet_length(requested_key_hash) = 32),
    CONSTRAINT signed_url_requests_operation CHECK (operation IN ('upload', 'download')),
    CONSTRAINT signed_url_requests_actor_type CHECK (actor_type IN ('user', 'service_account', 'operator')),
    CONSTRAINT signed_url_requests_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT signed_url_requests_outcome CHECK (outcome IN ('allowed', 'denied')),
    CONSTRAINT signed_url_requests_allowed_shape CHECK (
        outcome <> 'allowed' OR (object_id IS NOT NULL AND expires_at > requested_at)
    ),
    CONSTRAINT signed_url_requests_expiry_cap CHECK (
        expires_at IS NULL OR expires_at <= requested_at + interval '15 minutes'
    )
);
CREATE INDEX signed_url_requests_actor_time_idx
    ON objectstore.signed_url_requests (tenant_id, actor_id, requested_at DESC, id);
CREATE INDEX signed_url_requests_request_idx
    ON objectstore.signed_url_requests (request_id) WHERE request_id IS NOT NULL;

ALTER TABLE objectstore.objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE objectstore.objects FORCE ROW LEVEL SECURITY;
ALTER TABLE objectstore.scan_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE objectstore.scan_results FORCE ROW LEVEL SECURITY;
ALTER TABLE objectstore.signed_url_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE objectstore.signed_url_requests FORCE ROW LEVEL SECURITY;

COMMENT ON COLUMN objectstore.objects.object_key IS
    'Database-derived tenant_id/category/uuid key; callers cannot supply or rewrite the tenant prefix';
COMMENT ON TABLE objectstore.signed_url_requests IS
    'Append-only authorization evidence; the signed URL and raw foreign key are never persisted';

RESET ROLE;

GRANT USAGE ON SCHEMA objectstore TO owner_platform;
GRANT REFERENCES ON TABLE objectstore.objects TO owner_platform;

SET LOCAL ROLE owner_platform;

CREATE TABLE onboarding.applications (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    source text NOT NULL,
    company_identity_token bytea NOT NULL,
    requested_services text[] NOT NULL,
    risk_score numeric(5,2) NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'draft',
    created_by uuid NOT NULL,
    submitted_at timestamptz,
    decided_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT applications_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT applications_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT applications_source CHECK (source IN ('portal', 'kep', 'operator')),
    CONSTRAINT applications_company_token_length CHECK (octet_length(company_identity_token) = 32),
    CONSTRAINT applications_services_nonempty CHECK (
        cardinality(requested_services) > 0 AND array_position(requested_services, NULL) IS NULL
    ),
    CONSTRAINT applications_services_allowlist CHECK (
        requested_services <@ ARRAY['sms', 'otp', 'api', 'smpp', 'reseller']::text[]
    ),
    CONSTRAINT applications_risk_score CHECK (risk_score >= 0 AND risk_score <= 100),
    CONSTRAINT applications_status CHECK (status IN (
        'draft', 'submitted', 'under_review', 'correction_required',
        'approved', 'rejected', 'cancelled'
    )),
    CONSTRAINT applications_submission_shape CHECK (
        status = 'draft' OR submitted_at IS NOT NULL
    ),
    CONSTRAINT applications_decision_shape CHECK (
        status NOT IN ('approved', 'rejected') OR decided_at IS NOT NULL
    )
);
CREATE INDEX applications_tenant_status_idx
    ON onboarding.applications (tenant_id, status, updated_at DESC, id);
CREATE UNIQUE INDEX applications_one_open_uidx ON onboarding.applications (tenant_id)
    WHERE status IN ('draft', 'submitted', 'under_review', 'correction_required', 'approved');

CREATE TABLE onboarding.application_documents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    object_id uuid NOT NULL,
    document_type text NOT NULL,
    content_sha256 bytea NOT NULL,
    detected_mime text NOT NULL,
    scan_status text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT application_documents_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_documents_application_same_tenant_fk FOREIGN KEY (tenant_id, application_id)
        REFERENCES onboarding.applications (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_documents_object_same_tenant_fk FOREIGN KEY (tenant_id, object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_documents_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT application_documents_type CHECK (document_type IN (
        'trade_registry', 'tax_certificate', 'signature_circular',
        'authority_document', 'kep_evidence', 'contract', 'other'
    )),
    CONSTRAINT application_documents_hash_length CHECK (octet_length(content_sha256) = 32),
    CONSTRAINT application_documents_mime_format CHECK (
        detected_mime ~ '^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$'
    ),
    CONSTRAINT application_documents_scan_clean CHECK (scan_status = 'clean'),
    CONSTRAINT application_documents_object_once UNIQUE (tenant_id, application_id, object_id)
);
CREATE INDEX application_documents_application_idx
    ON onboarding.application_documents (tenant_id, application_id, created_at, id);

CREATE TABLE onboarding.reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    reviewer_actor_id uuid NOT NULL,
    decision text NOT NULL,
    reason_code text NOT NULL,
    reason_text text NOT NULL,
    policy_version text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT reviews_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT reviews_application_same_tenant_fk FOREIGN KEY (tenant_id, application_id)
        REFERENCES onboarding.applications (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT reviews_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT reviews_decision CHECK (decision IN ('start_review', 'request_correction', 'approve', 'reject')),
    CONSTRAINT reviews_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT reviews_reason_nonempty CHECK (btrim(reason_text) <> '' AND char_length(reason_text) <= 1000),
    CONSTRAINT reviews_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT reviews_request_uidx UNIQUE (request_id)
);
CREATE INDEX reviews_application_time_idx
    ON onboarding.reviews (tenant_id, application_id, created_at DESC, id);

CREATE TABLE onboarding.contracts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    object_id uuid NOT NULL,
    contract_version text NOT NULL,
    dpa_version text NOT NULL,
    signature_manifest_sha256 bytea NOT NULL,
    tsa_evidence_sha256 bytea NOT NULL,
    status text NOT NULL DEFAULT 'pending_signature',
    signed_at timestamptz,
    valid_from timestamptz,
    valid_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT contracts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT contracts_application_same_tenant_fk FOREIGN KEY (tenant_id, application_id)
        REFERENCES onboarding.applications (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT contracts_object_same_tenant_fk FOREIGN KEY (tenant_id, object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT contracts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT contracts_version_nonempty CHECK (btrim(contract_version) <> '' AND btrim(dpa_version) <> ''),
    CONSTRAINT contracts_manifest_hash_length CHECK (octet_length(signature_manifest_sha256) = 32),
    CONSTRAINT contracts_tsa_hash_length CHECK (octet_length(tsa_evidence_sha256) = 32),
    CONSTRAINT contracts_status CHECK (status IN ('pending_signature', 'active', 'expired', 'terminated')),
    CONSTRAINT contracts_active_shape CHECK (
        status <> 'active' OR (signed_at IS NOT NULL AND valid_from IS NOT NULL)
    ),
    CONSTRAINT contracts_valid_window CHECK (valid_until IS NULL OR valid_until > valid_from)
);
CREATE INDEX contracts_tenant_status_idx
    ON onboarding.contracts (tenant_id, status, valid_until, id);
CREATE UNIQUE INDEX contracts_one_active_uidx ON onboarding.contracts (tenant_id)
    WHERE status = 'active';

CREATE TABLE onboarding.kyc_checks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    check_type text NOT NULL,
    provider text NOT NULL,
    result text NOT NULL,
    result_code text NOT NULL,
    evidence_object_id uuid,
    checked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT kyc_checks_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT kyc_checks_application_same_tenant_fk FOREIGN KEY (tenant_id, application_id)
        REFERENCES onboarding.applications (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT kyc_checks_evidence_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT kyc_checks_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT kyc_checks_type CHECK (check_type IN ('tax', 'mersis', 'kep', 'manual')),
    CONSTRAINT kyc_checks_provider_nonempty CHECK (btrim(provider) <> ''),
    CONSTRAINT kyc_checks_result CHECK (result IN ('passed', 'failed', 'inconclusive', 'error')),
    CONSTRAINT kyc_checks_result_code_format CHECK (result_code ~ '^[a-z][a-z0-9_]{1,62}$')
);
CREATE INDEX kyc_checks_application_idx
    ON onboarding.kyc_checks (tenant_id, application_id, check_type, checked_at DESC, id);

CREATE TABLE onboarding.application_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    from_status text,
    to_status text NOT NULL,
    actor_type text NOT NULL,
    actor_id uuid,
    reason_code text,
    request_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT application_events_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_events_application_same_tenant_fk FOREIGN KEY (tenant_id, application_id)
        REFERENCES onboarding.applications (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_events_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT application_events_actor_type CHECK (actor_type IN ('user', 'service_account', 'system', 'operator')),
    CONSTRAINT application_events_reason_format CHECK (
        reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{1,62}$'
    )
);
CREATE INDEX application_events_application_time_idx
    ON onboarding.application_events (tenant_id, application_id, occurred_at, id);

CREATE TABLE compliance.sender_headers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    normalized_value text NOT NULL,
    display_value text NOT NULL,
    evidence_object_id uuid,
    status text NOT NULL DEFAULT 'draft',
    created_by uuid NOT NULL,
    submitted_at timestamptz,
    decided_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT sender_headers_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT sender_headers_evidence_same_tenant_fk FOREIGN KEY (tenant_id, evidence_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT sender_headers_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT sender_headers_normalized_format CHECK (normalized_value ~ '^[A-Z0-9]{3,11}$'),
    CONSTRAINT sender_headers_display_nonempty CHECK (btrim(display_value) <> ''),
    CONSTRAINT sender_headers_status CHECK (status IN (
        'draft', 'submitted', 'under_review', 'correction_required',
        'approved', 'rejected', 'suspended'
    )),
    CONSTRAINT sender_headers_submission_shape CHECK (status = 'draft' OR submitted_at IS NOT NULL),
    CONSTRAINT sender_headers_decision_shape CHECK (
        status NOT IN ('approved', 'rejected') OR decided_at IS NOT NULL
    ),
    CONSTRAINT sender_headers_tenant_value_uidx UNIQUE (tenant_id, normalized_value)
);
CREATE UNIQUE INDEX sender_headers_approved_global_uidx
    ON compliance.sender_headers (normalized_value) WHERE status = 'approved';
CREATE INDEX sender_headers_tenant_status_idx
    ON compliance.sender_headers (tenant_id, status, updated_at DESC, id);

CREATE TABLE compliance.header_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    header_id uuid NOT NULL,
    reviewer_actor_id uuid NOT NULL,
    decision text NOT NULL,
    reason_code text NOT NULL,
    reason_text text NOT NULL,
    policy_version text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT header_reviews_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT header_reviews_header_same_tenant_fk FOREIGN KEY (tenant_id, header_id)
        REFERENCES compliance.sender_headers (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT header_reviews_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT header_reviews_decision CHECK (decision IN ('start_review', 'request_correction', 'approve', 'reject', 'suspend')),
    CONSTRAINT header_reviews_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT header_reviews_reason_nonempty CHECK (btrim(reason_text) <> '' AND char_length(reason_text) <= 1000),
    CONSTRAINT header_reviews_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT header_reviews_request_uidx UNIQUE (request_id)
);
CREATE INDEX header_reviews_header_time_idx
    ON compliance.header_reviews (tenant_id, header_id, created_at DESC, id);

CREATE TABLE compliance.verified_domains (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    normalized_domain text NOT NULL,
    verification_method text NOT NULL,
    challenge_token_hash bytea NOT NULL,
    verification_status text NOT NULL DEFAULT 'pending',
    status text NOT NULL DEFAULT 'draft',
    verified_at timestamptz,
    created_by uuid NOT NULL,
    submitted_at timestamptz,
    decided_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT verified_domains_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT verified_domains_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT verified_domains_domain_format CHECK (
        normalized_domain = lower(normalized_domain)
        AND normalized_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    ),
    CONSTRAINT verified_domains_method CHECK (verification_method IN ('dns_txt', 'well_known_file')),
    CONSTRAINT verified_domains_token_hash_length CHECK (octet_length(challenge_token_hash) = 32),
    CONSTRAINT verified_domains_verification_status CHECK (verification_status IN ('pending', 'verified', 'failed', 'expired')),
    CONSTRAINT verified_domains_status CHECK (status IN (
        'draft', 'submitted', 'under_review', 'correction_required',
        'approved', 'rejected', 'suspended'
    )),
    CONSTRAINT verified_domains_verified_shape CHECK (
        verification_status <> 'verified' OR verified_at IS NOT NULL
    ),
    CONSTRAINT verified_domains_approved_shape CHECK (
        status <> 'approved' OR (verification_status = 'verified' AND decided_at IS NOT NULL)
    ),
    CONSTRAINT verified_domains_tenant_domain_uidx UNIQUE (tenant_id, normalized_domain)
);
CREATE UNIQUE INDEX verified_domains_approved_global_uidx
    ON compliance.verified_domains (normalized_domain) WHERE status = 'approved';
CREATE INDEX verified_domains_tenant_status_idx
    ON compliance.verified_domains (tenant_id, status, verification_status, id);

CREATE TABLE compliance.domain_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    domain_id uuid NOT NULL,
    reviewer_actor_id uuid NOT NULL,
    decision text NOT NULL,
    reason_code text NOT NULL,
    reason_text text NOT NULL,
    policy_version text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT domain_reviews_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT domain_reviews_domain_same_tenant_fk FOREIGN KEY (tenant_id, domain_id)
        REFERENCES compliance.verified_domains (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT domain_reviews_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT domain_reviews_decision CHECK (decision IN ('start_review', 'request_correction', 'approve', 'reject', 'suspend')),
    CONSTRAINT domain_reviews_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT domain_reviews_reason_nonempty CHECK (btrim(reason_text) <> '' AND char_length(reason_text) <= 1000),
    CONSTRAINT domain_reviews_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT domain_reviews_request_uidx UNIQUE (request_id)
);
CREATE INDEX domain_reviews_domain_time_idx
    ON compliance.domain_reviews (tenant_id, domain_id, created_at DESC, id);

ALTER TABLE onboarding.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.applications FORCE ROW LEVEL SECURITY;
ALTER TABLE onboarding.application_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.application_documents FORCE ROW LEVEL SECURITY;
ALTER TABLE onboarding.reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.reviews FORCE ROW LEVEL SECURITY;
ALTER TABLE onboarding.contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.contracts FORCE ROW LEVEL SECURITY;
ALTER TABLE onboarding.kyc_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.kyc_checks FORCE ROW LEVEL SECURITY;
ALTER TABLE onboarding.application_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding.application_events FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.sender_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.sender_headers FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.header_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.header_reviews FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.verified_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.verified_domains FORCE ROW LEVEL SECURITY;
ALTER TABLE compliance.domain_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance.domain_reviews FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE onboarding.reviews IS 'Append-only operator decisions; actor, reason, policy version, and request ID are mandatory';
COMMENT ON TABLE onboarding.application_events IS 'Append-only workflow history; no document body or raw company identifier is permitted';
COMMENT ON TABLE compliance.header_reviews IS 'Append-only platform-operator sender-header decisions';
COMMENT ON TABLE compliance.domain_reviews IS 'Append-only platform-operator domain decisions';

RESET ROLE;

REVOKE REFERENCES ON TABLE objectstore.objects FROM owner_platform;
REVOKE USAGE ON SCHEMA objectstore FROM owner_platform;
REVOKE REFERENCES ON TABLE platform.tenants FROM owner_private, owner_iam;
REVOKE USAGE ON SCHEMA platform FROM owner_private;

COMMIT;
