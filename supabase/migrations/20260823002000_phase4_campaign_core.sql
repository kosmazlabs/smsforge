BEGIN;

-- Phase 4 depends on 20260823001100: every object owner below is NOLOGIN,
-- NOINHERIT, NOSUPERUSER and NOBYPASSRLS. Cross-owner REFERENCES grants exist
-- only for this migration and are revoked before COMMIT.
GRANT USAGE ON SCHEMA platform TO owner_iam, owner_contacts, owner_campaign;
GRANT USAGE ON SCHEMA auth TO owner_iam;
GRANT REFERENCES ON TABLE platform.tenants TO owner_iam, owner_contacts, owner_campaign;
GRANT REFERENCES ON TABLE auth.users TO owner_iam;
GRANT USAGE ON SCHEMA contacts, compliance, iam TO owner_campaign;
GRANT REFERENCES ON TABLE contacts.contacts, compliance.sender_headers TO owner_campaign;

SET LOCAL ROLE owner_platform;

CREATE TABLE platform.tenant_settings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    timezone text NOT NULL DEFAULT 'Europe/Istanbul',
    quiet_start time without time zone NOT NULL DEFAULT time '21:00',
    quiet_end time without time zone NOT NULL DEFAULT time '09:00',
    default_transliteration boolean NOT NULL DEFAULT false,
    locale text NOT NULL DEFAULT 'tr-TR',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT tenant_settings_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT tenant_settings_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT tenant_settings_one_per_tenant UNIQUE (tenant_id),
    CONSTRAINT tenant_settings_timezone_nonempty CHECK (btrim(timezone) <> ''),
    CONSTRAINT tenant_settings_quiet_window CHECK (quiet_start <> quiet_end),
    CONSTRAINT tenant_settings_locale_format CHECK (locale ~ '^[a-z]{2}(?:-[A-Z]{2})?$')
);
CREATE INDEX tenant_settings_deployment_idx ON platform.tenant_settings (deployment_id, tenant_id);

CREATE TABLE platform.tenant_holidays (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    holiday_date date NOT NULL,
    name text NOT NULL,
    policy_version text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT tenant_holidays_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT tenant_holidays_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT tenant_holidays_date_uidx UNIQUE (tenant_id, holiday_date),
    CONSTRAINT tenant_holidays_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT tenant_holidays_policy_nonempty CHECK (btrim(policy_version) <> '')
);
CREATE INDEX tenant_holidays_lookup_idx ON platform.tenant_holidays (tenant_id, holiday_date);

CREATE TABLE platform.brands (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    normalized_name text NOT NULL,
    iys_code_token bytea,
    brand_code text NOT NULL,
    iys_secret_reference text,
    status text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT brands_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT brands_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT brands_code_uidx UNIQUE (tenant_id, brand_code),
    CONSTRAINT brands_name_uidx UNIQUE (tenant_id, normalized_name),
    CONSTRAINT brands_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT brands_name_normalized CHECK (normalized_name = lower(btrim(normalized_name)) AND btrim(normalized_name) <> ''),
    CONSTRAINT brands_iys_token_length CHECK (iys_code_token IS NULL OR octet_length(iys_code_token) = 32),
    CONSTRAINT brands_code_format CHECK (brand_code ~ '^[A-Z0-9][A-Z0-9_-]{1,31}$'),
    CONSTRAINT brands_secret_reference CHECK (
        iys_secret_reference IS NULL OR iys_secret_reference ~ '^vault://[a-z0-9/_-]{3,255}$'
    ),
    CONSTRAINT brands_status CHECK (status IN ('pending', 'active', 'suspended', 'retired'))
);
CREATE INDEX brands_tenant_status_idx ON platform.brands (tenant_id, status, id);

ALTER TABLE platform.tenant_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.tenant_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE platform.tenant_holidays ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.tenant_holidays FORCE ROW LEVEL SECURITY;
ALTER TABLE platform.brands ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.brands FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE platform.tenant_settings IS 'Tenant timezone and quiet-hours policy; legal TR gates are not configurable here';
COMMENT ON COLUMN platform.brands.iys_secret_reference IS 'Opaque Vault reference only; plaintext IYS credentials are prohibited';

RESET ROLE;

SET LOCAL ROLE owner_iam;

CREATE TABLE iam.esign_sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    auth_session_token bytea NOT NULL,
    method text NOT NULL,
    purpose text NOT NULL,
    payload_scope_hash bytea NOT NULL,
    certificate_fingerprint bytea NOT NULL,
    issuer_token bytea NOT NULL,
    serial_token bytea NOT NULL,
    ocsp_status text NOT NULL,
    tsa_hash bytea NOT NULL,
    ip_binding_token bytea NOT NULL,
    device_binding_token bytea NOT NULL,
    verified_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT esign_sessions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT esign_sessions_user_fk FOREIGN KEY (user_id)
        REFERENCES auth.users (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT esign_sessions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT esign_sessions_auth_scope_uidx UNIQUE (tenant_id, user_id, auth_session_token, payload_scope_hash),
    CONSTRAINT esign_sessions_method CHECK (method IN ('nes', 'mobile_signature')),
    CONSTRAINT esign_sessions_purpose CHECK (purpose IN ('message_send', 'campaign_send', 'api_key_send_authorization')),
    CONSTRAINT esign_sessions_token_lengths CHECK (
        octet_length(auth_session_token) = 32
        AND octet_length(payload_scope_hash) = 32
        AND octet_length(certificate_fingerprint) = 32
        AND octet_length(issuer_token) = 32
        AND octet_length(serial_token) = 32
        AND octet_length(tsa_hash) = 32
        AND octet_length(ip_binding_token) = 32
        AND octet_length(device_binding_token) = 32
    ),
    CONSTRAINT esign_sessions_ocsp_good CHECK (ocsp_status = 'good'),
    CONSTRAINT esign_sessions_window CHECK (
        expires_at > verified_at AND expires_at <= verified_at + interval '8 hours'
    ),
    CONSTRAINT esign_sessions_revoke_shape CHECK (
        (revoked_at IS NULL AND revoke_reason IS NULL)
        OR (revoked_at >= verified_at AND btrim(revoke_reason) <> '')
    )
);
CREATE INDEX esign_sessions_active_lookup_idx
    ON iam.esign_sessions (tenant_id, user_id, auth_session_token, expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE iam.esign_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.esign_sessions FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE iam.esign_sessions IS 'Durable, maximum-eight-hour NES/mobile-signature send authorization; login state is insufficient';
COMMENT ON COLUMN iam.esign_sessions.auth_session_token IS 'Purpose-specific SHA-256/HMAC token, never a raw auth session identifier';

RESET ROLE;

SET LOCAL ROLE owner_contacts;

CREATE TABLE contacts.segments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    status text NOT NULL DEFAULT 'draft',
    current_version integer NOT NULL DEFAULT 0,
    created_by uuid NOT NULL,
    archived_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT segments_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT segments_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT segments_name_uidx UNIQUE (tenant_id, name),
    CONSTRAINT segments_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT segments_status CHECK (status IN ('draft', 'active', 'archived')),
    CONSTRAINT segments_version_nonnegative CHECK (current_version >= 0),
    CONSTRAINT segments_archive_shape CHECK ((status = 'archived') = (archived_at IS NOT NULL))
);
CREATE INDEX segments_tenant_status_idx ON contacts.segments (tenant_id, status, id);

CREATE TABLE contacts.segment_versions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    segment_id uuid NOT NULL,
    version integer NOT NULL,
    rule_ast jsonb NOT NULL,
    rule_hash bytea NOT NULL,
    estimated_count bigint,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT segment_versions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT segment_versions_segment_same_tenant_fk FOREIGN KEY (tenant_id, segment_id)
        REFERENCES contacts.segments (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT segment_versions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT segment_versions_number_uidx UNIQUE (tenant_id, segment_id, version),
    CONSTRAINT segment_versions_version_positive CHECK (version > 0),
    CONSTRAINT segment_versions_ast_object CHECK (jsonb_typeof(rule_ast) = 'object'),
    CONSTRAINT segment_versions_rule_hash_length CHECK (octet_length(rule_hash) = 32),
    CONSTRAINT segment_versions_estimate_nonnegative CHECK (estimated_count IS NULL OR estimated_count >= 0)
);
CREATE INDEX segment_versions_segment_idx ON contacts.segment_versions (tenant_id, segment_id, version DESC);

ALTER TABLE contacts.segments ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.segments FORCE ROW LEVEL SECURITY;
ALTER TABLE contacts.segment_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE contacts.segment_versions FORCE ROW LEVEL SECURITY;

CREATE FUNCTION contacts.reject_segment_version_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'segment versions are immutable';
END;
$$;
REVOKE ALL ON FUNCTION contacts.reject_segment_version_mutation() FROM PUBLIC;
CREATE TRIGGER segment_versions_immutable
BEFORE UPDATE OR DELETE ON contacts.segment_versions
FOR EACH ROW EXECUTE FUNCTION contacts.reject_segment_version_mutation();

COMMENT ON TABLE contacts.segment_versions IS 'Immutable validated JSON rule AST; raw SQL is prohibited';

RESET ROLE;

-- These platform/contact objects were created above and are now FK targets.
GRANT REFERENCES ON TABLE platform.brands TO owner_campaign;
GRANT REFERENCES ON TABLE iam.esign_sessions TO owner_campaign;
GRANT REFERENCES ON TABLE contacts.segments, contacts.segment_versions TO owner_campaign;

SET LOCAL ROLE owner_campaign;

CREATE TABLE campaign.templates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    name text NOT NULL,
    message_class text NOT NULL,
    status text NOT NULL DEFAULT 'draft',
    current_version integer NOT NULL DEFAULT 0,
    created_by uuid NOT NULL,
    archived_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT templates_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT templates_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT templates_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT templates_name_uidx UNIQUE (tenant_id, name),
    CONSTRAINT templates_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT templates_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT templates_status CHECK (status IN ('draft', 'active', 'archived')),
    CONSTRAINT templates_version_nonnegative CHECK (current_version >= 0),
    CONSTRAINT templates_archive_shape CHECK ((status = 'archived') = (archived_at IS NOT NULL))
);
CREATE INDEX templates_tenant_status_idx ON campaign.templates (tenant_id, status, id);

CREATE TABLE campaign.template_versions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    template_id uuid NOT NULL,
    version integer NOT NULL,
    body_ciphertext jsonb NOT NULL,
    body_hash bytea NOT NULL,
    variable_schema jsonb NOT NULL DEFAULT '{}'::jsonb,
    message_class text NOT NULL,
    policy_version text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT template_versions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT template_versions_template_same_tenant_fk FOREIGN KEY (tenant_id, template_id)
        REFERENCES campaign.templates (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT template_versions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT template_versions_number_uidx UNIQUE (tenant_id, template_id, version),
    CONSTRAINT template_versions_version_positive CHECK (version > 0),
    CONSTRAINT template_versions_cipher_object CHECK (jsonb_typeof(body_ciphertext) = 'object'),
    CONSTRAINT template_versions_hash_length CHECK (octet_length(body_hash) = 32),
    CONSTRAINT template_versions_variables_object CHECK (jsonb_typeof(variable_schema) = 'object'),
    CONSTRAINT template_versions_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT template_versions_policy_nonempty CHECK (btrim(policy_version) <> '')
);
CREATE INDEX template_versions_template_idx ON campaign.template_versions (tenant_id, template_id, version DESC);

CREATE TABLE campaign.template_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    template_version_id uuid NOT NULL,
    decision text NOT NULL,
    reviewer_actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    reason_text text NOT NULL,
    policy_version text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT template_reviews_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT template_reviews_version_same_tenant_fk FOREIGN KEY (tenant_id, template_version_id)
        REFERENCES campaign.template_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT template_reviews_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT template_reviews_request_uidx UNIQUE (request_id),
    CONSTRAINT template_reviews_decision CHECK (decision IN ('submit', 'approve', 'reject', 'supersede')),
    CONSTRAINT template_reviews_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$'),
    CONSTRAINT template_reviews_reason_nonempty CHECK (btrim(reason_text) <> '' AND char_length(reason_text) <= 1000),
    CONSTRAINT template_reviews_policy_nonempty CHECK (btrim(policy_version) <> '')
);
CREATE INDEX template_reviews_version_idx ON campaign.template_reviews (tenant_id, template_version_id, created_at DESC, id);

CREATE TABLE campaign.campaigns (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    brand_id uuid NOT NULL,
    sender_header_id uuid NOT NULL,
    template_version_id uuid NOT NULL,
    authorization_session_id uuid NOT NULL,
    name text NOT NULL,
    message_class text NOT NULL,
    timezone text NOT NULL,
    state text NOT NULL DEFAULT 'draft',
    review_required boolean NOT NULL DEFAULT true,
    requested_rate_tps integer NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    created_by uuid NOT NULL,
    scheduled_at timestamptz,
    started_at timestamptz,
    completed_at timestamptz,
    paused_at timestamptz,
    cancelled_at timestamptz,
    archived_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT campaigns_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaigns_brand_same_tenant_fk FOREIGN KEY (tenant_id, brand_id)
        REFERENCES platform.brands (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaigns_header_same_tenant_fk FOREIGN KEY (tenant_id, sender_header_id)
        REFERENCES compliance.sender_headers (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaigns_template_version_same_tenant_fk FOREIGN KEY (tenant_id, template_version_id)
        REFERENCES campaign.template_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaigns_authorization_same_tenant_fk FOREIGN KEY (tenant_id, authorization_session_id)
        REFERENCES iam.esign_sessions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaigns_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT campaigns_tenant_id_campaign_uidx UNIQUE (tenant_id, id, deployment_id),
    CONSTRAINT campaigns_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT campaigns_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT campaigns_timezone_nonempty CHECK (btrim(timezone) <> ''),
    CONSTRAINT campaigns_state CHECK (state IN (
        'draft', 'previewing', 'ready_for_review', 'approved', 'scheduled',
        'reserving', 'running', 'paused', 'completed', 'cancelled', 'failed'
    )),
    CONSTRAINT campaigns_rate_positive CHECK (requested_rate_tps > 0 AND requested_rate_tps <= 8000),
    CONSTRAINT campaigns_version_positive CHECK (version > 0),
    CONSTRAINT campaigns_schedule_shape CHECK (state NOT IN ('scheduled', 'reserving', 'running', 'paused', 'completed') OR scheduled_at IS NOT NULL),
    CONSTRAINT campaigns_started_shape CHECK (state NOT IN ('running', 'paused', 'completed') OR started_at IS NOT NULL),
    CONSTRAINT campaigns_terminal_shape CHECK (
        (state <> 'completed' OR completed_at IS NOT NULL)
        AND (state <> 'cancelled' OR cancelled_at IS NOT NULL)
    ),
    CONSTRAINT campaigns_archive_terminal CHECK (
        archived_at IS NULL OR state IN ('completed', 'cancelled', 'failed')
    )
);
CREATE INDEX campaigns_tenant_state_idx ON campaign.campaigns (tenant_id, state, scheduled_at, id);

CREATE TABLE campaign.campaign_variants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    template_version_id uuid NOT NULL,
    name text NOT NULL,
    weight integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT campaign_variants_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaign_variants_campaign_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES campaign.campaigns (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaign_variants_template_same_tenant_fk FOREIGN KEY (tenant_id, template_version_id)
        REFERENCES campaign.template_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT campaign_variants_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT campaign_variants_campaign_id_uidx UNIQUE (tenant_id, campaign_id, id),
    CONSTRAINT campaign_variants_name_uidx UNIQUE (tenant_id, campaign_id, name),
    CONSTRAINT campaign_variants_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT campaign_variants_weight CHECK (weight > 0 AND weight <= 1000000)
);
CREATE INDEX campaign_variants_campaign_idx ON campaign.campaign_variants (tenant_id, campaign_id, id);

CREATE TABLE campaign.recipient_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    segment_version_id uuid NOT NULL,
    template_version_id uuid NOT NULL,
    policy_version text NOT NULL,
    price_version text NOT NULL,
    manifest_hash bytea NOT NULL,
    total_count bigint NOT NULL,
    eligible_count bigint NOT NULL,
    suppressed_count bigint NOT NULL,
    invalid_count bigint NOT NULL,
    finalized_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT recipient_snapshots_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshots_campaign_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES campaign.campaigns (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshots_segment_same_tenant_fk FOREIGN KEY (tenant_id, segment_version_id)
        REFERENCES contacts.segment_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshots_template_same_tenant_fk FOREIGN KEY (tenant_id, template_version_id)
        REFERENCES campaign.template_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshots_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT recipient_snapshots_campaign_id_uidx UNIQUE (tenant_id, campaign_id, id),
    CONSTRAINT recipient_snapshots_one_campaign_uidx UNIQUE (tenant_id, campaign_id),
    CONSTRAINT recipient_snapshots_policy_nonempty CHECK (btrim(policy_version) <> ''),
    CONSTRAINT recipient_snapshots_price_nonempty CHECK (btrim(price_version) <> ''),
    CONSTRAINT recipient_snapshots_hash_length CHECK (octet_length(manifest_hash) = 32),
    CONSTRAINT recipient_snapshots_counts CHECK (
        total_count >= 0 AND eligible_count >= 0 AND suppressed_count >= 0 AND invalid_count >= 0
        AND total_count = eligible_count + suppressed_count + invalid_count
    ),
    CONSTRAINT recipient_snapshots_finalize_order CHECK (finalized_at >= created_at)
);

CREATE TABLE campaign.recipient_snapshot_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    snapshot_id uuid NOT NULL,
    contact_id uuid NOT NULL,
    variant_id uuid NOT NULL,
    recipient_token bytea NOT NULL,
    variables_ciphertext jsonb NOT NULL,
    rendered_body_hash bytea NOT NULL,
    quote_hash bytea NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    cancellation_reason text,
    cancelled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT recipient_snapshot_items_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshot_items_snapshot_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id, snapshot_id)
        REFERENCES campaign.recipient_snapshots (tenant_id, campaign_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshot_items_contact_same_tenant_fk FOREIGN KEY (tenant_id, contact_id)
        REFERENCES contacts.contacts (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshot_items_variant_same_campaign_fk FOREIGN KEY (tenant_id, campaign_id, variant_id)
        REFERENCES campaign.campaign_variants (tenant_id, campaign_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT recipient_snapshot_items_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT recipient_snapshot_items_recipient_uidx UNIQUE (tenant_id, snapshot_id, contact_id),
    CONSTRAINT recipient_snapshot_items_token_length CHECK (octet_length(recipient_token) = 32),
    CONSTRAINT recipient_snapshot_items_variables_object CHECK (jsonb_typeof(variables_ciphertext) = 'object'),
    CONSTRAINT recipient_snapshot_items_hash_lengths CHECK (
        octet_length(rendered_body_hash) = 32 AND octet_length(quote_hash) = 32
    ),
    CONSTRAINT recipient_snapshot_items_state CHECK (state IN ('pending', 'cancel_requested', 'cancelled', 'accepted', 'submitted', 'terminal')),
    CONSTRAINT recipient_snapshot_items_cancel_shape CHECK (
        (state NOT IN ('cancel_requested', 'cancelled') AND cancellation_reason IS NULL AND cancelled_at IS NULL)
        OR (state = 'cancel_requested' AND btrim(cancellation_reason) <> '' AND cancelled_at IS NULL)
        OR (state = 'cancelled' AND btrim(cancellation_reason) <> '' AND cancelled_at IS NOT NULL)
    )
);
CREATE INDEX recipient_snapshot_items_dispatch_idx
    ON campaign.recipient_snapshot_items (tenant_id, campaign_id, state, id)
    WHERE state IN ('pending', 'cancel_requested');
CREATE INDEX recipient_snapshot_items_token_idx
    ON campaign.recipient_snapshot_items (tenant_id, recipient_token, state, id);

CREATE TABLE campaign.schedules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    timezone text NOT NULL,
    local_schedule jsonb NOT NULL,
    recurrence_rule text,
    send_window_start time without time zone NOT NULL,
    send_window_end time without time zone NOT NULL,
    next_run_at timestamptz,
    status text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT schedules_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT schedules_campaign_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES campaign.campaigns (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT schedules_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT schedules_campaign_uidx UNIQUE (tenant_id, campaign_id),
    CONSTRAINT schedules_timezone_nonempty CHECK (btrim(timezone) <> ''),
    CONSTRAINT schedules_local_object CHECK (jsonb_typeof(local_schedule) = 'object'),
    CONSTRAINT schedules_window CHECK (send_window_start <> send_window_end),
    CONSTRAINT schedules_status CHECK (status IN ('active', 'paused', 'completed', 'cancelled'))
);
CREATE INDEX schedules_due_idx ON campaign.schedules (next_run_at, tenant_id, id) WHERE status = 'active';

CREATE TABLE campaign.steps (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    sequence integer NOT NULL,
    delay_seconds integer NOT NULL DEFAULT 0,
    condition_ast jsonb NOT NULL DEFAULT '{}'::jsonb,
    template_version_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT steps_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT steps_campaign_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES campaign.campaigns (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT steps_template_same_tenant_fk FOREIGN KEY (tenant_id, template_version_id)
        REFERENCES campaign.template_versions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT steps_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT steps_sequence_uidx UNIQUE (tenant_id, campaign_id, sequence),
    CONSTRAINT steps_sequence_positive CHECK (sequence > 0),
    CONSTRAINT steps_delay_nonnegative CHECK (delay_seconds >= 0),
    CONSTRAINT steps_condition_object CHECK (jsonb_typeof(condition_ast) = 'object')
);

CREATE TABLE campaign.transitions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    from_state text NOT NULL,
    to_state text NOT NULL,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT transitions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT transitions_campaign_same_tenant_fk FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES campaign.campaigns (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT transitions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT transitions_request_uidx UNIQUE (request_id),
    CONSTRAINT transitions_from_state CHECK (from_state IN (
        'draft', 'previewing', 'ready_for_review', 'approved', 'scheduled',
        'reserving', 'running', 'paused', 'completed', 'cancelled', 'failed'
    )),
    CONSTRAINT transitions_to_state CHECK (to_state IN (
        'draft', 'previewing', 'ready_for_review', 'approved', 'scheduled',
        'reserving', 'running', 'paused', 'completed', 'cancelled', 'failed'
    )),
    CONSTRAINT transitions_state_changes CHECK (from_state <> to_state),
    CONSTRAINT transitions_reason_format CHECK (reason_code ~ '^[a-z][a-z0-9_]{1,62}$')
);
CREATE INDEX transitions_campaign_time_idx ON campaign.transitions (tenant_id, campaign_id, occurred_at, id);

ALTER TABLE campaign.templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.templates FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.template_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.template_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.template_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.template_reviews FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.campaigns FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.campaign_variants ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.campaign_variants FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.recipient_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.recipient_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.recipient_snapshot_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.recipient_snapshot_items FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.schedules FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.steps FORCE ROW LEVEL SECURITY;
ALTER TABLE campaign.transitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE campaign.transitions FORCE ROW LEVEL SECURITY;

CREATE FUNCTION campaign.reject_immutable_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'campaign snapshot/version/history rows are immutable';
END;
$$;
REVOKE ALL ON FUNCTION campaign.reject_immutable_mutation() FROM PUBLIC;

CREATE FUNCTION campaign.guard_recipient_snapshot_item_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'recipient snapshot items cannot be deleted';
    END IF;
    IF NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.campaign_id IS DISTINCT FROM OLD.campaign_id
       OR NEW.snapshot_id IS DISTINCT FROM OLD.snapshot_id
       OR NEW.contact_id IS DISTINCT FROM OLD.contact_id
       OR NEW.variant_id IS DISTINCT FROM OLD.variant_id
       OR NEW.recipient_token IS DISTINCT FROM OLD.recipient_token
       OR NEW.variables_ciphertext IS DISTINCT FROM OLD.variables_ciphertext
       OR NEW.rendered_body_hash IS DISTINCT FROM OLD.rendered_body_hash
       OR NEW.quote_hash IS DISTINCT FROM OLD.quote_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'recipient and quote snapshot columns are immutable';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
        (OLD.state = 'pending' AND NEW.state IN ('accepted', 'cancel_requested'))
        OR (OLD.state = 'accepted' AND NEW.state IN ('submitted', 'cancel_requested'))
        OR (OLD.state = 'cancel_requested' AND NEW.state = 'cancelled')
        OR (OLD.state = 'submitted' AND NEW.state = 'terminal')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid recipient dispatch transition';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION campaign.guard_recipient_snapshot_item_update() FROM PUBLIC;

CREATE TRIGGER template_versions_immutable
BEFORE UPDATE OR DELETE ON campaign.template_versions
FOR EACH ROW EXECUTE FUNCTION campaign.reject_immutable_mutation();
CREATE TRIGGER template_reviews_immutable
BEFORE UPDATE OR DELETE ON campaign.template_reviews
FOR EACH ROW EXECUTE FUNCTION campaign.reject_immutable_mutation();
CREATE TRIGGER recipient_snapshots_immutable
BEFORE UPDATE OR DELETE ON campaign.recipient_snapshots
FOR EACH ROW EXECUTE FUNCTION campaign.reject_immutable_mutation();
CREATE TRIGGER recipient_snapshot_items_guarded
BEFORE UPDATE OR DELETE ON campaign.recipient_snapshot_items
FOR EACH ROW EXECUTE FUNCTION campaign.guard_recipient_snapshot_item_update();
CREATE TRIGGER transitions_immutable
BEFORE UPDATE OR DELETE ON campaign.transitions
FOR EACH ROW EXECUTE FUNCTION campaign.reject_immutable_mutation();

COMMENT ON TABLE campaign.recipient_snapshots IS 'Immutable campaign recipient, policy, template and price manifest header';
COMMENT ON TABLE campaign.recipient_snapshot_items IS 'Recipient/variables/quote snapshot; only state and cancellation columns may change before provider submit';
COMMENT ON TABLE campaign.transitions IS 'Append-only campaign state transition evidence';

RESET ROLE;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_iam, owner_contacts, owner_campaign;
REVOKE REFERENCES ON TABLE auth.users FROM owner_iam;
REVOKE REFERENCES ON TABLE platform.brands FROM owner_campaign;
REVOKE REFERENCES ON TABLE contacts.contacts, contacts.segments, contacts.segment_versions FROM owner_campaign;
REVOKE REFERENCES ON TABLE compliance.sender_headers FROM owner_campaign;
REVOKE REFERENCES ON TABLE iam.esign_sessions FROM owner_campaign;
REVOKE USAGE ON SCHEMA auth FROM owner_iam;
REVOKE USAGE ON SCHEMA contacts, compliance, iam FROM owner_campaign;
REVOKE USAGE ON SCHEMA platform FROM owner_iam, owner_contacts, owner_campaign;

COMMIT;
