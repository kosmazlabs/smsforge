BEGIN;
SET LOCAL ROLE owner_platform;

CREATE TABLE platform.deployments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_code text NOT NULL,
    legal_name text NOT NULL,
    trade_name text NOT NULL,
    default_domain text NOT NULL,
    timezone text NOT NULL DEFAULT 'Europe/Istanbul',
    default_currency text NOT NULL DEFAULT 'TRY',
    status text NOT NULL DEFAULT 'inactive',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT deployments_code_format CHECK (deployment_code ~ '^[a-z][a-z0-9-]{2,62}$'),
    CONSTRAINT deployments_code_normalized CHECK (deployment_code = lower(deployment_code)),
    CONSTRAINT deployments_domain_normalized CHECK (
        default_domain = lower(default_domain)
        AND default_domain ~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
    ),
    CONSTRAINT deployments_currency_iso CHECK (default_currency ~ '^[A-Z]{3}$'),
    CONSTRAINT deployments_status CHECK (status IN ('inactive', 'active', 'suspended', 'retired')),
    CONSTRAINT deployments_legal_name_nonempty CHECK (btrim(legal_name) <> ''),
    CONSTRAINT deployments_trade_name_nonempty CHECK (btrim(trade_name) <> '')
);

CREATE UNIQUE INDEX deployments_code_uidx ON platform.deployments (deployment_code);
CREATE UNIQUE INDEX deployments_one_active_uidx ON platform.deployments ((true)) WHERE status = 'active';

CREATE TABLE platform.tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_code text NOT NULL,
    tenant_type text NOT NULL DEFAULT 'direct',
    parent_tenant_id uuid,
    legal_name text NOT NULL,
    trade_name text NOT NULL,
    tax_number_token bytea,
    mersis_token bytea,
    kep_address_ciphertext jsonb,
    status text NOT NULL DEFAULT 'pending',
    risk_score numeric(5,2) NOT NULL DEFAULT 0,
    jurisdiction_profile text NOT NULL DEFAULT 'TR',
    duplicate_risk_policy text NOT NULL DEFAULT 'review',
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT tenants_deployment_fk FOREIGN KEY (deployment_id)
        REFERENCES platform.deployments (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT tenants_deployment_id_uidx UNIQUE (deployment_id, id),
    CONSTRAINT tenants_deployment_code_uidx UNIQUE (deployment_id, tenant_code),
    CONSTRAINT tenants_parent_same_deployment_fk FOREIGN KEY (deployment_id, parent_tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
        DEFERRABLE INITIALLY IMMEDIATE,
    CONSTRAINT tenants_code_format CHECK (tenant_code ~ '^[a-z][a-z0-9-]{2,62}$'),
    CONSTRAINT tenants_code_normalized CHECK (tenant_code = lower(tenant_code)),
    CONSTRAINT tenants_type CHECK (tenant_type IN ('direct', 'reseller', 'sub_customer')),
    CONSTRAINT tenants_parent_shape CHECK (
        (tenant_type = 'sub_customer' AND parent_tenant_id IS NOT NULL)
        OR (tenant_type IN ('direct', 'reseller') AND parent_tenant_id IS NULL)
    ),
    CONSTRAINT tenants_not_own_parent CHECK (parent_tenant_id IS DISTINCT FROM id),
    CONSTRAINT tenants_status CHECK (status IN ('pending', 'under_review', 'active', 'suspended', 'terminated')),
    CONSTRAINT tenants_risk_score CHECK (risk_score >= 0 AND risk_score <= 100),
    CONSTRAINT tenants_jurisdiction CHECK (jurisdiction_profile IN ('TR', 'INTL')),
    CONSTRAINT tenants_duplicate_policy CHECK (duplicate_risk_policy IN ('allow', 'review', 'block')),
    CONSTRAINT tenants_tax_token_length CHECK (tax_number_token IS NULL OR octet_length(tax_number_token) = 32),
    CONSTRAINT tenants_mersis_token_length CHECK (mersis_token IS NULL OR octet_length(mersis_token) = 32),
    CONSTRAINT tenants_kep_ciphertext_object CHECK (
        kep_address_ciphertext IS NULL OR jsonb_typeof(kep_address_ciphertext) = 'object'
    ),
    CONSTRAINT tenants_legal_name_nonempty CHECK (btrim(legal_name) <> ''),
    CONSTRAINT tenants_trade_name_nonempty CHECK (btrim(trade_name) <> '')
);

CREATE INDEX tenants_parent_idx ON platform.tenants (deployment_id, parent_tenant_id)
    WHERE parent_tenant_id IS NOT NULL;
CREATE INDEX tenants_status_idx ON platform.tenants (deployment_id, status, id);

ALTER TABLE platform.deployments ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.deployments FORCE ROW LEVEL SECURITY;
ALTER TABLE platform.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.tenants FORCE ROW LEVEL SECURITY;

COMMENT ON TABLE platform.deployments IS 'One licensed provider deployment; the partial index permits at most one active identity';
COMMENT ON COLUMN platform.deployments.id IS 'Application should supply UUIDv7; gen_random_uuid() is an unordered fallback';
COMMENT ON TABLE platform.tenants IS 'Customer/reseller tenants isolated by deployment and RLS';
COMMENT ON COLUMN platform.tenants.id IS 'Application should supply UUIDv7; gen_random_uuid() is an unordered fallback';
COMMENT ON COLUMN platform.tenants.tax_number_token IS 'Purpose-specific HMAC-SHA256 token; never a raw tax number';
COMMENT ON COLUMN platform.tenants.mersis_token IS 'Purpose-specific HMAC-SHA256 token; never a raw MERSIS number';
COMMENT ON COLUMN platform.tenants.kep_address_ciphertext IS 'Envelope ciphertext object; plaintext KEP address is prohibited';

RESET ROLE;
COMMIT;
