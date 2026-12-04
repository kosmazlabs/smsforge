BEGIN;

GRANT USAGE ON SCHEMA platform, objectstore TO owner_billing;
GRANT REFERENCES ON TABLE platform.tenants, objectstore.objects TO owner_billing;

SET LOCAL ROLE owner_billing;

CREATE TABLE billing.payments (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    wallet_id uuid NOT NULL,
    order_reference text NOT NULL,
    amount_minor bigint NOT NULL,
    currency text NOT NULL,
    payment_method_token_hash bytea NOT NULL,
    status text NOT NULL DEFAULT 'initiated',
    provider_transaction_hash bytea,
    ledger_transaction_id uuid,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by uuid NOT NULL,
    update_reason text NOT NULL,
    updated_request_id uuid NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT payments_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT payments_wallet_same_tenant_fk FOREIGN KEY (tenant_id, wallet_id, currency)
        REFERENCES billing.wallet_balances (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT payments_ledger_same_tenant_fk FOREIGN KEY (tenant_id, ledger_transaction_id)
        REFERENCES billing.ledger_transactions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT payments_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT payments_order_uidx UNIQUE (tenant_id, order_reference),
    CONSTRAINT payments_order_nonempty CHECK (btrim(order_reference) <> '' AND length(order_reference) <= 200),
    CONSTRAINT payments_amount_positive CHECK (amount_minor > 0),
    CONSTRAINT payments_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT payments_token_hash CHECK (octet_length(payment_method_token_hash) = 32),
    CONSTRAINT payments_provider_hash CHECK (
        provider_transaction_hash IS NULL OR octet_length(provider_transaction_hash) = 32
    ),
    CONSTRAINT payments_status CHECK (status IN (
        'initiated', 'requires_action', 'processing', 'unknown',
        'succeeded', 'failed', 'partially_refunded', 'refunded'
    )),
    CONSTRAINT payments_ledger_shape CHECK (
        status NOT IN ('succeeded', 'partially_refunded', 'refunded') OR ledger_transaction_id IS NOT NULL
    ),
    CONSTRAINT payments_reasons CHECK (btrim(created_reason) <> '' AND btrim(update_reason) <> ''),
    CONSTRAINT payments_time_order CHECK (updated_at >= created_at)
);
CREATE INDEX payments_status_idx ON billing.payments (tenant_id, status, updated_at, id);

CREATE TABLE billing.payment_attempts (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    payment_id uuid NOT NULL,
    attempt_kind text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash bytea NOT NULL,
    amount_minor bigint NOT NULL,
    currency text NOT NULL,
    outcome text NOT NULL,
    provider_reference_hash bytea,
    safe_error_code text,
    ambiguous boolean NOT NULL DEFAULT false,
    reconciliation_required boolean NOT NULL DEFAULT false,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT payment_attempts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT payment_attempts_payment_same_tenant_fk FOREIGN KEY (tenant_id, payment_id)
        REFERENCES billing.payments (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT payment_attempts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT payment_attempts_idempotency_uidx UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT payment_attempts_kind CHECK (attempt_kind IN ('start', 'callback', 'reconcile', 'refund')),
    CONSTRAINT payment_attempts_idempotency_nonempty CHECK (
        btrim(idempotency_key) <> '' AND length(idempotency_key) <= 200
    ),
    CONSTRAINT payment_attempts_request_hash CHECK (octet_length(request_hash) = 32),
    CONSTRAINT payment_attempts_amount_positive CHECK (amount_minor > 0),
    CONSTRAINT payment_attempts_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT payment_attempts_outcome CHECK (outcome IN (
        'requires_action', 'processing', 'unknown', 'succeeded', 'failed'
    )),
    CONSTRAINT payment_attempts_provider_hash CHECK (
        provider_reference_hash IS NULL OR octet_length(provider_reference_hash) = 32
    ),
    CONSTRAINT payment_attempts_error_code CHECK (
        safe_error_code IS NULL OR safe_error_code ~ '^[a-z][a-z0-9_]{1,62}$'
    ),
    CONSTRAINT payment_attempts_unknown_shape CHECK (
        (outcome = 'unknown') = (ambiguous AND reconciliation_required)
    ),
    CONSTRAINT payment_attempts_reason_nonempty CHECK (btrim(reason_code) <> '')
);
CREATE INDEX payment_attempts_payment_idx
    ON billing.payment_attempts (tenant_id, payment_id, occurred_at, id);

CREATE TABLE billing.refunds (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    payment_id uuid NOT NULL,
    business_reference text NOT NULL,
    amount_minor bigint NOT NULL,
    currency text NOT NULL,
    status text NOT NULL DEFAULT 'requested',
    provider_reference_hash bytea,
    ledger_transaction_id uuid,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    requested_at timestamptz NOT NULL,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT refunds_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT refunds_payment_same_tenant_fk FOREIGN KEY (tenant_id, payment_id)
        REFERENCES billing.payments (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT refunds_ledger_same_tenant_fk FOREIGN KEY (tenant_id, ledger_transaction_id)
        REFERENCES billing.ledger_transactions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT refunds_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT refunds_business_uidx UNIQUE (tenant_id, business_reference),
    CONSTRAINT refunds_reference_nonempty CHECK (
        btrim(business_reference) <> '' AND length(business_reference) <= 200
    ),
    CONSTRAINT refunds_amount_positive CHECK (amount_minor > 0),
    CONSTRAINT refunds_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT refunds_status CHECK (status IN ('requested', 'processing', 'unknown', 'succeeded', 'failed')),
    CONSTRAINT refunds_provider_hash CHECK (
        provider_reference_hash IS NULL OR octet_length(provider_reference_hash) = 32
    ),
    CONSTRAINT refunds_reason_nonempty CHECK (btrim(reason_code) <> ''),
    CONSTRAINT refunds_completion_shape CHECK (
        (status IN ('succeeded', 'failed') AND completed_at IS NOT NULL)
        OR (status NOT IN ('succeeded', 'failed') AND completed_at IS NULL)
    ),
    CONSTRAINT refunds_ledger_shape CHECK (status <> 'succeeded' OR ledger_transaction_id IS NOT NULL)
);
CREATE INDEX refunds_payment_idx ON billing.refunds (tenant_id, payment_id, requested_at, id);

ALTER TABLE billing.payment_attempts
    ADD COLUMN refund_id uuid,
    ADD CONSTRAINT payment_attempts_refund_same_tenant_fk
        FOREIGN KEY (tenant_id, refund_id)
        REFERENCES billing.refunds (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT payment_attempts_refund_target_shape CHECK (
        refund_id IS NULL OR attempt_kind IN ('refund', 'reconcile')
    );

CREATE TABLE billing.packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version integer NOT NULL,
    name text NOT NULL,
    credit_minor bigint NOT NULL,
    price_minor bigint NOT NULL,
    currency text NOT NULL,
    valid_for interval NOT NULL,
    status text NOT NULL,
    approval_evidence_hash bytea NOT NULL,
    approved_by uuid NOT NULL,
    approved_at timestamptz NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT packages_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT packages_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT packages_version_uidx UNIQUE (tenant_id, version),
    CONSTRAINT packages_version_positive CHECK (version > 0),
    CONSTRAINT packages_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT packages_amounts_positive CHECK (credit_minor > 0 AND price_minor > 0),
    CONSTRAINT packages_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT packages_validity CHECK (valid_for > interval '0' AND valid_for <= interval '366 days'),
    CONSTRAINT packages_status CHECK (status IN ('approved', 'retired')),
    CONSTRAINT packages_approval CHECK (
        octet_length(approval_evidence_hash) = 32 AND approved_at <= created_at + interval '1 minute'
        AND btrim(created_reason) <> ''
    )
);

CREATE TABLE billing.package_purchases (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    package_id uuid NOT NULL,
    payment_id uuid NOT NULL,
    package_version integer NOT NULL,
    credit_minor bigint NOT NULL,
    paid_minor bigint NOT NULL,
    currency text NOT NULL,
    purchased_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT package_purchases_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT package_purchases_package_same_tenant_fk FOREIGN KEY (tenant_id, package_id)
        REFERENCES billing.packages (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT package_purchases_payment_same_tenant_fk FOREIGN KEY (tenant_id, payment_id)
        REFERENCES billing.payments (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT package_purchases_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT package_purchases_payment_uidx UNIQUE (tenant_id, payment_id),
    CONSTRAINT package_purchases_version_positive CHECK (package_version > 0),
    CONSTRAINT package_purchases_amounts_positive CHECK (credit_minor > 0 AND paid_minor > 0),
    CONSTRAINT package_purchases_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT package_purchases_window CHECK (expires_at > purchased_at),
    CONSTRAINT package_purchases_reason_nonempty CHECK (btrim(reason_code) <> '')
);

CREATE TABLE billing.credits (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    wallet_id uuid NOT NULL,
    package_purchase_id uuid,
    source_type text NOT NULL,
    source_reference text NOT NULL,
    granted_minor bigint NOT NULL,
    consumed_minor bigint NOT NULL DEFAULT 0,
    currency text NOT NULL,
    valid_from timestamptz NOT NULL,
    expires_at timestamptz,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT credits_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credits_wallet_same_tenant_fk FOREIGN KEY (tenant_id, wallet_id, currency)
        REFERENCES billing.wallet_balances (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credits_purchase_same_tenant_fk FOREIGN KEY (tenant_id, package_purchase_id)
        REFERENCES billing.package_purchases (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credits_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT credits_source_uidx UNIQUE (tenant_id, source_type, source_reference),
    CONSTRAINT credits_source CHECK (source_type IN ('package', 'promotional', 'correction')),
    CONSTRAINT credits_reference_nonempty CHECK (btrim(source_reference) <> ''),
    CONSTRAINT credits_amounts CHECK (
        granted_minor > 0 AND consumed_minor >= 0 AND consumed_minor <= granted_minor
    ),
    CONSTRAINT credits_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT credits_window CHECK (expires_at IS NULL OR expires_at > valid_from),
    CONSTRAINT credits_reason_nonempty CHECK (btrim(reason_code) <> '')
);
CREATE INDEX credits_expiry_idx ON billing.credits (tenant_id, expires_at, id)
    WHERE expires_at IS NOT NULL AND consumed_minor < granted_minor;

CREATE TABLE billing.invoices (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    invoice_reference text NOT NULL,
    currency text NOT NULL,
    subtotal_minor bigint NOT NULL,
    tax_minor bigint NOT NULL,
    total_minor bigint NOT NULL,
    tax_snapshot jsonb NOT NULL,
    tax_snapshot_hash bytea NOT NULL,
    external_tax_decision_reference text NOT NULL,
    status text NOT NULL DEFAULT 'draft',
    issued_document_hash bytea,
    issued_object_id uuid,
    provider_document_hash bytea,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    issued_at timestamptz,
    cancelled_at timestamptz,
    CONSTRAINT invoices_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoices_object_same_tenant_fk FOREIGN KEY (tenant_id, issued_object_id)
        REFERENCES objectstore.objects (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoices_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT invoices_reference_uidx UNIQUE (tenant_id, invoice_reference),
    CONSTRAINT invoices_reference_nonempty CHECK (
        btrim(invoice_reference) <> '' AND length(invoice_reference) <= 200
    ),
    CONSTRAINT invoices_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT invoices_amounts CHECK (
        subtotal_minor >= 0 AND tax_minor >= 0 AND total_minor > 0
        AND total_minor = subtotal_minor + tax_minor
    ),
    CONSTRAINT invoices_tax_snapshot CHECK (
        jsonb_typeof(tax_snapshot) = 'object' AND tax_snapshot <> '{}'::jsonb
        AND octet_length(tax_snapshot_hash) = 32
        AND btrim(external_tax_decision_reference) <> ''
    ),
    CONSTRAINT invoices_status CHECK (status IN ('draft', 'issuing', 'unknown', 'issued', 'rejected', 'cancelled')),
    CONSTRAINT invoices_issue_shape CHECK (
        (status IN ('draft', 'issuing', 'unknown', 'rejected')
            AND issued_document_hash IS NULL AND issued_object_id IS NULL AND issued_at IS NULL)
        OR
        (status IN ('issued', 'cancelled') AND octet_length(issued_document_hash) = 32
            AND issued_object_id IS NOT NULL AND issued_at IS NOT NULL)
    ),
    CONSTRAINT invoices_provider_hash CHECK (
        provider_document_hash IS NULL OR octet_length(provider_document_hash) = 32
    ),
    CONSTRAINT invoices_cancel_shape CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL)),
    CONSTRAINT invoices_reason_nonempty CHECK (btrim(reason_code) <> '')
);
CREATE INDEX invoices_status_idx ON billing.invoices (tenant_id, status, created_at DESC, id);

CREATE TABLE billing.invoice_lines (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    line_number integer NOT NULL,
    description text NOT NULL,
    quantity bigint NOT NULL,
    unit_minor bigint NOT NULL,
    subtotal_minor bigint NOT NULL,
    tax_minor bigint NOT NULL,
    total_minor bigint NOT NULL,
    tax_rate_basis_points integer NOT NULL,
    price_quote_id uuid,
    snapshot_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT invoice_lines_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoice_lines_invoice_same_tenant_fk FOREIGN KEY (tenant_id, invoice_id)
        REFERENCES billing.invoices (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoice_lines_quote_same_tenant_fk FOREIGN KEY (tenant_id, price_quote_id)
        REFERENCES billing.price_quotes (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoice_lines_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT invoice_lines_number_uidx UNIQUE (tenant_id, invoice_id, line_number),
    CONSTRAINT invoice_lines_number_positive CHECK (line_number > 0),
    CONSTRAINT invoice_lines_description_nonempty CHECK (btrim(description) <> ''),
    CONSTRAINT invoice_lines_amounts CHECK (
        quantity > 0 AND unit_minor >= 0 AND subtotal_minor >= 0 AND tax_minor >= 0
        AND subtotal_minor = quantity * unit_minor
        AND total_minor = subtotal_minor + tax_minor
    ),
    CONSTRAINT invoice_lines_tax_rate CHECK (tax_rate_basis_points >= 0 AND tax_rate_basis_points <= 10000),
    CONSTRAINT invoice_lines_snapshot_hash CHECK (octet_length(snapshot_hash) = 32)
);
CREATE INDEX invoice_lines_invoice_idx ON billing.invoice_lines (tenant_id, invoice_id, line_number);

CREATE TABLE billing.invoice_provider_events (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    provider_event_reference text NOT NULL,
    event_type text NOT NULL,
    payload_hash bytea NOT NULL,
    document_hash bytea,
    safe_error_code text,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT invoice_provider_events_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoice_provider_events_invoice_same_tenant_fk FOREIGN KEY (tenant_id, invoice_id)
        REFERENCES billing.invoices (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT invoice_provider_events_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT invoice_provider_events_reference_uidx UNIQUE (tenant_id, provider_event_reference),
    CONSTRAINT invoice_provider_events_reference_nonempty CHECK (btrim(provider_event_reference) <> ''),
    CONSTRAINT invoice_provider_events_type CHECK (event_type IN (
        'drafted', 'submitted', 'unknown', 'issued', 'rejected', 'cancelled'
    )),
    CONSTRAINT invoice_provider_events_payload_hash CHECK (octet_length(payload_hash) = 32),
    CONSTRAINT invoice_provider_events_document_hash CHECK (
        document_hash IS NULL OR octet_length(document_hash) = 32
    ),
    CONSTRAINT invoice_provider_events_error_code CHECK (
        safe_error_code IS NULL OR safe_error_code ~ '^[a-z][a-z0-9_]{1,62}$'
    ),
    CONSTRAINT invoice_provider_events_reason_nonempty CHECK (btrim(reason_code) <> '')
);
CREATE INDEX invoice_provider_events_invoice_idx
    ON billing.invoice_provider_events (tenant_id, invoice_id, occurred_at, id);

ALTER TABLE billing.payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.payments FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.payment_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.payment_attempts FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.refunds ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.refunds FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.packages FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.package_purchases ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.package_purchases FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.credits ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.credits FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.invoice_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.invoice_lines FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.invoice_provider_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.invoice_provider_events FORCE ROW LEVEL SECURITY;

CREATE TRIGGER payment_attempts_append_only
BEFORE UPDATE OR DELETE ON billing.payment_attempts
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER packages_immutable
BEFORE UPDATE OR DELETE ON billing.packages
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER package_purchases_immutable
BEFORE UPDATE OR DELETE ON billing.package_purchases
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER invoice_lines_immutable
BEFORE UPDATE OR DELETE ON billing.invoice_lines
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER invoice_provider_events_append_only
BEFORE UPDATE OR DELETE ON billing.invoice_provider_events
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();

CREATE FUNCTION billing.guard_issued_invoice()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    IF OLD.status IN ('issued', 'cancelled') THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'issued invoice is immutable';
    END IF;
    IF NEW.deployment_id <> OLD.deployment_id OR NEW.tenant_id <> OLD.tenant_id
       OR NEW.id <> OLD.id OR NEW.invoice_reference <> OLD.invoice_reference
       OR NEW.currency <> OLD.currency OR NEW.subtotal_minor <> OLD.subtotal_minor
       OR NEW.tax_minor <> OLD.tax_minor OR NEW.total_minor <> OLD.total_minor
       OR NEW.tax_snapshot <> OLD.tax_snapshot OR NEW.tax_snapshot_hash <> OLD.tax_snapshot_hash
       OR NEW.external_tax_decision_reference <> OLD.external_tax_decision_reference
       OR NEW.actor_id <> OLD.actor_id OR NEW.reason_code <> OLD.reason_code
       OR NEW.request_id <> OLD.request_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'invoice scope or financial snapshot is immutable';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION billing.guard_issued_invoice() FROM PUBLIC;
CREATE TRIGGER invoices_guard_financial_snapshot
BEFORE UPDATE OR DELETE ON billing.invoices
FOR EACH ROW EXECUTE FUNCTION billing.guard_issued_invoice();

COMMENT ON COLUMN billing.payments.payment_method_token_hash IS 'Purpose-specific token hash only; PAN/CVV/cardholder data is prohibited';
COMMENT ON TABLE billing.payment_attempts IS 'Append-only provider attempts; unknown outcomes require explicit reconciliation';
COMMENT ON TABLE billing.invoices IS 'Issued document hash, object reference and tax snapshot are immutable';

RESET ROLE;

GRANT USAGE ON SCHEMA objectstore TO app_authz_definer;
GRANT SELECT (id, deployment_id, tenant_id, state, content_sha256) ON objectstore.objects TO app_authz_definer;
GRANT SELECT, INSERT ON billing.payments, billing.payment_attempts, billing.refunds,
    billing.packages, billing.package_purchases, billing.credits, billing.invoices,
    billing.invoice_lines, billing.invoice_provider_events TO app_authz_definer;
GRANT UPDATE (status, provider_transaction_hash, ledger_transaction_id,
    updated_by, update_reason, updated_request_id, updated_at)
    ON billing.payments TO app_authz_definer;
GRANT UPDATE (status, provider_reference_hash, ledger_transaction_id, completed_at)
    ON billing.refunds TO app_authz_definer;
GRANT UPDATE (status, issued_document_hash, issued_object_id,
    provider_document_hash, issued_at, cancelled_at)
    ON billing.invoices TO app_authz_definer;
GRANT CREATE ON SCHEMA billing TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION billing.payment_create(
    requested_tenant uuid,
    payment_id uuid,
    wallet_id uuid,
    order_reference text,
    amount_minor bigint,
    currency text,
    payment_method_token_hash bytea,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_payment_id uuid, status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing billing.payments%ROWTYPE;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF amount_minor <= 0 OR octet_length(payment_method_token_hash) <> 32
       OR btrim(order_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid payment';
    END IF;
    SELECT * INTO existing FROM billing.payments
     WHERE tenant_id = requested_tenant AND payments.order_reference = payment_create.order_reference;
    IF FOUND THEN
        IF existing.id <> payment_id OR existing.wallet_id <> payment_create.wallet_id
           OR existing.amount_minor <> payment_create.amount_minor
           OR existing.currency <> payment_create.currency
           OR existing.payment_method_token_hash <> payment_create.payment_method_token_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'payment idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, existing.status, true;
        RETURN;
    END IF;
    PERFORM 1 FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = wallet_id
       AND wallet_balances.currency = payment_create.currency;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet or currency not found';
    END IF;
    INSERT INTO billing.payments (
        id, deployment_id, tenant_id, wallet_id, order_reference, amount_minor,
        currency, payment_method_token_hash, created_by, created_reason,
        created_request_id, created_at, updated_by, update_reason,
        updated_request_id, updated_at
    ) VALUES (
        payment_id, deployment, requested_tenant, wallet_id, order_reference, amount_minor,
        currency, payment_method_token_hash, requested_actor, requested_reason,
        request, requested_at, requested_actor, requested_reason, request, requested_at
    );
    RETURN QUERY SELECT payment_id, 'initiated'::text, false;
END;
$$;

CREATE FUNCTION billing.payment_apply_attempt(
    requested_tenant uuid,
    payment_id uuid,
    attempt_id uuid,
    attempt_kind text,
    idempotency_key text,
    request_hash bytea,
    outcome text,
    provider_reference_hash bytea,
    safe_error_code text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_attempt_id uuid, payment_status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    payment billing.payments%ROWTYPE;
    existing billing.payment_attempts%ROWTYPE;
    topup_transaction_id uuid;
    topup_replayed boolean;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF attempt_kind NOT IN ('start', 'callback', 'reconcile')
       OR outcome NOT IN ('requires_action', 'processing', 'unknown', 'succeeded', 'failed')
       OR octet_length(request_hash) <> 32 OR btrim(idempotency_key) = ''
       OR (provider_reference_hash IS NOT NULL AND octet_length(provider_reference_hash) <> 32) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid payment attempt';
    END IF;
    SELECT * INTO existing FROM billing.payment_attempts
     WHERE tenant_id = requested_tenant
       AND payment_attempts.idempotency_key = payment_apply_attempt.idempotency_key;
    IF FOUND THEN
        IF existing.id <> attempt_id OR existing.payment_id <> payment_apply_attempt.payment_id
           OR existing.request_hash <> payment_apply_attempt.request_hash
           OR existing.outcome <> payment_apply_attempt.outcome THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'payment attempt idempotency conflict';
        END IF;
        SELECT status INTO payment_status FROM billing.payments
         WHERE tenant_id = requested_tenant AND id = payment_id;
        RETURN QUERY SELECT existing.id, payment_status, true;
        RETURN;
    END IF;

    SELECT * INTO payment FROM billing.payments
     WHERE tenant_id = requested_tenant AND id = payment_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'payment not found';
    END IF;
    IF payment.status = 'unknown' AND outcome = 'succeeded' AND attempt_kind <> 'reconcile' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'unknown payment requires reconciliation';
    END IF;
    IF payment.status IN ('succeeded', 'partially_refunded', 'refunded')
       AND outcome <> 'succeeded' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'terminal payment cannot regress';
    END IF;

    INSERT INTO billing.payment_attempts (
        id, deployment_id, tenant_id, payment_id, attempt_kind, idempotency_key,
        request_hash, amount_minor, currency, outcome, provider_reference_hash,
        safe_error_code, ambiguous, reconciliation_required, actor_id,
        reason_code, request_id, occurred_at
    ) VALUES (
        attempt_id, deployment, requested_tenant, payment.id, attempt_kind, idempotency_key,
        request_hash, payment.amount_minor, payment.currency, outcome, provider_reference_hash,
        safe_error_code, outcome = 'unknown', outcome = 'unknown', requested_actor,
        requested_reason, request, requested_at
    );
    IF outcome = 'succeeded' THEN
        SELECT result.transaction_id, result.replayed
          INTO topup_transaction_id, topup_replayed
          FROM billing.ledger_top_up(
              requested_tenant, payment.wallet_id,
              'payment:' || payment.order_reference,
              'payment-result:' || payment.id::text,
              payment.amount_minor, payment.currency,
              requested_actor, requested_reason, requested_at
          ) AS result;
    END IF;
    UPDATE billing.payments
       SET status = outcome, provider_transaction_hash = coalesce(provider_reference_hash, provider_transaction_hash),
           ledger_transaction_id = CASE WHEN outcome = 'succeeded' THEN topup_transaction_id ELSE ledger_transaction_id END,
           updated_by = requested_actor, update_reason = requested_reason,
           updated_request_id = request, updated_at = requested_at
     WHERE tenant_id = requested_tenant AND id = payment.id;
    RETURN QUERY SELECT attempt_id, outcome, false;
END;
$$;

CREATE FUNCTION billing.refund_request(
    requested_tenant uuid,
    refund_id uuid,
    payment_id uuid,
    business_reference text,
    amount_minor bigint,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_refund_id uuid, status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    payment billing.payments%ROWTYPE;
    existing billing.refunds%ROWTYPE;
    already_refunded numeric(30,0);
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF amount_minor <= 0 OR btrim(business_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid refund';
    END IF;
    SELECT * INTO existing FROM billing.refunds
     WHERE tenant_id = requested_tenant AND refunds.business_reference = refund_request.business_reference;
    IF FOUND THEN
        IF existing.id <> refund_id OR existing.payment_id <> refund_request.payment_id
           OR existing.amount_minor <> refund_request.amount_minor THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'refund idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, existing.status, true;
        RETURN;
    END IF;
    SELECT * INTO payment FROM billing.payments
     WHERE tenant_id = requested_tenant AND id = payment_id FOR UPDATE;
    IF NOT FOUND OR payment.status NOT IN ('succeeded', 'partially_refunded') THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'payment cannot be refunded';
    END IF;
    SELECT coalesce(sum(refund.amount_minor), 0) INTO already_refunded
      FROM billing.refunds AS refund
     WHERE refund.tenant_id = requested_tenant AND refund.payment_id = payment.id
       AND refund.status IN ('requested', 'processing', 'unknown', 'succeeded');
    IF already_refunded + amount_minor > payment.amount_minor THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'refund exceeds captured payment';
    END IF;
    INSERT INTO billing.refunds (
        id, deployment_id, tenant_id, payment_id, business_reference,
        amount_minor, currency, actor_id, reason_code, request_id, requested_at
    ) VALUES (
        refund_id, deployment, requested_tenant, payment.id, business_reference,
        amount_minor, payment.currency, requested_actor, requested_reason, request, requested_at
    );
    RETURN QUERY SELECT refund_id, 'requested'::text, false;
END;
$$;

CREATE FUNCTION billing.ledger_refund(
    requested_tenant uuid,
    wallet_id uuid,
    business_reference text,
    external_reference text,
    amount_minor bigint,
    currency text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(transaction_id uuid, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing billing.ledger_transactions%ROWTYPE;
    wallet billing.wallet_balances%ROWTYPE;
    liability_account uuid;
    refund_account uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF amount_minor <= 0 OR btrim(business_reference) = '' OR btrim(external_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid ledger refund';
    END IF;
    SELECT * INTO existing FROM billing.ledger_transactions
     WHERE tenant_id = requested_tenant
       AND ledger_transactions.business_reference = ledger_refund.business_reference;
    IF FOUND THEN
        IF existing.event_type <> 'refund' OR existing.wallet_id <> ledger_refund.wallet_id
           OR existing.external_reference <> ledger_refund.external_reference
           OR existing.amount_minor <> ledger_refund.amount_minor
           OR existing.currency <> ledger_refund.currency THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'ledger refund idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;

    SELECT * INTO wallet FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND billing.wallet_balances.id = ledger_refund.wallet_id
       AND wallet_balances.currency = ledger_refund.currency
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet or currency not found';
    END IF;
    IF wallet.funded_minor < amount_minor
       OR wallet.ledger_balance_minor - wallet.held_minor < amount_minor THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'refund would make available balance negative';
    END IF;
    SELECT id INTO liability_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND ledger_accounts.wallet_id = ledger_refund.wallet_id
       AND account_type = 'prepaid_liability' AND ledger_accounts.currency = ledger_refund.currency;
    SELECT id INTO refund_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND ledger_accounts.wallet_id = ledger_refund.wallet_id
       AND account_type = 'refund' AND ledger_accounts.currency = ledger_refund.currency;

    transaction_id := extensions.gen_random_uuid();
    INSERT INTO billing.ledger_transactions (
        id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
        external_reference, currency, amount_minor, actor_id, reason_code,
        request_id, occurred_at
    ) VALUES (
        transaction_id, deployment, requested_tenant, wallet_id, 'refund', business_reference,
        external_reference, currency, amount_minor, requested_actor, requested_reason,
        request, requested_at
    );
    INSERT INTO billing.ledger_postings (
        deployment_id, tenant_id, transaction_id, account_id, currency,
        debit_minor, credit_minor, sequence
    ) VALUES
        (deployment, requested_tenant, transaction_id, liability_account, currency, amount_minor, 0, 1),
        (deployment, requested_tenant, transaction_id, refund_account, currency, 0, amount_minor, 2);
    UPDATE billing.wallet_balances
       SET funded_minor = funded_minor - amount_minor,
           ledger_balance_minor = ledger_balance_minor - amount_minor,
           version = version + 1, updated_at = requested_at
     WHERE tenant_id = requested_tenant AND billing.wallet_balances.id = ledger_refund.wallet_id;
    replayed := false;
    RETURN NEXT;
END;
$$;
REVOKE ALL ON FUNCTION billing.ledger_refund(
    uuid, uuid, text, text, bigint, text, uuid, text, timestamptz
) FROM PUBLIC, anon, authenticated, service_role, svc_billing;

CREATE FUNCTION billing.refund_apply_result(
    requested_tenant uuid,
    refund_id uuid,
    attempt_id uuid,
    attempt_kind text,
    idempotency_key text,
    request_hash bytea,
    outcome text,
    provider_reference_hash bytea,
    safe_error_code text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_attempt_id uuid, refund_status text, payment_status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    refund billing.refunds%ROWTYPE;
    payment billing.payments%ROWTYPE;
    existing billing.payment_attempts%ROWTYPE;
    refund_transaction_id uuid;
    refund_replayed boolean;
    succeeded_minor numeric(30,0);
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF attempt_kind NOT IN ('refund', 'reconcile')
       OR outcome NOT IN ('processing', 'unknown', 'succeeded', 'failed')
       OR octet_length(request_hash) <> 32 OR btrim(idempotency_key) = ''
       OR (provider_reference_hash IS NOT NULL AND octet_length(provider_reference_hash) <> 32)
       OR (outcome = 'succeeded' AND provider_reference_hash IS NULL)
       OR (safe_error_code IS NOT NULL AND safe_error_code !~ '^[a-z][a-z0-9_]{1,62}$') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid refund result';
    END IF;
    SELECT * INTO existing FROM billing.payment_attempts
     WHERE tenant_id = requested_tenant
       AND payment_attempts.idempotency_key = refund_apply_result.idempotency_key;
    IF FOUND THEN
        SELECT status INTO refund_status FROM billing.refunds
         WHERE tenant_id = requested_tenant AND id = refund_id;
        SELECT status INTO payment_status FROM billing.payments
         WHERE tenant_id = requested_tenant AND id = existing.payment_id;
        IF existing.id <> attempt_id OR existing.refund_id <> refund_apply_result.refund_id
           OR existing.attempt_kind <> refund_apply_result.attempt_kind
           OR existing.request_hash <> refund_apply_result.request_hash
           OR existing.outcome <> refund_apply_result.outcome OR refund_status IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'refund result idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, refund_status, payment_status, true;
        RETURN;
    END IF;

    SELECT paying.* INTO payment FROM billing.payments AS paying
      JOIN billing.refunds AS requested_refund
        ON requested_refund.tenant_id = paying.tenant_id
       AND requested_refund.payment_id = paying.id
     WHERE requested_refund.tenant_id = requested_tenant AND requested_refund.id = refund_id
     FOR UPDATE OF paying;
    IF NOT FOUND OR payment.status NOT IN ('succeeded', 'partially_refunded') THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'payment cannot accept refund result';
    END IF;
    SELECT * INTO refund FROM billing.refunds
     WHERE tenant_id = requested_tenant AND id = refund_id FOR UPDATE;
    IF refund.status = 'unknown' AND outcome = 'succeeded' AND attempt_kind <> 'reconcile' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'unknown refund requires reconciliation';
    END IF;
    IF refund.status IN ('succeeded', 'failed') THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'terminal refund cannot regress';
    END IF;

    INSERT INTO billing.payment_attempts (
        id, deployment_id, tenant_id, payment_id, refund_id, attempt_kind, idempotency_key,
        request_hash, amount_minor, currency, outcome, provider_reference_hash,
        safe_error_code, ambiguous, reconciliation_required, actor_id,
        reason_code, request_id, occurred_at
    ) VALUES (
        attempt_id, deployment, requested_tenant, payment.id, refund.id, attempt_kind, idempotency_key,
        request_hash, refund.amount_minor, refund.currency, outcome, provider_reference_hash,
        safe_error_code, outcome = 'unknown', outcome = 'unknown', requested_actor,
        requested_reason, request, requested_at
    );
    IF outcome = 'succeeded' THEN
        SELECT result.transaction_id, result.replayed
          INTO refund_transaction_id, refund_replayed
          FROM billing.ledger_refund(
              requested_tenant, payment.wallet_id,
              'refund:' || refund.business_reference,
              'refund-result:' || refund.id::text,
              refund.amount_minor, refund.currency,
              requested_actor, requested_reason, requested_at
          ) AS result;
    END IF;
    UPDATE billing.refunds
       SET status = outcome,
           provider_reference_hash = coalesce(refund_apply_result.provider_reference_hash, refunds.provider_reference_hash),
           ledger_transaction_id = CASE WHEN outcome = 'succeeded' THEN refund_transaction_id ELSE ledger_transaction_id END,
           completed_at = CASE WHEN outcome IN ('succeeded', 'failed')
               THEN refund_apply_result.requested_at ELSE NULL END
     WHERE tenant_id = requested_tenant AND id = refund.id;
    IF outcome = 'succeeded' THEN
        SELECT coalesce(sum(amount_minor), 0) INTO succeeded_minor
          FROM billing.refunds
         WHERE tenant_id = requested_tenant AND payment_id = payment.id AND status = 'succeeded';
        payment_status := CASE WHEN succeeded_minor = payment.amount_minor THEN 'refunded' ELSE 'partially_refunded' END;
        UPDATE billing.payments
           SET status = payment_status, updated_by = requested_actor,
               update_reason = requested_reason, updated_request_id = request, updated_at = requested_at
         WHERE tenant_id = requested_tenant AND id = payment.id;
    ELSE
        payment_status := payment.status;
    END IF;
    refund_status := outcome;
    RETURN QUERY SELECT attempt_id, refund_status, payment_status, false;
END;
$$;

CREATE FUNCTION billing.invoice_create_draft(
    requested_tenant uuid,
    invoice_id uuid,
    invoice_reference text,
    currency text,
    subtotal_minor bigint,
    tax_minor bigint,
    tax_snapshot jsonb,
    tax_snapshot_hash bytea,
    external_tax_decision_reference text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_invoice_id uuid, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing billing.invoices%ROWTYPE;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF subtotal_minor < 0 OR tax_minor < 0 OR subtotal_minor + tax_minor <= 0
       OR jsonb_typeof(tax_snapshot) <> 'object' OR tax_snapshot = '{}'::jsonb
       OR octet_length(tax_snapshot_hash) <> 32 OR btrim(external_tax_decision_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'external tax decision is required';
    END IF;
    SELECT * INTO existing FROM billing.invoices
     WHERE tenant_id = requested_tenant
       AND invoices.invoice_reference = invoice_create_draft.invoice_reference;
    IF FOUND THEN
        IF existing.id <> invoice_id OR existing.currency <> invoice_create_draft.currency
           OR existing.subtotal_minor <> invoice_create_draft.subtotal_minor
           OR existing.tax_minor <> invoice_create_draft.tax_minor
           OR existing.tax_snapshot_hash <> invoice_create_draft.tax_snapshot_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'invoice idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;
    INSERT INTO billing.invoices (
        id, deployment_id, tenant_id, invoice_reference, currency, subtotal_minor,
        tax_minor, total_minor, tax_snapshot, tax_snapshot_hash,
        external_tax_decision_reference, actor_id, reason_code, request_id, created_at
    ) VALUES (
        invoice_id, deployment, requested_tenant, invoice_reference, currency, subtotal_minor,
        tax_minor, subtotal_minor + tax_minor, tax_snapshot, tax_snapshot_hash,
        external_tax_decision_reference, requested_actor, requested_reason, request, requested_at
    );
    RETURN QUERY SELECT invoice_id, false;
END;
$$;

CREATE FUNCTION billing.invoice_add_line(
    requested_tenant uuid,
    invoice_id uuid,
    line_number integer,
    description text,
    quantity bigint,
    unit_minor bigint,
    tax_minor bigint,
    tax_rate_basis_points integer,
    price_quote_id uuid,
    snapshot_hash bytea,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    new_id uuid := extensions.gen_random_uuid();
    invoice_status text;
    subtotal bigint;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    SELECT status INTO invoice_status FROM billing.invoices
     WHERE tenant_id = requested_tenant AND id = invoice_id FOR UPDATE;
    IF NOT FOUND OR invoice_status <> 'draft' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'invoice is not an editable draft';
    END IF;
    IF line_number <= 0 OR btrim(description) = '' OR quantity <= 0 OR unit_minor < 0
       OR tax_minor < 0 OR tax_rate_basis_points < 0 OR tax_rate_basis_points > 10000
       OR octet_length(snapshot_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid invoice line';
    END IF;
    subtotal := quantity * unit_minor;
    INSERT INTO billing.invoice_lines (
        id, deployment_id, tenant_id, invoice_id, line_number, description,
        quantity, unit_minor, subtotal_minor, tax_minor, total_minor,
        tax_rate_basis_points, price_quote_id, snapshot_hash
    ) VALUES (
        new_id, deployment, requested_tenant, invoice_id, line_number, description,
        quantity, unit_minor, subtotal, tax_minor, subtotal + tax_minor,
        tax_rate_basis_points, price_quote_id, snapshot_hash
    );
    RETURN new_id;
END;
$$;

CREATE FUNCTION billing.invoice_issue(
    requested_tenant uuid,
    requested_invoice_id uuid,
    requested_object_id uuid,
    requested_document_hash bytea,
    requested_provider_document_hash bytea,
    provider_event_id uuid,
    provider_event_reference text,
    provider_payload_hash bytea,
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
    request uuid := private.current_request_id();
    invoice billing.invoices%ROWTYPE;
    line_subtotal numeric(30,0);
    line_tax numeric(30,0);
    object_hash bytea;
    object_state text;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    SELECT * INTO invoice FROM billing.invoices
     WHERE tenant_id = requested_tenant AND id = requested_invoice_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invoice not found';
    END IF;
    IF invoice.status = 'issued' THEN
        IF invoice.issued_object_id = requested_object_id AND invoice.issued_document_hash = requested_document_hash
           AND invoice.provider_document_hash = requested_provider_document_hash THEN
            RETURN true;
        END IF;
        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'invoice issue idempotency conflict';
    END IF;
    IF invoice.status <> 'draft' OR octet_length(requested_document_hash) <> 32
       OR octet_length(requested_provider_document_hash) <> 32 OR octet_length(provider_payload_hash) <> 32
       OR btrim(provider_event_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'invoice cannot be issued';
    END IF;
    SELECT coalesce(sum(subtotal_minor), 0), coalesce(sum(tax_minor), 0)
      INTO line_subtotal, line_tax FROM billing.invoice_lines
     WHERE tenant_id = requested_tenant AND invoice_lines.invoice_id = requested_invoice_id;
    IF line_subtotal <> invoice.subtotal_minor OR line_tax <> invoice.tax_minor THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invoice lines do not balance header';
    END IF;
    SELECT content_sha256, state INTO object_hash, object_state FROM objectstore.objects
     WHERE tenant_id = requested_tenant AND id = requested_object_id;
    IF NOT FOUND OR object_state <> 'available' OR object_hash <> requested_document_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'issued document object/hash mismatch';
    END IF;
    UPDATE billing.invoices
       SET status = 'issued', issued_document_hash = requested_document_hash,
           issued_object_id = requested_object_id, provider_document_hash = requested_provider_document_hash,
           issued_at = requested_at
     WHERE tenant_id = requested_tenant AND id = requested_invoice_id;
    INSERT INTO billing.invoice_provider_events (
        id, deployment_id, tenant_id, invoice_id, provider_event_reference,
        event_type, payload_hash, document_hash, actor_id, reason_code,
        request_id, occurred_at
    ) VALUES (
        provider_event_id, invoice.deployment_id, requested_tenant, requested_invoice_id, provider_event_reference,
        'issued', provider_payload_hash, requested_document_hash, requested_actor, requested_reason,
        request, requested_at
    );
    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION
    billing.payment_create(uuid, uuid, uuid, text, bigint, text, bytea, uuid, text, timestamptz),
    billing.payment_apply_attempt(uuid, uuid, uuid, text, text, bytea, text, bytea, text, uuid, text, timestamptz),
    billing.refund_request(uuid, uuid, uuid, text, bigint, uuid, text, timestamptz),
    billing.ledger_refund(uuid, uuid, text, text, bigint, text, uuid, text, timestamptz),
    billing.refund_apply_result(uuid, uuid, uuid, text, text, bytea, text, bytea, text, uuid, text, timestamptz),
    billing.invoice_create_draft(uuid, uuid, text, text, bigint, bigint, jsonb, bytea, text, uuid, text, timestamptz),
    billing.invoice_add_line(uuid, uuid, integer, text, bigint, bigint, bigint, integer, uuid, bytea, uuid, text, timestamptz),
    billing.invoice_issue(uuid, uuid, uuid, bytea, bytea, uuid, text, bytea, uuid, text, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;

RESET ROLE;
REVOKE CREATE ON SCHEMA billing FROM app_authz_definer;

GRANT EXECUTE ON FUNCTION
    billing.payment_create(uuid, uuid, uuid, text, bigint, text, bytea, uuid, text, timestamptz),
    billing.payment_apply_attempt(uuid, uuid, uuid, text, text, bytea, text, bytea, text, uuid, text, timestamptz),
    billing.refund_request(uuid, uuid, uuid, text, bigint, uuid, text, timestamptz),
    billing.refund_apply_result(uuid, uuid, uuid, text, text, bytea, text, bytea, text, uuid, text, timestamptz),
    billing.invoice_create_draft(uuid, uuid, text, text, bigint, bigint, jsonb, bytea, text, uuid, text, timestamptz),
    billing.invoice_add_line(uuid, uuid, integer, text, bigint, bigint, bigint, integer, uuid, bytea, uuid, text, timestamptz),
    billing.invoice_issue(uuid, uuid, uuid, bytea, bytea, uuid, text, bytea, uuid, text, timestamptz)
    TO svc_billing;

REVOKE REFERENCES ON TABLE objectstore.objects, platform.tenants FROM owner_billing;
REVOKE USAGE ON SCHEMA objectstore, platform FROM owner_billing;

COMMIT;
