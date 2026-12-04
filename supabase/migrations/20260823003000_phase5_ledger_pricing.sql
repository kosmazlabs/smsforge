BEGIN;

-- Phase 5 financial truth is PostgreSQL. Redis and reporting projections are
-- disposable caches. Runtime roles receive only narrowly-scoped RPC EXECUTE;
-- they never receive direct mutation privileges on financial tables.
GRANT USAGE ON SCHEMA platform TO owner_billing;
GRANT REFERENCES ON TABLE platform.tenants TO owner_billing;

SET LOCAL ROLE owner_billing;

CREATE TABLE billing.wallet_balances (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    currency text NOT NULL,
    funded_minor bigint NOT NULL DEFAULT 0,
    charged_minor bigint NOT NULL DEFAULT 0,
    ledger_balance_minor bigint NOT NULL DEFAULT 0,
    held_minor bigint NOT NULL DEFAULT 0,
    version bigint NOT NULL DEFAULT 1,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT wallet_balances_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT wallet_balances_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT wallet_balances_tenant_currency_uidx UNIQUE (tenant_id, currency),
    CONSTRAINT wallet_balances_tenant_id_currency_uidx UNIQUE (tenant_id, id, currency),
    CONSTRAINT wallet_balances_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT wallet_balances_nonnegative CHECK (
        funded_minor >= 0 AND charged_minor >= 0 AND ledger_balance_minor >= 0
        AND held_minor >= 0 AND held_minor <= ledger_balance_minor
    ),
    CONSTRAINT wallet_balances_projection CHECK (ledger_balance_minor = funded_minor - charged_minor),
    CONSTRAINT wallet_balances_version_positive CHECK (version > 0),
    CONSTRAINT wallet_balances_reason_nonempty CHECK (btrim(created_reason) <> '')
);
CREATE INDEX wallet_balances_tenant_idx ON billing.wallet_balances (tenant_id, id);

CREATE TABLE billing.ledger_accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    wallet_id uuid NOT NULL,
    account_type text NOT NULL,
    currency text NOT NULL,
    status text NOT NULL DEFAULT 'active',
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT ledger_accounts_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_accounts_wallet_same_tenant_fk FOREIGN KEY (tenant_id, wallet_id, currency)
        REFERENCES billing.wallet_balances (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_accounts_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT ledger_accounts_tenant_id_currency_uidx UNIQUE (tenant_id, id, currency),
    CONSTRAINT ledger_accounts_kind_uidx UNIQUE (tenant_id, wallet_id, account_type, currency),
    CONSTRAINT ledger_accounts_type CHECK (account_type IN (
        'prepaid_liability', 'sms_revenue', 'payment_clearing', 'refund',
        'tax_payable', 'provider_cost', 'adjustment'
    )),
    CONSTRAINT ledger_accounts_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ledger_accounts_status CHECK (status IN ('active', 'closed')),
    CONSTRAINT ledger_accounts_reason_nonempty CHECK (btrim(created_reason) <> '')
);
CREATE INDEX ledger_accounts_wallet_idx
    ON billing.ledger_accounts (tenant_id, wallet_id, currency, account_type);

CREATE TABLE billing.ledger_transactions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    wallet_id uuid,
    event_type text NOT NULL,
    business_reference text NOT NULL,
    external_reference text NOT NULL,
    currency text NOT NULL,
    amount_minor bigint NOT NULL,
    reverses_transaction_id uuid,
    actor_id uuid NOT NULL,
    reason_code text NOT NULL,
    request_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT ledger_transactions_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_transactions_wallet_same_tenant_fk FOREIGN KEY (tenant_id, wallet_id, currency)
        REFERENCES billing.wallet_balances (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_transactions_reversal_same_tenant_fk FOREIGN KEY (tenant_id, reverses_transaction_id)
        REFERENCES billing.ledger_transactions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_transactions_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT ledger_transactions_tenant_id_currency_uidx UNIQUE (tenant_id, id, currency),
    CONSTRAINT ledger_transactions_business_uidx UNIQUE (tenant_id, business_reference),
    CONSTRAINT ledger_transactions_reversal_uidx UNIQUE (tenant_id, reverses_transaction_id),
    CONSTRAINT ledger_transactions_event_type CHECK (event_type IN (
        'top_up', 'message_charge', 'refund', 'reversal', 'tax',
        'provider_cost', 'adjustment'
    )),
    CONSTRAINT ledger_transactions_business_nonempty CHECK (
        btrim(business_reference) <> '' AND length(business_reference) <= 200
    ),
    CONSTRAINT ledger_transactions_external_nonempty CHECK (
        btrim(external_reference) <> '' AND length(external_reference) <= 200
    ),
    CONSTRAINT ledger_transactions_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ledger_transactions_amount_positive CHECK (amount_minor > 0),
    CONSTRAINT ledger_transactions_reversal_shape CHECK (
        (event_type = 'reversal') = (reverses_transaction_id IS NOT NULL)
    ),
    CONSTRAINT ledger_transactions_reason_nonempty CHECK (btrim(reason_code) <> ''),
    CONSTRAINT ledger_transactions_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT ledger_transactions_time_sane CHECK (occurred_at <= created_at + interval '1 minute')
);
CREATE INDEX ledger_transactions_wallet_time_idx
    ON billing.ledger_transactions (tenant_id, wallet_id, occurred_at DESC, id);

CREATE TABLE billing.ledger_postings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    transaction_id uuid NOT NULL,
    account_id uuid NOT NULL,
    currency text NOT NULL,
    debit_minor bigint NOT NULL DEFAULT 0,
    credit_minor bigint NOT NULL DEFAULT 0,
    sequence smallint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT ledger_postings_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_postings_transaction_same_tenant_fk FOREIGN KEY (tenant_id, transaction_id, currency)
        REFERENCES billing.ledger_transactions (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_postings_account_same_tenant_fk FOREIGN KEY (tenant_id, account_id, currency)
        REFERENCES billing.ledger_accounts (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ledger_postings_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT ledger_postings_sequence_uidx UNIQUE (tenant_id, transaction_id, sequence),
    CONSTRAINT ledger_postings_account_uidx UNIQUE (tenant_id, transaction_id, account_id),
    CONSTRAINT ledger_postings_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ledger_postings_exactly_one_positive CHECK (
        (debit_minor > 0 AND credit_minor = 0)
        OR (credit_minor > 0 AND debit_minor = 0)
    ),
    CONSTRAINT ledger_postings_sequence_positive CHECK (sequence > 0 AND sequence <= 32)
);
CREATE INDEX ledger_postings_transaction_idx
    ON billing.ledger_postings (tenant_id, transaction_id, sequence);

CREATE TABLE billing.wallet_holds (
    id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    wallet_id uuid NOT NULL,
    price_quote_id uuid,
    business_reference text NOT NULL,
    external_reference text NOT NULL,
    currency text NOT NULL,
    amount_minor bigint NOT NULL,
    price_snapshot_hash bytea NOT NULL,
    status text NOT NULL DEFAULT 'active',
    charge_transaction_id uuid,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    closed_by uuid,
    close_reason text,
    closed_request_id uuid,
    closed_at timestamptz,
    CONSTRAINT wallet_holds_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT wallet_holds_wallet_same_tenant_fk FOREIGN KEY (tenant_id, wallet_id, currency)
        REFERENCES billing.wallet_balances (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT wallet_holds_charge_same_tenant_fk FOREIGN KEY (tenant_id, charge_transaction_id)
        REFERENCES billing.ledger_transactions (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT wallet_holds_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT wallet_holds_business_uidx UNIQUE (tenant_id, business_reference),
    CONSTRAINT wallet_holds_reference_nonempty CHECK (
        btrim(business_reference) <> '' AND btrim(external_reference) <> ''
        AND length(business_reference) <= 200 AND length(external_reference) <= 200
    ),
    CONSTRAINT wallet_holds_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT wallet_holds_amount_positive CHECK (amount_minor > 0),
    CONSTRAINT wallet_holds_snapshot_hash CHECK (octet_length(price_snapshot_hash) = 32),
    CONSTRAINT wallet_holds_status CHECK (status IN ('active', 'captured', 'released', 'expired')),
    CONSTRAINT wallet_holds_created_reason CHECK (btrim(created_reason) <> ''),
    CONSTRAINT wallet_holds_window CHECK (expires_at > created_at),
    CONSTRAINT wallet_holds_close_shape CHECK (
        (status = 'active' AND closed_by IS NULL AND close_reason IS NULL
            AND closed_request_id IS NULL AND closed_at IS NULL AND charge_transaction_id IS NULL)
        OR
        (status IN ('released', 'expired') AND closed_by IS NOT NULL AND btrim(close_reason) <> ''
            AND closed_request_id IS NOT NULL AND closed_at IS NOT NULL AND charge_transaction_id IS NULL)
        OR
        (status = 'captured' AND closed_by IS NOT NULL AND btrim(close_reason) <> ''
            AND closed_request_id IS NOT NULL AND closed_at IS NOT NULL AND charge_transaction_id IS NOT NULL)
    )
);
CREATE INDEX wallet_holds_active_idx
    ON billing.wallet_holds (tenant_id, wallet_id, expires_at, id) WHERE status = 'active';

CREATE TABLE billing.price_lists (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version integer NOT NULL,
    name text NOT NULL,
    currency text NOT NULL,
    status text NOT NULL,
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    approved_by uuid,
    approval_evidence_hash bytea,
    approved_at timestamptz,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT price_lists_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_lists_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT price_lists_tenant_id_currency_uidx UNIQUE (tenant_id, id, currency),
    CONSTRAINT price_lists_version_uidx UNIQUE (tenant_id, version),
    CONSTRAINT price_lists_version_positive CHECK (version > 0),
    CONSTRAINT price_lists_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT price_lists_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT price_lists_status CHECK (status IN ('draft', 'approved', 'retired')),
    CONSTRAINT price_lists_window CHECK (effective_until IS NULL OR effective_until > effective_from),
    CONSTRAINT price_lists_approval_shape CHECK (
        (status = 'draft' AND approved_by IS NULL AND approval_evidence_hash IS NULL AND approved_at IS NULL)
        OR
        (status IN ('approved', 'retired') AND approved_by IS NOT NULL
            AND octet_length(approval_evidence_hash) = 32 AND approved_at IS NOT NULL)
    ),
    CONSTRAINT price_lists_reason_nonempty CHECK (btrim(created_reason) <> '')
);
CREATE INDEX price_lists_effective_idx
    ON billing.price_lists (tenant_id, status, effective_from DESC, effective_until);

CREATE TABLE billing.price_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    price_list_id uuid NOT NULL,
    operator_code text NOT NULL,
    message_class text NOT NULL,
    min_segments bigint NOT NULL,
    max_segments bigint,
    unit_minor bigint NOT NULL,
    currency text NOT NULL,
    route_capability_snapshot jsonb NOT NULL,
    rule_hash bytea NOT NULL,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT price_rules_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_rules_list_same_tenant_fk FOREIGN KEY (tenant_id, price_list_id, currency)
        REFERENCES billing.price_lists (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_rules_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT price_rules_lookup_uidx UNIQUE (
        tenant_id, price_list_id, operator_code, message_class, min_segments
    ),
    CONSTRAINT price_rules_operator CHECK (operator_code ~ '^(\*|[A-Z0-9][A-Z0-9_-]{1,31})$'),
    CONSTRAINT price_rules_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT price_rules_volume CHECK (
        min_segments > 0 AND (max_segments IS NULL OR max_segments >= min_segments)
    ),
    CONSTRAINT price_rules_unit_positive CHECK (unit_minor > 0),
    CONSTRAINT price_rules_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT price_rules_capability_object CHECK (jsonb_typeof(route_capability_snapshot) = 'object'),
    CONSTRAINT price_rules_hash CHECK (octet_length(rule_hash) = 32),
    CONSTRAINT price_rules_reason_nonempty CHECK (btrim(created_reason) <> '')
);
CREATE INDEX price_rules_lookup_idx
    ON billing.price_rules (tenant_id, price_list_id, operator_code, message_class, min_segments, max_segments);

CREATE TABLE billing.tax_rates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    tax_type text NOT NULL,
    version integer NOT NULL,
    rate_basis_points integer NOT NULL,
    calculation_order smallint NOT NULL,
    compound_on_previous boolean NOT NULL,
    jurisdiction_code text NOT NULL DEFAULT 'TR',
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    decision_status text NOT NULL,
    external_decision_reference text NOT NULL,
    approval_evidence_hash bytea NOT NULL,
    approved_by uuid NOT NULL,
    approved_at timestamptz NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT tax_rates_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT tax_rates_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT tax_rates_version_uidx UNIQUE (tenant_id, tax_type, version),
    CONSTRAINT tax_rates_type CHECK (tax_type IN ('VAT', 'OIV')),
    CONSTRAINT tax_rates_version_positive CHECK (version > 0),
    CONSTRAINT tax_rates_basis_points CHECK (rate_basis_points >= 0 AND rate_basis_points <= 10000),
    CONSTRAINT tax_rates_order CHECK (calculation_order IN (1, 2)),
    CONSTRAINT tax_rates_jurisdiction CHECK (jurisdiction_code = 'TR'),
    CONSTRAINT tax_rates_window CHECK (effective_until IS NULL OR effective_until > effective_from),
    CONSTRAINT tax_rates_external_approval CHECK (
        decision_status = 'approved_external'
        AND btrim(external_decision_reference) <> ''
        AND octet_length(approval_evidence_hash) = 32
        AND approved_at <= created_at + interval '1 minute'
        AND btrim(created_reason) <> ''
    )
);
CREATE INDEX tax_rates_effective_idx
    ON billing.tax_rates (tenant_id, tax_type, effective_from DESC, effective_until);

CREATE TABLE billing.price_quotes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    price_list_id uuid NOT NULL,
    price_rule_id uuid NOT NULL,
    source_type text NOT NULL,
    source_reference text NOT NULL,
    operator_code text NOT NULL,
    message_class text NOT NULL,
    segment_count bigint NOT NULL,
    unit_minor bigint NOT NULL,
    subtotal_minor bigint NOT NULL,
    currency text NOT NULL,
    price_list_version integer NOT NULL,
    rule_snapshot_hash bytea NOT NULL,
    capability_snapshot jsonb NOT NULL,
    quote_hash bytea NOT NULL,
    quoted_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_by uuid NOT NULL,
    created_reason text NOT NULL,
    created_request_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT price_quotes_tenant_fk FOREIGN KEY (deployment_id, tenant_id)
        REFERENCES platform.tenants (deployment_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_quotes_list_same_tenant_fk FOREIGN KEY (tenant_id, price_list_id, currency)
        REFERENCES billing.price_lists (tenant_id, id, currency) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_quotes_rule_same_tenant_fk FOREIGN KEY (tenant_id, price_rule_id)
        REFERENCES billing.price_rules (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT price_quotes_tenant_id_uidx UNIQUE (tenant_id, id),
    CONSTRAINT price_quotes_source_uidx UNIQUE (tenant_id, source_type, source_reference),
    CONSTRAINT price_quotes_source CHECK (source_type IN ('message', 'campaign', 'test_send', 'package')),
    CONSTRAINT price_quotes_reference_nonempty CHECK (btrim(source_reference) <> ''),
    CONSTRAINT price_quotes_operator CHECK (operator_code ~ '^(\*|[A-Z0-9][A-Z0-9_-]{1,31})$'),
    CONSTRAINT price_quotes_class CHECK (message_class IN ('commercial', 'transactional', 'informational', 'otp')),
    CONSTRAINT price_quotes_amounts CHECK (
        segment_count > 0 AND unit_minor > 0 AND subtotal_minor > 0
        AND subtotal_minor = segment_count * unit_minor
    ),
    CONSTRAINT price_quotes_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT price_quotes_version_positive CHECK (price_list_version > 0),
    CONSTRAINT price_quotes_hashes CHECK (
        octet_length(rule_snapshot_hash) = 32 AND octet_length(quote_hash) = 32
    ),
    CONSTRAINT price_quotes_capability_object CHECK (jsonb_typeof(capability_snapshot) = 'object'),
    CONSTRAINT price_quotes_window CHECK (expires_at > quoted_at),
    CONSTRAINT price_quotes_reason_nonempty CHECK (btrim(created_reason) <> '')
);
CREATE INDEX price_quotes_source_idx
    ON billing.price_quotes (tenant_id, source_type, source_reference, id);

ALTER TABLE billing.wallet_holds
    ADD CONSTRAINT wallet_holds_quote_same_tenant_fk
    FOREIGN KEY (tenant_id, price_quote_id)
    REFERENCES billing.price_quotes (tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT;

ALTER TABLE billing.wallet_balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.wallet_balances FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_transactions FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_postings ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.ledger_postings FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.wallet_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.wallet_holds FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.price_lists ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.price_lists FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.price_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.price_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.tax_rates ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.tax_rates FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.price_quotes ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.price_quotes FORCE ROW LEVEL SECURITY;

CREATE FUNCTION billing.reject_financial_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'append-only financial row cannot be mutated';
END;
$$;
REVOKE ALL ON FUNCTION billing.reject_financial_mutation() FROM PUBLIC;

CREATE TRIGGER ledger_transactions_append_only
BEFORE UPDATE OR DELETE ON billing.ledger_transactions
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER ledger_postings_append_only
BEFORE UPDATE OR DELETE ON billing.ledger_postings
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER price_lists_immutable
BEFORE UPDATE OR DELETE ON billing.price_lists
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER price_rules_immutable
BEFORE UPDATE OR DELETE ON billing.price_rules
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER tax_rates_immutable
BEFORE UPDATE OR DELETE ON billing.tax_rates
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();
CREATE TRIGGER price_quotes_immutable
BEFORE UPDATE OR DELETE ON billing.price_quotes
FOR EACH ROW EXECUTE FUNCTION billing.reject_financial_mutation();

CREATE FUNCTION billing.assert_ledger_transaction_balanced()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
    target_id uuid;
    target_tenant uuid;
    posting_count bigint;
    debit_total numeric(30,0);
    credit_total numeric(30,0);
BEGIN
    IF TG_TABLE_NAME = 'ledger_transactions' THEN
        target_id := COALESCE(NEW.id, OLD.id);
        target_tenant := COALESCE(NEW.tenant_id, OLD.tenant_id);
    ELSE
        target_id := COALESCE(NEW.transaction_id, OLD.transaction_id);
        target_tenant := COALESCE(NEW.tenant_id, OLD.tenant_id);
    END IF;
    SELECT count(*), coalesce(sum(posting.debit_minor), 0), coalesce(sum(posting.credit_minor), 0)
      INTO posting_count, debit_total, credit_total
      FROM billing.ledger_postings AS posting
     WHERE posting.tenant_id = target_tenant
       AND posting.transaction_id = target_id;

    IF posting_count < 2 OR posting_count > 32 OR debit_total <> credit_total OR debit_total <= 0 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'ledger transaction is not balanced';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION billing.assert_ledger_transaction_balanced() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER ledger_transaction_balance_from_header
AFTER INSERT ON billing.ledger_transactions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION billing.assert_ledger_transaction_balanced();
CREATE CONSTRAINT TRIGGER ledger_transaction_balance_from_posting
AFTER INSERT OR UPDATE OR DELETE ON billing.ledger_postings
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION billing.assert_ledger_transaction_balanced();

COMMENT ON TABLE billing.ledger_transactions IS 'Immutable double-entry journal header; corrections are new reversal transactions';
COMMENT ON TABLE billing.wallet_balances IS 'PostgreSQL projection/cache of journal truth; Redis is never authoritative';
COMMENT ON TABLE billing.wallet_holds IS 'Availability reservation only; a hold is not a ledger movement';
COMMENT ON TABLE billing.tax_rates IS 'VAT/OIV decisions are usable only with dated external-professional approval evidence';

RESET ROLE;

-- The existing NOLOGIN constrained definer is required here: FORCE RLS and no
-- table grants prevent runtime roles from assembling half a financial mutation.
-- It receives only the columns needed by the bounded functions below.
GRANT USAGE ON SCHEMA billing, extensions TO app_authz_definer;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id()
    TO app_authz_definer;
GRANT SELECT, INSERT ON billing.wallet_balances, billing.ledger_accounts,
    billing.ledger_transactions, billing.ledger_postings, billing.wallet_holds,
    billing.price_lists, billing.price_rules, billing.tax_rates, billing.price_quotes
    TO app_authz_definer;
GRANT UPDATE (funded_minor, charged_minor, ledger_balance_minor, held_minor, version, updated_at)
    ON billing.wallet_balances TO app_authz_definer;
GRANT UPDATE (status, charge_transaction_id, closed_by, close_reason, closed_request_id, closed_at)
    ON billing.wallet_holds TO app_authz_definer;
ALTER FUNCTION billing.assert_ledger_transaction_balanced() SECURITY DEFINER;
ALTER FUNCTION billing.assert_ledger_transaction_balanced() OWNER TO app_authz_definer;
GRANT CREATE ON SCHEMA billing TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION billing.assert_finance_context(
    requested_tenant uuid,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF private.current_deployment_id() IS NULL
       OR private.current_tenant_id() IS NULL
       OR private.current_tenant_id() <> requested_tenant
       OR private.current_actor_id() IS NULL
       OR private.current_actor_id() <> requested_actor
       OR private.current_request_id() IS NULL
       OR requested_reason IS NULL
       OR btrim(requested_reason) = ''
       OR length(requested_reason) > 200
       OR requested_at IS NULL
       OR requested_at < statement_timestamp() - interval '5 minutes'
       OR requested_at > statement_timestamp() + interval '1 minute' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid finance request context';
    END IF;
END;
$$;

CREATE FUNCTION billing.ledger_open_wallet(
    requested_tenant uuid,
    wallet_id uuid,
    wallet_currency text,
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
    existing_currency text;
    was_replayed boolean := false;
    kind text;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF wallet_currency !~ '^[A-Z]{3}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid wallet currency';
    END IF;

    SELECT currency INTO existing_currency
      FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = wallet_id;
    IF FOUND THEN
        IF existing_currency <> wallet_currency THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'wallet idempotency conflict';
        END IF;
        RETURN true;
    END IF;

    INSERT INTO billing.wallet_balances (
        id, deployment_id, tenant_id, currency, created_by,
        created_reason, created_request_id, created_at, updated_at
    ) VALUES (
        wallet_id, deployment, requested_tenant, wallet_currency, requested_actor,
        requested_reason, request, requested_at, requested_at
    );

    FOREACH kind IN ARRAY ARRAY[
        'prepaid_liability', 'sms_revenue', 'payment_clearing', 'refund',
        'tax_payable', 'provider_cost', 'adjustment'
    ] LOOP
        INSERT INTO billing.ledger_accounts (
            deployment_id, tenant_id, wallet_id, account_type, currency,
            created_by, created_reason, created_request_id, created_at
        ) VALUES (
            deployment, requested_tenant, wallet_id, kind, wallet_currency,
            requested_actor, requested_reason, request, requested_at
        );
    END LOOP;
    RETURN was_replayed;
END;
$$;

CREATE FUNCTION billing.ledger_top_up(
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
    payment_account uuid;
    liability_account uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF amount_minor <= 0 OR btrim(business_reference) = '' OR btrim(external_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid top-up';
    END IF;

    SELECT * INTO existing FROM billing.ledger_transactions
     WHERE tenant_id = requested_tenant
       AND ledger_transactions.business_reference = ledger_top_up.business_reference;
    IF FOUND THEN
        IF existing.event_type <> 'top_up' OR existing.wallet_id <> ledger_top_up.wallet_id
           OR existing.external_reference <> ledger_top_up.external_reference
           OR existing.amount_minor <> ledger_top_up.amount_minor
           OR existing.currency <> ledger_top_up.currency THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'top-up idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;

    -- Wallet is always the first row lock in every monetary operation.
    PERFORM 1 FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = wallet_id AND wallet_balances.currency = ledger_top_up.currency
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet or currency not found';
    END IF;

    SELECT id INTO payment_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND ledger_accounts.wallet_id = ledger_top_up.wallet_id
       AND account_type = 'payment_clearing' AND ledger_accounts.currency = ledger_top_up.currency;
    SELECT id INTO liability_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND ledger_accounts.wallet_id = ledger_top_up.wallet_id
       AND account_type = 'prepaid_liability' AND ledger_accounts.currency = ledger_top_up.currency;

    transaction_id := extensions.gen_random_uuid();
    INSERT INTO billing.ledger_transactions (
        id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
        external_reference, currency, amount_minor, actor_id, reason_code,
        request_id, occurred_at
    ) VALUES (
        transaction_id, deployment, requested_tenant, wallet_id, 'top_up', business_reference,
        external_reference, currency, amount_minor, requested_actor, requested_reason,
        request, requested_at
    );
    INSERT INTO billing.ledger_postings (
        deployment_id, tenant_id, transaction_id, account_id, currency,
        debit_minor, credit_minor, sequence
    ) VALUES
        (deployment, requested_tenant, transaction_id, payment_account, currency, amount_minor, 0, 1),
        (deployment, requested_tenant, transaction_id, liability_account, currency, 0, amount_minor, 2);

    UPDATE billing.wallet_balances
       SET funded_minor = funded_minor + amount_minor,
           ledger_balance_minor = ledger_balance_minor + amount_minor,
           version = version + 1,
           updated_at = requested_at
     WHERE tenant_id = requested_tenant AND id = wallet_id;
    replayed := false;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION billing.wallet_reserve(
    requested_tenant uuid,
    hold_id uuid,
    wallet_id uuid,
    business_reference text,
    external_reference text,
    amount_minor bigint,
    currency text,
    price_snapshot_hash bytea,
    expires_at timestamptz,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_hold_id uuid, status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    existing billing.wallet_holds%ROWTYPE;
    available_minor bigint;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF amount_minor <= 0 OR octet_length(price_snapshot_hash) <> 32 OR expires_at <= requested_at
       OR btrim(business_reference) = '' OR btrim(external_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid wallet reservation';
    END IF;

    SELECT * INTO existing FROM billing.wallet_holds
     WHERE tenant_id = requested_tenant AND id = hold_id;
    IF FOUND THEN
        IF existing.wallet_id <> wallet_reserve.wallet_id
           OR existing.business_reference <> wallet_reserve.business_reference
           OR existing.external_reference <> wallet_reserve.external_reference
           OR existing.amount_minor <> wallet_reserve.amount_minor
           OR existing.currency <> wallet_reserve.currency
           OR existing.price_snapshot_hash <> wallet_reserve.price_snapshot_hash THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'reservation idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, existing.status, true;
        RETURN;
    END IF;

    SELECT ledger_balance_minor - held_minor INTO available_minor
      FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = wallet_id
       AND wallet_balances.currency = wallet_reserve.currency
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet or currency not found';
    END IF;
    IF available_minor < amount_minor THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'insufficient available balance';
    END IF;

    INSERT INTO billing.wallet_holds (
        id, deployment_id, tenant_id, wallet_id, business_reference, external_reference,
        currency, amount_minor, price_snapshot_hash, created_by, created_reason,
        created_request_id, created_at, expires_at
    ) VALUES (
        hold_id, deployment, requested_tenant, wallet_id, business_reference, external_reference,
        currency, amount_minor, price_snapshot_hash, requested_actor, requested_reason,
        request, requested_at, expires_at
    );
    UPDATE billing.wallet_balances
       SET held_minor = held_minor + amount_minor,
           version = version + 1,
           updated_at = requested_at
     WHERE tenant_id = requested_tenant AND id = wallet_id;
    RETURN QUERY SELECT hold_id, 'active'::text, false;
END;
$$;

CREATE FUNCTION billing.wallet_capture(
    requested_tenant uuid,
    hold_id uuid,
    business_reference text,
    external_reference text,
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
    hold_wallet uuid;
    hold billing.wallet_holds%ROWTYPE;
    existing billing.ledger_transactions%ROWTYPE;
    liability_account uuid;
    revenue_account uuid;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    SELECT wallet_id INTO hold_wallet FROM billing.wallet_holds
     WHERE tenant_id = requested_tenant AND id = hold_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet hold not found';
    END IF;

    -- Deterministic lock order: wallet first, then hold.
    PERFORM 1 FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = hold_wallet FOR UPDATE;
    SELECT * INTO hold FROM billing.wallet_holds
     WHERE tenant_id = requested_tenant AND id = hold_id FOR UPDATE;

    SELECT * INTO existing FROM billing.ledger_transactions
     WHERE tenant_id = requested_tenant
       AND ledger_transactions.business_reference = wallet_capture.business_reference;
    IF FOUND THEN
        IF hold.status <> 'captured' OR hold.charge_transaction_id <> existing.id
           OR existing.event_type <> 'message_charge'
           OR existing.external_reference <> wallet_capture.external_reference
           OR existing.amount_minor <> hold.amount_minor THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'capture idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;
    IF hold.status <> 'active' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'wallet hold is closed';
    END IF;

    SELECT id INTO liability_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND wallet_id = hold.wallet_id
       AND account_type = 'prepaid_liability' AND currency = hold.currency;
    SELECT id INTO revenue_account FROM billing.ledger_accounts
     WHERE tenant_id = requested_tenant AND wallet_id = hold.wallet_id
       AND account_type = 'sms_revenue' AND currency = hold.currency;

    transaction_id := extensions.gen_random_uuid();
    INSERT INTO billing.ledger_transactions (
        id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
        external_reference, currency, amount_minor, actor_id, reason_code,
        request_id, occurred_at, metadata
    ) VALUES (
        transaction_id, deployment, requested_tenant, hold.wallet_id, 'message_charge', business_reference,
        external_reference, hold.currency, hold.amount_minor, requested_actor, requested_reason,
        request, requested_at, jsonb_build_object('price_snapshot_hash', encode(hold.price_snapshot_hash, 'hex'))
    );
    INSERT INTO billing.ledger_postings (
        deployment_id, tenant_id, transaction_id, account_id, currency,
        debit_minor, credit_minor, sequence
    ) VALUES
        (deployment, requested_tenant, transaction_id, liability_account, hold.currency, hold.amount_minor, 0, 1),
        (deployment, requested_tenant, transaction_id, revenue_account, hold.currency, 0, hold.amount_minor, 2);

    UPDATE billing.wallet_balances
       SET charged_minor = charged_minor + hold.amount_minor,
           ledger_balance_minor = ledger_balance_minor - hold.amount_minor,
           held_minor = held_minor - hold.amount_minor,
           version = version + 1,
           updated_at = requested_at
     WHERE tenant_id = requested_tenant AND id = hold.wallet_id;
    UPDATE billing.wallet_holds
       SET status = 'captured', charge_transaction_id = transaction_id,
           closed_by = requested_actor, close_reason = requested_reason,
           closed_request_id = request, closed_at = requested_at
     WHERE tenant_id = requested_tenant AND id = hold_id;
    replayed := false;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION billing.wallet_close_hold(
    requested_tenant uuid,
    hold_id uuid,
    target_status text,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz
)
RETURNS TABLE(result_hold_id uuid, status text, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    request uuid := private.current_request_id();
    hold_wallet uuid;
    hold billing.wallet_holds%ROWTYPE;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF target_status NOT IN ('released', 'expired') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid hold close status';
    END IF;
    SELECT wallet_id INTO hold_wallet FROM billing.wallet_holds
     WHERE tenant_id = requested_tenant AND id = hold_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'wallet hold not found';
    END IF;
    PERFORM 1 FROM billing.wallet_balances
     WHERE tenant_id = requested_tenant AND id = hold_wallet FOR UPDATE;
    SELECT * INTO hold FROM billing.wallet_holds
     WHERE tenant_id = requested_tenant AND id = hold_id FOR UPDATE;

    IF hold.status = target_status THEN
        RETURN QUERY SELECT hold.id, hold.status, true;
        RETURN;
    END IF;
    IF hold.status <> 'active' OR (target_status = 'expired' AND requested_at < hold.expires_at) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'wallet hold cannot be closed';
    END IF;

    UPDATE billing.wallet_balances
       SET held_minor = held_minor - hold.amount_minor,
           version = version + 1,
           updated_at = requested_at
     WHERE tenant_id = requested_tenant AND id = hold.wallet_id;
    UPDATE billing.wallet_holds
       SET status = target_status, closed_by = requested_actor,
           close_reason = requested_reason, closed_request_id = request,
           closed_at = requested_at
     WHERE tenant_id = requested_tenant AND id = hold_id;
    RETURN QUERY SELECT hold_id, target_status, false;
END;
$$;

CREATE FUNCTION billing.wallet_snapshot(requested_tenant uuid, wallet_id uuid)
RETURNS TABLE(
    tenant_id uuid,
    result_wallet_id uuid,
    currency text,
    funded_minor bigint,
    charged_minor bigint,
    held_minor bigint,
    available_minor bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT wallet.tenant_id, wallet.id, wallet.currency, wallet.funded_minor,
           wallet.charged_minor, wallet.held_minor,
           wallet.ledger_balance_minor - wallet.held_minor
      FROM billing.wallet_balances AS wallet
     WHERE private.current_deployment_id() IS NOT NULL
       AND private.current_tenant_id() = requested_tenant
       AND wallet.deployment_id = private.current_deployment_id()
       AND wallet.tenant_id = requested_tenant
       AND wallet.id = wallet_id
$$;

CREATE FUNCTION billing.ledger_transaction_snapshot(requested_tenant uuid, requested_transaction_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT jsonb_build_object(
        'id', transaction.id,
        'tenant_id', transaction.tenant_id,
        'business_key', transaction.business_reference,
        'reference_id', transaction.external_reference,
        'currency', transaction.currency,
        'occurred_at', transaction.occurred_at,
        'postings', jsonb_agg(
            jsonb_build_object(
                'account_id', posting.account_id,
                'debit_minor', posting.debit_minor,
                'credit_minor', posting.credit_minor
            ) ORDER BY posting.sequence
        )
    )
      FROM billing.ledger_transactions AS transaction
      JOIN billing.ledger_postings AS posting
        ON posting.tenant_id = transaction.tenant_id
       AND posting.transaction_id = transaction.id
     WHERE private.current_deployment_id() IS NOT NULL
       AND private.current_tenant_id() = requested_tenant
       AND transaction.deployment_id = private.current_deployment_id()
       AND transaction.tenant_id = requested_tenant
       AND transaction.id = requested_transaction_id
     GROUP BY transaction.id
$$;

CREATE FUNCTION billing.wallet_hold_snapshot(requested_tenant uuid, requested_hold_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT jsonb_build_object(
        'id', hold.id,
        'tenant_id', hold.tenant_id,
        'wallet_id', hold.wallet_id,
        'reference_id', hold.external_reference,
        'amount_minor', hold.amount_minor,
        'currency', hold.currency,
        'price_snapshot_hash', encode(hold.price_snapshot_hash, 'hex'),
        'status', hold.status,
        'created_at', hold.created_at,
        'closed_at', hold.closed_at,
        'charge_transaction_id', hold.charge_transaction_id
    )
      FROM billing.wallet_holds AS hold
     WHERE private.current_deployment_id() IS NOT NULL
       AND private.current_tenant_id() = requested_tenant
       AND hold.deployment_id = private.current_deployment_id()
       AND hold.tenant_id = requested_tenant
       AND hold.id = requested_hold_id
$$;

CREATE FUNCTION billing.ledger_reverse(
    requested_tenant uuid,
    original_transaction_id uuid,
    business_reference text,
    external_reference text,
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
    original billing.ledger_transactions%ROWTYPE;
    existing billing.ledger_transactions%ROWTYPE;
    posting billing.ledger_postings%ROWTYPE;
    next_sequence smallint := 0;
    wallet billing.wallet_balances%ROWTYPE;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF btrim(business_reference) = '' OR btrim(external_reference) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid reversal reference';
    END IF;
    SELECT * INTO existing FROM billing.ledger_transactions
     WHERE tenant_id = requested_tenant
       AND ledger_transactions.business_reference = ledger_reverse.business_reference;
    IF FOUND THEN
        IF existing.event_type <> 'reversal'
           OR existing.reverses_transaction_id <> original_transaction_id
           OR existing.external_reference <> ledger_reverse.external_reference THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'reversal idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, true;
        RETURN;
    END IF;

    SELECT * INTO original FROM billing.ledger_transactions
     WHERE tenant_id = requested_tenant AND id = original_transaction_id;
    IF NOT FOUND OR original.event_type = 'reversal' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'transaction cannot be reversed';
    END IF;
    IF original.wallet_id IS NOT NULL THEN
        SELECT * INTO wallet FROM billing.wallet_balances
         WHERE tenant_id = requested_tenant AND id = original.wallet_id FOR UPDATE;
    END IF;
    IF original.event_type = 'top_up'
       AND (wallet.ledger_balance_minor - original.amount_minor < wallet.held_minor
            OR wallet.funded_minor < original.amount_minor) THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'top-up reversal would make available balance negative';
    END IF;
    IF original.event_type = 'message_charge' AND wallet.charged_minor < original.amount_minor THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'charge projection cannot be reversed';
    END IF;
    IF original.wallet_id IS NOT NULL
       AND original.event_type NOT IN ('top_up', 'message_charge', 'refund') THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'wallet event has no safe reversal projection';
    END IF;

    transaction_id := extensions.gen_random_uuid();
    INSERT INTO billing.ledger_transactions (
        id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
        external_reference, currency, amount_minor, reverses_transaction_id,
        actor_id, reason_code, request_id, occurred_at, metadata
    ) VALUES (
        transaction_id, deployment, requested_tenant, original.wallet_id, 'reversal', business_reference,
        external_reference, original.currency, original.amount_minor, original.id,
        requested_actor, requested_reason, request, requested_at,
        jsonb_build_object('original_event_type', original.event_type)
    );
    FOR posting IN
        SELECT * FROM billing.ledger_postings
         WHERE tenant_id = requested_tenant AND ledger_postings.transaction_id = original.id
         ORDER BY sequence
    LOOP
        next_sequence := next_sequence + 1;
        INSERT INTO billing.ledger_postings (
            deployment_id, tenant_id, transaction_id, account_id, currency,
            debit_minor, credit_minor, sequence
        ) VALUES (
            deployment, requested_tenant, transaction_id, posting.account_id, posting.currency,
            posting.credit_minor, posting.debit_minor, next_sequence
        );
    END LOOP;

    IF original.event_type = 'top_up' THEN
        UPDATE billing.wallet_balances
           SET funded_minor = funded_minor - original.amount_minor,
               ledger_balance_minor = ledger_balance_minor - original.amount_minor,
               version = version + 1, updated_at = requested_at
         WHERE tenant_id = requested_tenant AND id = original.wallet_id;
    ELSIF original.event_type = 'message_charge' THEN
        UPDATE billing.wallet_balances
           SET charged_minor = charged_minor - original.amount_minor,
               ledger_balance_minor = ledger_balance_minor + original.amount_minor,
               version = version + 1, updated_at = requested_at
         WHERE tenant_id = requested_tenant AND id = original.wallet_id;
    ELSIF original.event_type = 'refund' THEN
        UPDATE billing.wallet_balances
           SET funded_minor = funded_minor + original.amount_minor,
               ledger_balance_minor = ledger_balance_minor + original.amount_minor,
               version = version + 1, updated_at = requested_at
         WHERE tenant_id = requested_tenant AND id = original.wallet_id;
    END IF;
    replayed := false;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION billing.create_price_quote(
    requested_tenant uuid,
    quote_id uuid,
    price_rule_id uuid,
    source_type text,
    source_reference text,
    segment_count bigint,
    requested_actor uuid,
    requested_reason text,
    requested_at timestamptz,
    expires_at timestamptz
)
RETURNS TABLE(result_quote_id uuid, subtotal_minor bigint, quote_hash bytea, replayed boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    deployment uuid := private.current_deployment_id();
    request uuid := private.current_request_id();
    rule billing.price_rules%ROWTYPE;
    list billing.price_lists%ROWTYPE;
    existing billing.price_quotes%ROWTYPE;
    computed_subtotal bigint;
    computed_hash bytea;
BEGIN
    PERFORM billing.assert_finance_context(requested_tenant, requested_actor, requested_reason, requested_at);
    IF source_type NOT IN ('message', 'campaign', 'test_send', 'package')
       OR btrim(source_reference) = '' OR segment_count <= 0 OR expires_at <= requested_at THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid price quote';
    END IF;
    SELECT * INTO existing FROM billing.price_quotes
     WHERE tenant_id = requested_tenant
       AND price_quotes.source_type = create_price_quote.source_type
       AND price_quotes.source_reference = create_price_quote.source_reference;
    IF FOUND THEN
        IF existing.id <> quote_id OR existing.price_rule_id <> create_price_quote.price_rule_id
           OR existing.segment_count <> create_price_quote.segment_count THEN
            RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'price quote idempotency conflict';
        END IF;
        RETURN QUERY SELECT existing.id, existing.subtotal_minor, existing.quote_hash, true;
        RETURN;
    END IF;

    SELECT * INTO rule FROM billing.price_rules
     WHERE tenant_id = requested_tenant AND id = price_rule_id;
    IF NOT FOUND OR segment_count < rule.min_segments
       OR (rule.max_segments IS NOT NULL AND segment_count > rule.max_segments) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'price rule does not match volume';
    END IF;
    SELECT * INTO list FROM billing.price_lists
     WHERE tenant_id = requested_tenant AND id = rule.price_list_id;
    IF NOT FOUND OR list.status <> 'approved' OR requested_at < list.effective_from
       OR (list.effective_until IS NOT NULL AND requested_at >= list.effective_until) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'price list is not approved and effective';
    END IF;
    computed_subtotal := segment_count * rule.unit_minor;
    computed_hash := extensions.digest(
        concat_ws('|', requested_tenant::text, quote_id::text, list.id::text, list.version::text,
            rule.id::text, encode(rule.rule_hash, 'hex'), source_type, source_reference,
            segment_count::text, rule.unit_minor::text, computed_subtotal::text, rule.currency,
            requested_at::text, expires_at::text),
        'sha256'
    );
    INSERT INTO billing.price_quotes (
        id, deployment_id, tenant_id, price_list_id, price_rule_id,
        source_type, source_reference, operator_code, message_class,
        segment_count, unit_minor, subtotal_minor, currency, price_list_version,
        rule_snapshot_hash, capability_snapshot, quote_hash, quoted_at, expires_at,
        created_by, created_reason, created_request_id, created_at
    ) VALUES (
        quote_id, deployment, requested_tenant, list.id, rule.id,
        source_type, source_reference, rule.operator_code, rule.message_class,
        segment_count, rule.unit_minor, computed_subtotal, rule.currency, list.version,
        rule.rule_hash, rule.route_capability_snapshot, computed_hash, requested_at, expires_at,
        requested_actor, requested_reason, request, requested_at
    );
    RETURN QUERY SELECT quote_id, computed_subtotal, computed_hash, false;
END;
$$;

REVOKE ALL ON FUNCTION billing.assert_finance_context(uuid, uuid, text, timestamptz),
    billing.ledger_open_wallet(uuid, uuid, text, uuid, text, timestamptz),
    billing.ledger_top_up(uuid, uuid, text, text, bigint, text, uuid, text, timestamptz),
    billing.wallet_reserve(uuid, uuid, uuid, text, text, bigint, text, bytea, timestamptz, uuid, text, timestamptz),
    billing.wallet_capture(uuid, uuid, text, text, uuid, text, timestamptz),
    billing.wallet_close_hold(uuid, uuid, text, uuid, text, timestamptz),
    billing.wallet_snapshot(uuid, uuid),
    billing.ledger_transaction_snapshot(uuid, uuid),
    billing.wallet_hold_snapshot(uuid, uuid),
    billing.ledger_reverse(uuid, uuid, text, text, uuid, text, timestamptz),
    billing.create_price_quote(uuid, uuid, uuid, text, text, bigint, uuid, text, timestamptz, timestamptz)
    FROM PUBLIC, anon, authenticated, service_role;

RESET ROLE;
REVOKE CREATE ON SCHEMA billing FROM app_authz_definer;

GRANT USAGE ON SCHEMA billing TO svc_billing;
GRANT EXECUTE ON FUNCTION
    billing.ledger_open_wallet(uuid, uuid, text, uuid, text, timestamptz),
    billing.ledger_top_up(uuid, uuid, text, text, bigint, text, uuid, text, timestamptz),
    billing.wallet_reserve(uuid, uuid, uuid, text, text, bigint, text, bytea, timestamptz, uuid, text, timestamptz),
    billing.wallet_capture(uuid, uuid, text, text, uuid, text, timestamptz),
    billing.wallet_close_hold(uuid, uuid, text, uuid, text, timestamptz),
    billing.wallet_snapshot(uuid, uuid),
    billing.ledger_transaction_snapshot(uuid, uuid),
    billing.wallet_hold_snapshot(uuid, uuid),
    billing.ledger_reverse(uuid, uuid, text, text, uuid, text, timestamptz),
    billing.create_price_quote(uuid, uuid, uuid, text, text, bigint, uuid, text, timestamptz, timestamptz)
    TO svc_billing;

REVOKE REFERENCES ON TABLE platform.tenants FROM owner_billing;
REVOKE USAGE ON SCHEMA platform FROM owner_billing;

COMMIT;
