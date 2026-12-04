\set ON_ERROR_STOP on
BEGIN;

CREATE FUNCTION pg_temp.assert_true(condition boolean, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'assertion failed: %', description;
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, description text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    actual_state text;
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    END;
    IF actual_state IS DISTINCT FROM expected_state THEN
        RAISE EXCEPTION 'assertion failed: % (expected %, got %)',
            description, expected_state, coalesce(actual_state, 'no error');
    END IF;
END;
$$;

DO $grant_temp$
DECLARE
    temp_schema text;
    role_name text;
BEGIN
    SELECT nspname INTO STRICT temp_schema FROM pg_namespace WHERE oid = pg_my_temp_schema();
    FOREACH role_name IN ARRAY ARRAY[
        'svc_billing', 'svc_archive', 'svc_control_api', 'authenticated', 'service_role'
    ] LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', temp_schema, role_name);
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_true(boolean,text) TO %I',
            temp_schema, role_name
        );
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION %I.assert_sqlstate(text,text,text) TO %I',
            temp_schema, role_name
        );
    END LOOP;
END;
$grant_temp$;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('billing', 'wallet_balances'),
            ('billing', 'ledger_accounts'),
            ('billing', 'ledger_transactions'),
            ('billing', 'ledger_postings'),
            ('billing', 'wallet_holds'),
            ('billing', 'price_lists'),
            ('billing', 'price_rules'),
            ('billing', 'tax_rates'),
            ('billing', 'price_quotes'),
            ('billing', 'payments'),
            ('billing', 'payment_attempts'),
            ('billing', 'refunds'),
            ('billing', 'packages'),
            ('billing', 'package_purchases'),
            ('billing', 'credits'),
            ('billing', 'invoices'),
            ('billing', 'invoice_lines'),
            ('billing', 'invoice_provider_events'),
            ('billing', 'provider_costs'),
            ('billing', 'cdr_imports'),
            ('billing', 'settlement_runs'),
            ('billing', 'provider_cdrs'),
            ('billing', 'settlement_differences'),
            ('reporting', 'projection_definitions'),
            ('reporting', 'projection_checkpoints'),
            ('reporting', 'clickhouse_insert_receipts'),
            ('reporting', 'export_schedules'),
            ('reporting', 'export_jobs')
        ) expected(schema_name, table_name)
        LEFT JOIN pg_class relation ON relation.relname = expected.table_name
        LEFT JOIN pg_namespace namespace
          ON namespace.oid = relation.relnamespace
         AND namespace.nspname = expected.schema_name
        WHERE relation.oid IS NULL OR NOT relation.relrowsecurity OR NOT relation.relforcerowsecurity
    ),
    'all Phase 5 tenant tables have ENABLE and FORCE RLS'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM pg_roles
         WHERE rolname IN ('owner_billing', 'owner_reporting', 'svc_billing', 'svc_archive')
           AND (rolcanlogin OR rolbypassrls OR rolsuper)
    ),
    'finance owner and runtime roles cannot login, bypass RLS, or act as superuser'
);

SELECT pg_temp.assert_true(
    NOT has_table_privilege('svc_billing', 'billing.wallet_balances', 'UPDATE')
    AND NOT has_table_privilege('svc_billing', 'billing.ledger_transactions', 'INSERT')
    AND NOT has_table_privilege('svc_billing', 'billing.payments', 'UPDATE')
    AND NOT has_table_privilege('svc_archive', 'reporting.export_jobs', 'UPDATE')
    AND NOT has_table_privilege('svc_control_api', 'billing.wallet_balances', 'SELECT')
    AND NOT has_table_privilege('service_role', 'billing.ledger_transactions', 'SELECT')
    AND has_function_privilege(
        'svc_billing',
        'billing.wallet_reserve(uuid,uuid,uuid,text,text,bigint,text,bytea,timestamptz,uuid,text,timestamptz)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_billing',
        'billing.refund_apply_result(uuid,uuid,uuid,text,text,bytea,text,bytea,text,uuid,text,timestamptz)',
        'EXECUTE'
    )
    AND NOT has_function_privilege(
        'svc_billing',
        'billing.ledger_refund(uuid,uuid,text,text,bigint,text,uuid,text,timestamptz)',
        'EXECUTE'
    )
    AND has_function_privilege(
        'svc_archive',
        'reporting.export_complete(uuid,uuid,uuid,bytea,bytea,uuid,text,timestamptz)',
        'EXECUTE'
    ),
    'T31 finance roles receive bounded RPCs and no direct table mutation'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema IN ('billing', 'reporting')
           AND column_name IN (
               'pan', 'card_number', 'cvv', 'cvc', 'cardholder', 'raw_url', 'signed_url'
           )
    ),
    'payment and export schemas contain neither raw card data nor durable signed URLs'
);

SELECT set_config('app.deployment_id', '30000000-0000-4000-8000-000000000001', true);
SELECT set_config('app.tenant_id', '40000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.actor_id', '93000000-0000-4000-8000-00000000000a', true);
SELECT set_config('app.request_id', '94000000-0000-4000-8000-000000000001', true);
SET LOCAL ROLE svc_billing;

SELECT pg_temp.assert_true(
    NOT billing.ledger_open_wallet(
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001',
        'XTS', '93000000-0000-4000-8000-00000000000a',
        'initial prepaid wallet', statement_timestamp()
    ),
    'wallet is opened through a narrow actor-bound RPC'
);
SELECT pg_temp.assert_true(
    billing.ledger_open_wallet(
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001',
        'XTS', '93000000-0000-4000-8000-00000000000a',
        'initial prepaid wallet', statement_timestamp()
    ),
    'wallet open replay is idempotent'
);

SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.ledger_top_up(
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001',
        'topup-fixture-1', 'payment-fixture-1', 10, 'XTS',
        '93000000-0000-4000-8000-00000000000a', 'confirmed payment', statement_timestamp()
    )),
    'top-up creates one double-entry transaction'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
    (SELECT replayed FROM billing.ledger_top_up(
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001',
        'topup-fixture-1', 'payment-fixture-1', 10, 'XTS',
        '93000000-0000-4000-8000-00000000000a', 'confirmed payment', statement_timestamp()
    )),
    'top-up replay does not create a second journal entry'
);

SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.wallet_reserve(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000100',
        'b5000000-0000-4000-8000-000000000001',
        'campaign-100', 'campaign-100', 100, 'XTS',
        decode(repeat('11', 32), 'hex'), statement_timestamp() + interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'all-or-nothing campaign reserve', statement_timestamp()
    )$$,
    'P0001',
    'T18 all-or-nothing policy rejects a 100-unit campaign against a 10-unit wallet'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.wallet_reserve(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000099',
        'b5000000-0000-4000-8000-000000000001',
        'currency-mismatch', 'message-currency', 1, 'USD',
        decode(repeat('12', 32), 'hex'), statement_timestamp() + interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'currency mismatch attack', statement_timestamp()
    )$$,
    '22023',
    'currency mismatch is rejected before a hold exists'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.wallet_reserve(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000098',
        'b5000000-0000-4000-8000-000000000001',
        'actor-tamper', 'message-actor', 1, 'XTS',
        decode(repeat('13', 32), 'hex'), statement_timestamp() + interval '1 hour',
        '93000000-0000-4000-8000-00000000000b', 'forged actor', statement_timestamp()
    )$$,
    '42501',
    'finance actor cannot differ from transaction context'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.wallet_reserve(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000097',
        'b5000000-0000-4000-8000-000000000001',
        'time-tamper', 'message-time', 1, 'XTS',
        decode(repeat('14', 32), 'hex'), statement_timestamp() + interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'stale financial request',
        statement_timestamp() - interval '1 hour'
    )$$,
    '42501',
    'stale financial mutation timestamp is rejected'
);

SELECT pg_temp.assert_true(
    (SELECT status = 'active' AND NOT replayed FROM billing.wallet_reserve(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000001',
        'b5000000-0000-4000-8000-000000000001',
        'message-hold-1', 'message-1', 1, 'XTS',
        decode(repeat('21', 32), 'hex'), statement_timestamp() + interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'message reservation', statement_timestamp()
    )),
    'wallet hold reserves one unit'
);
SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.wallet_capture(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000001',
        'charge-message-1', 'message-1',
        '93000000-0000-4000-8000-00000000000a', 'provider accepted message', statement_timestamp()
    )),
    'capture consumes the immutable hold amount'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
    (SELECT replayed FROM billing.wallet_capture(
        '40000000-0000-4000-8000-00000000000a',
        'b5100000-0000-4000-8000-000000000001',
        'charge-message-1', 'message-1',
        '93000000-0000-4000-8000-00000000000a', 'provider accepted message', statement_timestamp()
    )),
    'double capture returns the original journal transaction'
);
SELECT pg_temp.assert_true(
    (SELECT charged_minor = 1 AND held_minor = 0 AND available_minor = 9
       FROM billing.wallet_snapshot(
           '40000000-0000-4000-8000-00000000000a',
           'b5000000-0000-4000-8000-000000000001'
       )),
    'captured wallet projection equals journal truth'
);

SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.ledger_reverse(
        '40000000-0000-4000-8000-00000000000a',
        (SELECT transaction_id FROM billing.wallet_capture(
            '40000000-0000-4000-8000-00000000000a',
            'b5100000-0000-4000-8000-000000000001',
            'charge-message-1', 'message-1',
            '93000000-0000-4000-8000-00000000000a', 'provider accepted message', statement_timestamp()
        )),
        'reverse-charge-1', 'correction-1',
        '93000000-0000-4000-8000-00000000000a', 'approved correction by reversal', statement_timestamp()
    )),
    'financial correction is a new reversing journal transaction'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
    (SELECT charged_minor = 0 AND available_minor = 10
       FROM billing.wallet_snapshot(
           '40000000-0000-4000-8000-00000000000a',
           'b5000000-0000-4000-8000-000000000001'
       )),
    'charge reversal repairs the wallet projection without rewriting history'
);

RESET ROLE;

SELECT pg_temp.assert_sqlstate(
    $$UPDATE billing.ledger_transactions SET reason_code = 'tamper'
       WHERE tenant_id = '40000000-0000-4000-8000-00000000000a' LIMIT 1$$,
    '42601',
    'PostgreSQL rejects UPDATE LIMIT syntax before any financial mutation'
);
SELECT pg_temp.assert_sqlstate(
    $$UPDATE billing.ledger_transactions SET reason_code = 'tamper'
       WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'ledger transaction update is blocked even for migration admin'
);
SELECT pg_temp.assert_sqlstate(
    $$DELETE FROM billing.ledger_postings
       WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'$$,
    '55000',
    'ledger posting delete is blocked even for migration admin'
);

CREATE FUNCTION pg_temp.attempt_unbalanced_transaction()
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    target_account uuid;
    target_transaction uuid := 'b5200000-0000-4000-8000-000000000001';
BEGIN
    SELECT id INTO STRICT target_account FROM billing.ledger_accounts
     WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
       AND wallet_id = 'b5000000-0000-4000-8000-000000000001'
       AND account_type = 'adjustment';
    INSERT INTO billing.ledger_transactions (
        id, deployment_id, tenant_id, wallet_id, event_type, business_reference,
        external_reference, currency, amount_minor, actor_id, reason_code,
        request_id, occurred_at
    ) VALUES (
        target_transaction, '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001', 'adjustment',
        'unbalanced-fixture', 'unbalanced-fixture', 'XTS', 1,
        '93000000-0000-4000-8000-00000000000a', 'negative test',
        '94000000-0000-4000-8000-000000000001', statement_timestamp()
    );
    INSERT INTO billing.ledger_postings (
        deployment_id, tenant_id, transaction_id, account_id,
        currency, debit_minor, credit_minor, sequence
    ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a', target_transaction,
        target_account, 'XTS', 1, 0, 1
    );
    SET CONSTRAINTS ALL IMMEDIATE;
END;
$$;
SELECT pg_temp.assert_sqlstate(
    $$SELECT pg_temp.attempt_unbalanced_transaction()$$,
    '23514',
    'deferred journal validation rejects an unbalanced transaction'
);
SET CONSTRAINTS ALL DEFERRED;

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO billing.ledger_postings (
        deployment_id, tenant_id, transaction_id, account_id,
        currency, debit_minor, credit_minor, sequence
    ) SELECT
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a', transaction.id, account.id,
        transaction.currency, 1, 1, 31
      FROM billing.ledger_transactions AS transaction
      JOIN billing.ledger_accounts AS account
        ON account.tenant_id = transaction.tenant_id
       AND account.wallet_id = transaction.wallet_id
     WHERE transaction.tenant_id = '40000000-0000-4000-8000-00000000000a'
     LIMIT 1$$,
    '23514',
    'a posting cannot contain both debit and credit'
);

INSERT INTO billing.price_lists (
    id, deployment_id, tenant_id, version, name, currency, status,
    effective_from, approved_by, approval_evidence_hash, approved_at,
    created_by, created_reason, created_request_id
) VALUES
    ('b5300000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 1, 'Price V1', 'TRY', 'approved',
     statement_timestamp() - interval '1 day', '93000000-0000-4000-8000-00000000000a',
     decode(repeat('31', 32), 'hex'), statement_timestamp() - interval '1 day',
     '93000000-0000-4000-8000-00000000000a', 'approved pricing',
     '94000000-0000-4000-8000-000000000001'),
    ('b5300000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 2, 'Price V2', 'TRY', 'approved',
     statement_timestamp() - interval '1 hour', '93000000-0000-4000-8000-00000000000a',
     decode(repeat('32', 32), 'hex'), statement_timestamp() - interval '1 hour',
     '93000000-0000-4000-8000-00000000000a', 'approved pricing',
     '94000000-0000-4000-8000-000000000001');
INSERT INTO billing.price_rules (
    id, deployment_id, tenant_id, price_list_id, operator_code, message_class,
    min_segments, unit_minor, currency, route_capability_snapshot, rule_hash,
    created_by, created_reason, created_request_id
) VALUES
    ('b5310000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 'b5300000-0000-4000-8000-000000000001',
     '*', 'commercial', 1, 7, 'TRY', '{"encoding":"gsm7"}', decode(repeat('33', 32), 'hex'),
     '93000000-0000-4000-8000-00000000000a', 'approved pricing rule',
     '94000000-0000-4000-8000-000000000001'),
    ('b5310000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 'b5300000-0000-4000-8000-000000000002',
     '*', 'commercial', 1, 9, 'TRY', '{"encoding":"gsm7"}', decode(repeat('34', 32), 'hex'),
     '93000000-0000-4000-8000-00000000000a', 'approved pricing rule',
     '94000000-0000-4000-8000-000000000001');

INSERT INTO billing.tax_rates (
    id, deployment_id, tenant_id, tax_type, version, rate_basis_points,
    calculation_order, compound_on_previous, effective_from, decision_status,
    external_decision_reference, approval_evidence_hash, approved_by,
    approved_at, created_reason, created_request_id
) VALUES (
    'b5320000-0000-4000-8000-000000000001',
    '30000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-00000000000a',
    'VAT', 1, 2000, 2, true, statement_timestamp() - interval '1 day',
    'approved_external', 'tax-advisor-decision-2026-001',
    decode(repeat('35', 32), 'hex'), '93000000-0000-4000-8000-00000000000a',
    statement_timestamp() - interval '1 day', 'external professional approval',
    '94000000-0000-4000-8000-000000000001'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO billing.tax_rates (
        deployment_id, tenant_id, tax_type, version, rate_basis_points,
        calculation_order, compound_on_previous, effective_from, decision_status,
        external_decision_reference, approval_evidence_hash, approved_by,
        approved_at, created_reason, created_request_id
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a', 'OIV', 1, 1000,
        1, false, statement_timestamp(), 'pending', '',
        decode(repeat('36', 32), 'hex'), '93000000-0000-4000-8000-00000000000a',
        statement_timestamp(), 'unapproved tax', '94000000-0000-4000-8000-000000000001'
      )$$,
    '23514',
    'VAT/OIV decision fails closed without external approval'
);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
    (SELECT subtotal_minor = 14 AND NOT replayed FROM billing.create_price_quote(
        '40000000-0000-4000-8000-00000000000a',
        'b5330000-0000-4000-8000-000000000001',
        'b5310000-0000-4000-8000-000000000001',
        'campaign', 'campaign-price-snapshot-1', 2,
        '93000000-0000-4000-8000-00000000000a', 'campaign immutable quote',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    )),
    'T47 initial campaign quote snapshots V1 price'
);
SELECT pg_temp.assert_true(
    (SELECT subtotal_minor = 14 AND replayed FROM billing.create_price_quote(
        '40000000-0000-4000-8000-00000000000a',
        'b5330000-0000-4000-8000-000000000001',
        'b5310000-0000-4000-8000-000000000001',
        'campaign', 'campaign-price-snapshot-1', 2,
        '93000000-0000-4000-8000-00000000000a', 'campaign immutable quote',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    )),
    'T47 price change cannot alter an existing quote'
);
SELECT pg_temp.assert_true(
    (SELECT subtotal_minor = 18 FROM billing.create_price_quote(
        '40000000-0000-4000-8000-00000000000a',
        'b5330000-0000-4000-8000-000000000002',
        'b5310000-0000-4000-8000-000000000002',
        'campaign', 'campaign-price-snapshot-2', 2,
        '93000000-0000-4000-8000-00000000000a', 'new campaign quote',
        statement_timestamp(), statement_timestamp() + interval '1 hour'
    )),
    'new campaign explicitly uses the new price version'
);
RESET ROLE;
SELECT pg_temp.assert_sqlstate(
    $$UPDATE billing.price_quotes SET subtotal_minor = 1
       WHERE id = 'b5330000-0000-4000-8000-000000000001'$$,
    '55000',
    'price snapshot tampering is rejected'
);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.payment_create(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000001',
        'b5000000-0000-4000-8000-000000000001',
        'order-payment-1', 10, 'XTS', decode(repeat('41', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'customer top-up', statement_timestamp()
    )),
    'token-only payment is created idempotently'
);
SELECT pg_temp.assert_true(
    (SELECT payment_status = 'succeeded' AND NOT replayed FROM billing.payment_apply_attempt(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000001',
        'b5410000-0000-4000-8000-000000000001',
        'callback', 'payment-attempt-1', decode(repeat('42', 32), 'hex'),
        'succeeded', decode(repeat('43', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'verified provider callback', statement_timestamp()
    )),
    'successful callback posts exactly one ledger top-up'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
    (SELECT replayed FROM billing.payment_apply_attempt(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000001',
        'b5410000-0000-4000-8000-000000000001',
        'callback', 'payment-attempt-1', decode(repeat('42', 32), 'hex'),
        'succeeded', decode(repeat('43', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'verified provider callback', statement_timestamp()
    )),
    'payment callback replay has no second financial effect'
);

SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.payment_create(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000002',
        'b5000000-0000-4000-8000-000000000001',
        'order-payment-unknown', 5, 'XTS', decode(repeat('44', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'ambiguous payment', statement_timestamp()
    )),
    'second payment is created'
);
SELECT pg_temp.assert_true(
    (SELECT payment_status = 'unknown' FROM billing.payment_apply_attempt(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000002',
        'b5410000-0000-4000-8000-000000000002',
        'start', 'payment-attempt-unknown', decode(repeat('45', 32), 'hex'),
        'unknown', decode(repeat('46', 32), 'hex'), 'provider_timeout',
        '93000000-0000-4000-8000-00000000000a', 'ambiguous provider timeout', statement_timestamp()
    )),
    'ambiguous payment stays unknown'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.payment_apply_attempt(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000002',
        'b5410000-0000-4000-8000-000000000003',
        'callback', 'payment-attempt-forged-success', decode(repeat('47', 32), 'hex'),
        'succeeded', decode(repeat('48', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'unreconciled callback', statement_timestamp()
    )$$,
    '55000',
    'unknown payment cannot become successful without reconciliation'
);
SELECT pg_temp.assert_true(
    (SELECT payment_status = 'succeeded' FROM billing.payment_apply_attempt(
        '40000000-0000-4000-8000-00000000000a',
        'b5400000-0000-4000-8000-000000000002',
        'b5410000-0000-4000-8000-000000000004',
        'reconcile', 'payment-attempt-reconciled', decode(repeat('49', 32), 'hex'),
        'succeeded', decode(repeat('4a', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'provider query confirmed capture', statement_timestamp()
    )),
    'provider query reconciliation may resolve unknown payment'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.refund_request(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5400000-0000-4000-8000-000000000001',
        'refund-payment-1', 7,
        '93000000-0000-4000-8000-00000000000a', 'customer refund', statement_timestamp()
    )),
    'first refund reservation is accepted'
);
SELECT pg_temp.assert_true(
    (SELECT replayed FROM billing.refund_request(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5400000-0000-4000-8000-000000000001',
        'refund-payment-1', 7,
        '93000000-0000-4000-8000-00000000000a', 'customer refund', statement_timestamp()
    )),
    'refund retry is idempotent'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.refund_request(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000002',
        'b5400000-0000-4000-8000-000000000001',
        'refund-payment-2', 4,
        '93000000-0000-4000-8000-00000000000a', 'excess refund attack', statement_timestamp()
    )$$,
    'P0001',
    'aggregate refunds can never exceed captured payment'
);
SELECT pg_temp.assert_true(
    (SELECT refund_status = 'unknown' AND payment_status = 'succeeded' AND NOT replayed
       FROM billing.refund_apply_result(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5430000-0000-4000-8000-000000000001',
        'refund', 'refund-attempt-unknown', decode(repeat('4b', 32), 'hex'),
        'unknown', decode(repeat('4c', 32), 'hex'), 'provider_timeout',
        '93000000-0000-4000-8000-00000000000a', 'ambiguous refund result', statement_timestamp()
    )),
    'ambiguous refund remains unknown without a ledger movement'
);
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.refund_apply_result(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5430000-0000-4000-8000-000000000002',
        'refund', 'refund-attempt-forged-success', decode(repeat('4d', 32), 'hex'),
        'succeeded', decode(repeat('4e', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'unreconciled refund callback', statement_timestamp()
    )$$,
    '55000',
    'unknown refund cannot become successful without provider reconciliation'
);
SELECT pg_temp.assert_true(
    (SELECT refund_status = 'succeeded' AND payment_status = 'partially_refunded' AND NOT replayed
       FROM billing.refund_apply_result(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5430000-0000-4000-8000-000000000003',
        'reconcile', 'refund-attempt-reconciled', decode(repeat('4f', 32), 'hex'),
        'succeeded', decode(repeat('50', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'provider query confirmed refund', statement_timestamp()
    )),
    'explicit reconciliation appends one balanced partial refund transaction'
);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
    (SELECT replayed AND refund_status = 'succeeded' AND payment_status = 'partially_refunded'
       FROM billing.refund_apply_result(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5430000-0000-4000-8000-000000000003',
        'reconcile', 'refund-attempt-reconciled', decode(repeat('4f', 32), 'hex'),
        'succeeded', decode(repeat('50', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'provider query confirmed refund', statement_timestamp()
    )),
    'refund replay cannot post a second ledger transaction'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM billing.ledger_transactions
      WHERE business_reference = 'refund:refund-payment-1' AND event_type = 'refund')
    AND (SELECT ledger_transaction_id IS NOT NULL FROM billing.refunds
          WHERE id = 'b5420000-0000-4000-8000-000000000001'),
    'successful refund stores exactly one immutable ledger reference'
);
SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_sqlstate(
    $$SELECT * FROM billing.refund_apply_result(
        '40000000-0000-4000-8000-00000000000a',
        'b5420000-0000-4000-8000-000000000001',
        'b5430000-0000-4000-8000-000000000004',
        'reconcile', 'refund-attempt-double-result', decode(repeat('51', 32), 'hex'),
        'succeeded', decode(repeat('52', 32), 'hex'), NULL,
        '93000000-0000-4000-8000-00000000000a', 'duplicate terminal refund attack', statement_timestamp()
    )$$,
    '55000',
    'a terminal refund cannot be applied twice under a new idempotency key'
);
RESET ROLE;

INSERT INTO objectstore.objects (
    id, deployment_id, tenant_id, bucket, category, detected_mime,
    byte_size, content_sha256, scan_status, state, created_by
) VALUES
    ('b5500000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 'tenant-documents', 'invoice',
     'application/pdf', 128, decode(repeat('51', 32), 'hex'), 'clean', 'available',
     '93000000-0000-4000-8000-00000000000a'),
    ('b5500000-0000-4000-8000-000000000002', '30000000-0000-4000-8000-000000000001',
     '40000000-0000-4000-8000-00000000000a', 'exports', 'finance_export',
     'text/csv', 256, decode(repeat('52', 32), 'hex'), 'clean', 'available',
     '93000000-0000-4000-8000-00000000000a');

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM billing.invoice_create_draft(
        '40000000-0000-4000-8000-00000000000a',
        'b5510000-0000-4000-8000-000000000001', 'invoice-2026-001',
        'TRY', 100, 20, '{"VAT":{"basis_points":2000,"version":1}}',
        decode(repeat('53', 32), 'hex'), 'tax-advisor-decision-2026-001',
        '93000000-0000-4000-8000-00000000000a', 'invoice draft', statement_timestamp()
    )),
    'invoice draft requires immutable external tax snapshot'
);
SELECT pg_temp.assert_true(
    billing.invoice_add_line(
        '40000000-0000-4000-8000-00000000000a',
        'b5510000-0000-4000-8000-000000000001', 1, 'SMS usage',
        10, 10, 20, 2000, NULL, decode(repeat('54', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'invoice line snapshot', statement_timestamp()
    ) IS NOT NULL,
    'invoice line uses exact integer amounts'
);
SELECT pg_temp.assert_true(
    NOT billing.invoice_issue(
        '40000000-0000-4000-8000-00000000000a',
        'b5510000-0000-4000-8000-000000000001',
        'b5500000-0000-4000-8000-000000000001',
        decode(repeat('51', 32), 'hex'), decode(repeat('55', 32), 'hex'),
        'b5520000-0000-4000-8000-000000000001', 'invoice-provider-event-1',
        decode(repeat('56', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'provider issued invoice', statement_timestamp()
    ),
    'issued invoice binds provider, document hash, and immutable object reference'
);
SELECT pg_temp.assert_true(
    billing.invoice_issue(
        '40000000-0000-4000-8000-00000000000a',
        'b5510000-0000-4000-8000-000000000001',
        'b5500000-0000-4000-8000-000000000001',
        decode(repeat('51', 32), 'hex'), decode(repeat('55', 32), 'hex'),
        'b5520000-0000-4000-8000-000000000001', 'invoice-provider-event-1',
        decode(repeat('56', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'provider issued invoice', statement_timestamp()
    ),
    'invoice issue retry returns the existing immutable document'
);
RESET ROLE;
SELECT pg_temp.assert_sqlstate(
    $$UPDATE billing.invoices SET total_minor = 1
       WHERE id = 'b5510000-0000-4000-8000-000000000001'$$,
    '55000',
    'issued invoice amount/hash snapshot cannot be tampered'
);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
    NOT billing.settlement_open(
        '40000000-0000-4000-8000-00000000000a',
        'b5600000-0000-4000-8000-000000000001',
        'b5610000-0000-4000-8000-000000000001',
        'mock_provider', statement_timestamp() - interval '1 day', statement_timestamp(),
        'TRY', decode(repeat('61', 32), 'hex'), 'cdr-object-token-1', 'cdr-import-1',
        '93000000-0000-4000-8000-00000000000a', 'daily CDR settlement', statement_timestamp()
    ),
    'settlement run and CDR import open idempotently'
);
SELECT pg_temp.assert_true(
    (SELECT difference_id IS NOT NULL AND NOT replayed FROM billing.ingest_provider_cdr(
        '40000000-0000-4000-8000-00000000000a',
        'b5620000-0000-4000-8000-000000000001',
        'b5610000-0000-4000-8000-000000000001',
        'b5600000-0000-4000-8000-000000000001',
        'mock_provider', 'cdr-external-1', 'attempt-same-1', 2, 3, 15, 'TRY',
        decode(repeat('62', 32), 'hex'), statement_timestamp() - interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'provider CDR import', statement_timestamp()
    )),
    'T48 same attempt with different reported segments creates a difference'
);
SELECT pg_temp.assert_true(
    (SELECT difference_id IS NOT NULL AND replayed FROM billing.ingest_provider_cdr(
        '40000000-0000-4000-8000-00000000000a',
        'b5620000-0000-4000-8000-000000000001',
        'b5610000-0000-4000-8000-000000000001',
        'b5600000-0000-4000-8000-000000000001',
        'mock_provider', 'cdr-external-1', 'attempt-same-1', 2, 3, 15, 'TRY',
        decode(repeat('62', 32), 'hex'), statement_timestamp() - interval '1 hour',
        '93000000-0000-4000-8000-00000000000a', 'provider CDR import', statement_timestamp()
    )),
    'CDR replay returns the same discrepancy without changing ledger'
);
RESET ROLE;
SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1 FROM billing.settlement_differences
         WHERE tenant_id = '40000000-0000-4000-8000-00000000000a'
           AND attempt_reference = 'attempt-same-1'
           AND delta_segments = 1 AND status = 'manual_review'
    )
    AND NOT EXISTS (
        SELECT 1 FROM billing.ledger_transactions
         WHERE metadata ->> 'attempt_reference' = 'attempt-same-1'
    ),
    'T48 discrepancy requires manual review and never silently rewrites ledger'
);

SET LOCAL ROLE svc_billing;
SELECT pg_temp.assert_true(
    (SELECT NOT replayed FROM reporting.export_enqueue(
        '40000000-0000-4000-8000-00000000000a',
        'b5700000-0000-4000-8000-000000000001',
        'wallet_ledger', 'csv', '{"period":"2026-08"}', 'export-wallet-2026-08',
        '93000000-0000-4000-8000-00000000000a', 'finance export', statement_timestamp()
    )),
    'report export is queued with tenant scope and idempotency'
);
RESET ROLE;
SET LOCAL ROLE svc_archive;
SELECT pg_temp.assert_true(
    (SELECT count(*) = 1 FROM reporting.export_claim(
        '40000000-0000-4000-8000-00000000000a',
        '93000000-0000-4000-8000-00000000000a', 'archive worker claim', statement_timestamp()
    )),
    'archive worker claims exactly one tenant export'
);
SELECT pg_temp.assert_true(
    NOT reporting.export_complete(
        '40000000-0000-4000-8000-00000000000a',
        'b5700000-0000-4000-8000-000000000001',
        'b5500000-0000-4000-8000-000000000002',
        decode(repeat('52', 32), 'hex'), decode(repeat('57', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'archive worker completion', statement_timestamp()
    ),
    'export completion persists object/hash/token references, never a raw URL'
);
RESET ROLE;

SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO billing.ledger_accounts (
        deployment_id, tenant_id, wallet_id, account_type, currency,
        created_by, created_reason, created_request_id
      ) VALUES (
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000b',
        'b5000000-0000-4000-8000-000000000001',
        'adjustment', 'XTS', '93000000-0000-4000-8000-00000000000a',
        'cross tenant attack', '94000000-0000-4000-8000-000000000001'
      )$$,
    '23503',
    'T30 composite FK blocks tenant B from referencing tenant A wallet'
);

SET LOCAL ROLE svc_control_api;
SELECT pg_temp.assert_sqlstate(
    $$SELECT count(*) FROM billing.wallet_balances$$,
    '42501',
    'T31 control API cannot read wallet tables directly'
);
SELECT pg_temp.assert_sqlstate(
    $$INSERT INTO billing.wallet_holds (
        id, deployment_id, tenant_id, wallet_id, business_reference,
        external_reference, currency, amount_minor, price_snapshot_hash,
        created_by, created_reason, created_request_id, created_at, expires_at
      ) VALUES (
        'b5900000-0000-4000-8000-000000000001',
        '30000000-0000-4000-8000-000000000001',
        '40000000-0000-4000-8000-00000000000a',
        'b5000000-0000-4000-8000-000000000001', 'direct-attack', 'direct-attack',
        'XTS', 1, decode(repeat('59', 32), 'hex'),
        '93000000-0000-4000-8000-00000000000a', 'direct attack',
        '94000000-0000-4000-8000-000000000001', statement_timestamp(),
        statement_timestamp() + interval '1 hour'
      )$$,
    '42501',
    'T31 financial mutation requires bounded RPC rather than direct table grant'
);
RESET ROLE;

ROLLBACK;
