BEGIN;

-- Phase 5 control-plane permissions.  They remain tenant scoped because the
-- authoritative membership RPC intentionally exposes only tenant permissions;
-- /v1/admin routes add platform step-up and a second exact permission check.
INSERT INTO iam.permissions (id, code, name, scope, description) VALUES
    ('10000000-0000-4000-8000-000000000501', 'finance.wallet.read', 'Wallet: read', 'tenant', 'Read bounded wallet projections'),
    ('10000000-0000-4000-8000-000000000502', 'finance.ledger.read', 'Ledger: read', 'tenant', 'Read immutable journal summaries'),
    ('10000000-0000-4000-8000-000000000503', 'finance.pricing.read', 'Pricing: read', 'tenant', 'Read approved and effective prices'),
    ('10000000-0000-4000-8000-000000000504', 'finance.pricing.manage', 'Pricing: manage', 'tenant', 'Create externally approved immutable price versions'),
    ('10000000-0000-4000-8000-000000000505', 'finance.pricing.approve', 'Pricing: approve', 'tenant', 'Act as the distinct pricing approver'),
    ('10000000-0000-4000-8000-000000000506', 'finance.taxes.read', 'Taxes: read', 'tenant', 'Read dated externally approved tax decisions'),
    ('10000000-0000-4000-8000-000000000507', 'finance.taxes.manage', 'Taxes: manage', 'tenant', 'Create externally approved immutable tax versions'),
    ('10000000-0000-4000-8000-000000000508', 'finance.taxes.approve', 'Taxes: approve', 'tenant', 'Act as the distinct tax approver'),
    ('10000000-0000-4000-8000-000000000509', 'finance.payments.read', 'Payments: read', 'tenant', 'Read token-free payment status'),
    ('10000000-0000-4000-8000-00000000050a', 'finance.payments.manage', 'Payments: manage', 'tenant', 'Start a tokenized 3-D Secure top-up'),
    ('10000000-0000-4000-8000-00000000050b', 'finance.invoices.read', 'Invoices: read', 'tenant', 'Read invoice and document metadata'),
    ('10000000-0000-4000-8000-00000000050c', 'finance.reconciliation.read', 'Reconciliation: read', 'tenant', 'Read settlement and discrepancy summaries'),
    ('10000000-0000-4000-8000-00000000050d', 'finance.reconciliation.manage', 'Reconciliation: manage', 'tenant', 'Open imports and decide discrepancies with step-up'),
    ('10000000-0000-4000-8000-00000000050e', 'reports.read', 'Reports: read', 'tenant', 'Read bounded PostgreSQL source-of-truth aggregates'),
    ('10000000-0000-4000-8000-00000000050f', 'reports.export', 'Reports: export', 'tenant', 'Enqueue and read tenant-scoped async exports')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description;

INSERT INTO iam.roles (id, tenant_id, code, name, scope, description, is_system, status) VALUES
    ('20000000-0000-4000-8000-000000000201', NULL, 'finance', 'Finance', 'tenant', 'Tenant wallet, payment, invoice and financial reporting operations', true, 'active'),
    ('20000000-0000-4000-8000-000000000202', NULL, 'reporter', 'Reporter', 'tenant', 'Read-only tenant reports and asynchronous exports', true, 'active'),
    ('20000000-0000-4000-8000-000000000203', NULL, 'platform_finance', 'Platform Finance', 'tenant', 'Step-up protected pricing, tax and reconciliation operations for a selected tenant', true, 'active')
ON CONFLICT (id) DO UPDATE
SET code = EXCLUDED.code, name = EXCLUDED.name, scope = EXCLUDED.scope,
    description = EXCLUDED.description, is_system = EXCLUDED.is_system,
    status = EXCLUDED.status;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role CROSS JOIN iam.permissions AS permission
WHERE role.code = 'tenant_owner' AND role.tenant_id IS NULL AND role.is_system
  AND (permission.code LIKE 'finance.%' OR permission.code LIKE 'reports.%')
ON CONFLICT DO NOTHING;

INSERT INTO iam.role_permissions (role_id, permission_id)
SELECT role.id, permission.id
FROM iam.roles AS role
JOIN iam.permissions AS permission ON permission.code = ANY (
  CASE role.code
    WHEN 'tenant_admin' THEN ARRAY[
      'finance.wallet.read','finance.ledger.read','finance.pricing.read','finance.taxes.read',
      'finance.payments.read','finance.payments.manage','finance.invoices.read',
      'finance.reconciliation.read','reports.read','reports.export'
    ]
    WHEN 'tenant_operator' THEN ARRAY['finance.wallet.read','finance.payments.read','finance.invoices.read','reports.read']
    WHEN 'tenant_auditor' THEN ARRAY['finance.wallet.read','finance.ledger.read','finance.payments.read','finance.invoices.read','finance.reconciliation.read','reports.read']
    WHEN 'tenant_viewer' THEN ARRAY['finance.wallet.read','finance.payments.read','finance.invoices.read','reports.read']
    WHEN 'finance' THEN ARRAY[
      'finance.wallet.read','finance.ledger.read','finance.pricing.read','finance.taxes.read',
      'finance.payments.read','finance.payments.manage','finance.invoices.read',
      'finance.reconciliation.read','reports.read','reports.export'
    ]
    WHEN 'reporter' THEN ARRAY['finance.wallet.read','finance.ledger.read','finance.payments.read','finance.invoices.read','reports.read','reports.export']
    WHEN 'platform_finance' THEN ARRAY[
      'finance.wallet.read','finance.ledger.read','finance.pricing.read','finance.pricing.manage','finance.pricing.approve',
      'finance.taxes.read','finance.taxes.manage','finance.taxes.approve','finance.payments.read',
      'finance.invoices.read','finance.reconciliation.read','finance.reconciliation.manage','reports.read','reports.export'
    ]
    ELSE ARRAY[]::text[]
  END
)
WHERE role.tenant_id IS NULL AND role.is_system AND role.status = 'active'
  AND role.code IN ('tenant_admin','tenant_operator','tenant_auditor','tenant_viewer','finance','reporter','platform_finance')
ON CONFLICT DO NOTHING;

GRANT USAGE ON SCHEMA private TO owner_billing, owner_reporting;
GRANT EXECUTE ON FUNCTION private.current_deployment_id(), private.current_tenant_id(),
    private.current_actor_id(), private.current_request_id()
    TO owner_billing, owner_reporting, app_authz_definer, app_audit_definer;

SET LOCAL ROLE owner_private;
CREATE FUNCTION private.require_phase5_control_context(
    p_deployment_id uuid, p_tenant_id uuid, p_actor_id uuid, p_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $function$
DECLARE caller_role text := COALESCE(pg_catalog.current_setting('role', true), 'none');
BEGIN
    IF (caller_role <> 'none' AND caller_role <> 'svc_control_api')
       OR (caller_role = 'none' AND (
            session_user IN ('postgres', 'supabase_admin', 'service_role')
            OR NOT pg_catalog.pg_has_role(session_user, 'svc_control_api', 'USAGE')
            OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles AS forbidden
                 WHERE (forbidden.rolname LIKE 'owner\_%' ESCAPE '\'
                        OR forbidden.rolname IN ('app_migrator','app_authz_definer','app_audit_definer'))
                   AND pg_catalog.pg_has_role(session_user, forbidden.oid, 'MEMBER')
            )
       ))
       OR p_deployment_id IS NULL OR p_tenant_id IS NULL
       OR p_actor_id IS NULL OR p_request_id IS NULL
       OR p_deployment_id IS DISTINCT FROM private.current_deployment_id()
       OR p_tenant_id IS DISTINCT FROM private.current_tenant_id()
       OR p_actor_id IS DISTINCT FROM private.current_actor_id()
       OR p_request_id IS DISTINCT FROM private.current_request_id() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'unauthorized Phase 5 control context';
    END IF;
END;
$function$;

RESET ROLE;

GRANT EXECUTE ON FUNCTION private.require_phase5_control_context(uuid,uuid,uuid,uuid)
    TO app_authz_definer;

-- The existing constrained NOLOGIN definer is the only role allowed to read or
-- assemble financial facts under FORCE RLS.  Control and browser roles receive
-- no table privileges.
GRANT USAGE ON SCHEMA billing, reporting, messaging, compliance, iam, extensions, objectstore
    TO app_authz_definer;
GRANT SELECT ON billing.wallet_balances, billing.ledger_accounts,
    billing.ledger_transactions, billing.ledger_postings, billing.wallet_holds,
    billing.price_lists, billing.price_rules, billing.tax_rates, billing.price_quotes,
    billing.payments, billing.payment_attempts, billing.refunds, billing.packages,
    billing.package_purchases, billing.credits, billing.invoices, billing.invoice_lines,
    billing.invoice_provider_events, billing.provider_costs, billing.cdr_imports,
    billing.settlement_runs, billing.provider_cdrs, billing.settlement_differences,
    reporting.export_jobs, messaging.messages, compliance.iys_consents,
    compliance.opt_out_events TO app_authz_definer;
GRANT SELECT ON iam.memberships, iam.roles, iam.role_permissions, iam.permissions,
    iam.profiles TO app_authz_definer;
GRANT INSERT ON billing.price_lists, billing.price_rules, billing.tax_rates TO app_authz_definer;
GRANT UPDATE (status, resolution_reference, resolved_by, resolution_reason, resolved_at)
    ON billing.settlement_differences TO app_authz_definer;
GRANT CREATE ON SCHEMA billing, reporting TO app_authz_definer;

SET LOCAL ROLE app_authz_definer;

CREATE FUNCTION billing.control_actor_has_permission(
    p_tenant_id uuid, p_actor_id uuid, p_permission text
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
    SELECT p_tenant_id IS NOT NULL AND p_actor_id IS NOT NULL
       AND p_permission ~ '^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$'
       AND EXISTS (
         SELECT 1
           FROM iam.memberships AS membership
           JOIN iam.profiles AS profile ON profile.id=membership.user_id AND profile.status='active'
           JOIN iam.roles AS role ON role.id=membership.role_id AND role.status='active'
             AND (role.tenant_id IS NULL OR role.tenant_id=membership.tenant_id)
           JOIN iam.role_permissions AS role_permission ON role_permission.role_id=role.id
           JOIN iam.permissions AS permission ON permission.id=role_permission.permission_id
          WHERE membership.user_id=p_actor_id AND membership.tenant_id=p_tenant_id
            AND membership.status='active' AND membership.valid_from<=statement_timestamp()
            AND (membership.valid_until IS NULL OR membership.valid_until>statement_timestamp())
            AND permission.scope='tenant' AND permission.code=p_permission
       )
$function$;

CREATE FUNCTION billing.control_wallets(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.wallet.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized wallet query'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'id',w.id,'currency',w.currency,'funded_minor',w.funded_minor,
    'charged_minor',w.charged_minor,'ledger_balance_minor',w.ledger_balance_minor,
    'held_minor',w.held_minor,'available_minor',w.ledger_balance_minor-w.held_minor,
    'version',w.version,'updated_at',w.updated_at
  ) ORDER BY w.currency,w.id),'[]'::jsonb) INTO result
  FROM billing.wallet_balances AS w
  WHERE w.deployment_id=p_deployment_id AND w.tenant_id=p_tenant_id;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_list_ledger(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer,p_event_type text,
    p_from timestamptz,p_until timestamptz
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.ledger.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized ledger query'; END IF;
  IF p_limit NOT BETWEEN 1 AND 201
     OR (p_cursor_at IS NULL) <> (p_cursor_id IS NULL)
     OR (p_event_type IS NOT NULL AND p_event_type NOT IN ('top_up','message_charge','refund','reversal','tax','provider_cost','adjustment'))
     OR (p_from IS NULL) <> (p_until IS NULL)
     OR (p_from IS NOT NULL AND (p_until<=p_from OR p_until-p_from>interval '366 days')) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid ledger query';
  END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(row_value.item ORDER BY row_value.occurred_at DESC,row_value.id DESC),'[]'::jsonb)
    INTO result
  FROM (
    SELECT transaction.occurred_at,transaction.id,pg_catalog.jsonb_build_object(
      'id',transaction.id,'wallet_id',transaction.wallet_id,'event_type',transaction.event_type,
      'business_reference',transaction.business_reference,'external_reference',transaction.external_reference,
      'currency',transaction.currency,'amount_minor',transaction.amount_minor,
      'reverses_transaction_id',transaction.reverses_transaction_id,
      'reason_code',transaction.reason_code,'occurred_at',transaction.occurred_at,
      'postings',COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
        'account_type',account.account_type,'debit_minor',posting.debit_minor,
        'credit_minor',posting.credit_minor,'sequence',posting.sequence
      ) ORDER BY posting.sequence)
      FROM billing.ledger_postings AS posting JOIN billing.ledger_accounts AS account
        ON account.tenant_id=posting.tenant_id AND account.id=posting.account_id
      WHERE posting.tenant_id=transaction.tenant_id AND posting.transaction_id=transaction.id),'[]'::jsonb)
    ) AS item
    FROM billing.ledger_transactions AS transaction
    WHERE transaction.deployment_id=p_deployment_id AND transaction.tenant_id=p_tenant_id
      AND (p_event_type IS NULL OR transaction.event_type=p_event_type)
      AND (p_from IS NULL OR (transaction.occurred_at>=p_from AND transaction.occurred_at<p_until))
      AND (p_cursor_at IS NULL OR (transaction.occurred_at,transaction.id)<(p_cursor_at,p_cursor_id))
    ORDER BY transaction.occurred_at DESC,transaction.id DESC LIMIT p_limit
  ) AS row_value;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_current_pricing(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.pricing.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized pricing query'; END IF;
  IF p_at IS NULL OR p_at<statement_timestamp()-interval '366 days' OR p_at>statement_timestamp()+interval '31 days' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid pricing time';
  END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'price_list_id',list.id,'version',list.version,'name',list.name,'currency',list.currency,
    'effective_from',list.effective_from,'effective_until',list.effective_until,
    'rules',COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',rule.id,'operator_code',rule.operator_code,'message_class',rule.message_class,
      'min_segments',rule.min_segments,'max_segments',rule.max_segments,
      'unit_minor',rule.unit_minor,'currency',rule.currency,
      'capability_snapshot',rule.route_capability_snapshot
    ) ORDER BY rule.operator_code,rule.message_class,rule.min_segments)
    FROM billing.price_rules AS rule WHERE rule.tenant_id=list.tenant_id AND rule.price_list_id=list.id),'[]'::jsonb)
  ) ORDER BY list.version DESC),'[]'::jsonb) INTO result
  FROM billing.price_lists AS list
  WHERE list.deployment_id=p_deployment_id AND list.tenant_id=p_tenant_id AND list.status='approved'
    AND list.effective_from<=p_at AND (list.effective_until IS NULL OR p_at<list.effective_until);
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_current_taxes(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.taxes.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized tax query'; END IF;
  IF p_at IS NULL OR p_at<statement_timestamp()-interval '366 days' OR p_at>statement_timestamp()+interval '31 days' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid tax time';
  END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'id',tax.id,'tax_type',tax.tax_type,'version',tax.version,
    'rate_basis_points',tax.rate_basis_points,'calculation_order',tax.calculation_order,
    'compound_on_previous',tax.compound_on_previous,'jurisdiction_code',tax.jurisdiction_code,
    'effective_from',tax.effective_from,'effective_until',tax.effective_until,
    'external_decision_reference',tax.external_decision_reference,'approved_at',tax.approved_at
  ) ORDER BY tax.calculation_order,tax.tax_type),'[]'::jsonb) INTO result
  FROM billing.tax_rates AS tax
  WHERE tax.deployment_id=p_deployment_id AND tax.tenant_id=p_tenant_id
    AND tax.decision_status='approved_external' AND tax.effective_from<=p_at
    AND (tax.effective_until IS NULL OR p_at<tax.effective_until);
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_packages(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.pricing.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized package query'; END IF;
  IF p_at IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid package time'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'id',package.id,'version',package.version,'name',package.name,
    'credit_minor',package.credit_minor,'price_minor',package.price_minor,
    'currency',package.currency,'valid_for_seconds',EXTRACT(epoch FROM package.valid_for)::bigint,
    'approved_at',package.approved_at
  ) ORDER BY package.version DESC),'[]'::jsonb) INTO result
  FROM billing.packages AS package
  WHERE package.deployment_id=p_deployment_id AND package.tenant_id=p_tenant_id
    AND package.status='approved' AND package.approved_at<=p_at;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_start_payment(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_payment_id uuid,p_wallet_id uuid,p_order_reference text,p_amount_minor bigint,
    p_currency text,p_payment_method_token_hash bytea,p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE selected_wallet uuid; created_replayed boolean; payment_row record;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.payments.manage')
     OR p_payment_id IS NULL OR p_wallet_id IS NULL OR p_order_reference IS NULL
     OR char_length(p_order_reference) NOT BETWEEN 1 AND 200 OR p_order_reference ~ '[[:cntrl:]]'
     OR p_amount_minor<=0 OR p_currency!~'^[A-Z]{3}$'
     OR p_payment_method_token_hash IS NULL OR octet_length(p_payment_method_token_hash)<>32
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payment command';
  END IF;
  SELECT wallet.id INTO selected_wallet FROM billing.wallet_balances AS wallet
   WHERE wallet.tenant_id=p_tenant_id AND wallet.currency=p_currency FOR UPDATE;
  IF selected_wallet IS NULL THEN
    selected_wallet:=p_wallet_id;
    SELECT billing.ledger_open_wallet(p_tenant_id,selected_wallet,p_currency,p_actor_id,p_reason,p_at)
      INTO created_replayed;
  END IF;
  SELECT * INTO payment_row FROM billing.payment_create(
    p_tenant_id,p_payment_id,selected_wallet,p_order_reference,p_amount_minor,p_currency,
    p_payment_method_token_hash,p_actor_id,p_reason,p_at
  );
  RETURN pg_catalog.jsonb_build_object(
    'id',payment_row.result_payment_id,'wallet_id',selected_wallet,'order_reference',p_order_reference,
    'amount_minor',p_amount_minor,'currency',p_currency,'status',payment_row.status,
    'created_at',p_at,'replayed',payment_row.replayed
  );
END;
$function$;

CREATE FUNCTION billing.control_apply_payment_attempt(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_payment_id uuid,p_attempt_id uuid,p_attempt_kind text,p_idempotency_key text,
    p_request_hash bytea,p_outcome text,p_provider_reference_hash bytea,
    p_safe_error_code text,p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result record;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.payments.manage')
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payment attempt reason'; END IF;
  SELECT * INTO result FROM billing.payment_apply_attempt(
    p_tenant_id,p_payment_id,p_attempt_id,p_attempt_kind,p_idempotency_key,p_request_hash,
    p_outcome,p_provider_reference_hash,p_safe_error_code,p_actor_id,p_reason,p_at
  );
  RETURN pg_catalog.jsonb_build_object(
    'attempt_id',result.result_attempt_id,'payment_id',p_payment_id,
    'status',result.payment_status,'replayed',result.replayed,'updated_at',p_at
  );
END;
$function$;

CREATE FUNCTION billing.control_list_payments(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer,p_status text
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.payments.read')
     OR p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL)
     OR (p_status IS NOT NULL AND p_status NOT IN ('initiated','requires_action','processing','unknown','succeeded','failed','partially_refunded','refunded')) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payment query'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(row_value.item ORDER BY row_value.updated_at DESC,row_value.id DESC),'[]'::jsonb)
    INTO result FROM (
      SELECT payment.updated_at,payment.id,pg_catalog.jsonb_build_object(
        'id',payment.id,'wallet_id',payment.wallet_id,'order_reference',payment.order_reference,
        'amount_minor',payment.amount_minor,'currency',payment.currency,'status',payment.status,
        'ledger_transaction_id',payment.ledger_transaction_id,
        'reconciliation_required',EXISTS(SELECT 1 FROM billing.payment_attempts AS attempt
          WHERE attempt.tenant_id=payment.tenant_id AND attempt.payment_id=payment.id AND attempt.reconciliation_required),
        'created_at',payment.created_at,'updated_at',payment.updated_at
      ) AS item
      FROM billing.payments AS payment
      WHERE payment.deployment_id=p_deployment_id AND payment.tenant_id=p_tenant_id
        AND (p_status IS NULL OR payment.status=p_status)
        AND (p_cursor_at IS NULL OR (payment.updated_at,payment.id)<(p_cursor_at,p_cursor_id))
      ORDER BY payment.updated_at DESC,payment.id DESC LIMIT p_limit
    ) AS row_value;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_get_payment(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_payment_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.payments.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized payment query'; END IF;
  SELECT pg_catalog.jsonb_build_object(
    'id',payment.id,'wallet_id',payment.wallet_id,'order_reference',payment.order_reference,
    'amount_minor',payment.amount_minor,'currency',payment.currency,'status',payment.status,
    'ledger_transaction_id',payment.ledger_transaction_id,'created_at',payment.created_at,'updated_at',payment.updated_at,
    'attempts',COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',attempt.id,'kind',attempt.attempt_kind,'outcome',attempt.outcome,
      'safe_error_code',attempt.safe_error_code,'ambiguous',attempt.ambiguous,
      'reconciliation_required',attempt.reconciliation_required,'occurred_at',attempt.occurred_at
    ) ORDER BY attempt.occurred_at,attempt.id) FROM billing.payment_attempts AS attempt
      WHERE attempt.tenant_id=payment.tenant_id AND attempt.payment_id=payment.id),'[]'::jsonb),
    'refunds',COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',refund.id,'business_reference',refund.business_reference,'amount_minor',refund.amount_minor,
      'currency',refund.currency,'status',refund.status,'requested_at',refund.requested_at,'completed_at',refund.completed_at
    ) ORDER BY refund.requested_at,refund.id) FROM billing.refunds AS refund
      WHERE refund.tenant_id=payment.tenant_id AND refund.payment_id=payment.id),'[]'::jsonb)
  ) INTO result FROM billing.payments AS payment
  WHERE payment.deployment_id=p_deployment_id AND payment.tenant_id=p_tenant_id AND payment.id=p_payment_id;
  IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='payment not found'; END IF;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_list_invoices(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer,p_status text
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.invoices.read')
     OR p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL)
     OR (p_status IS NOT NULL AND p_status NOT IN ('draft','issuing','unknown','issued','rejected','cancelled')) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid invoice query'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(row_value.item ORDER BY row_value.created_at DESC,row_value.id DESC),'[]'::jsonb)
    INTO result FROM (
      SELECT invoice.created_at,invoice.id,pg_catalog.jsonb_build_object(
        'id',invoice.id,'invoice_reference',invoice.invoice_reference,'currency',invoice.currency,
        'subtotal_minor',invoice.subtotal_minor,'tax_minor',invoice.tax_minor,'total_minor',invoice.total_minor,
        'status',invoice.status,'issued_object_id',invoice.issued_object_id,
        'created_at',invoice.created_at,'issued_at',invoice.issued_at,'cancelled_at',invoice.cancelled_at
      ) AS item
      FROM billing.invoices AS invoice
      WHERE invoice.deployment_id=p_deployment_id AND invoice.tenant_id=p_tenant_id
        AND (p_status IS NULL OR invoice.status=p_status)
        AND (p_cursor_at IS NULL OR (invoice.created_at,invoice.id)<(p_cursor_at,p_cursor_id))
      ORDER BY invoice.created_at DESC,invoice.id DESC LIMIT p_limit
    ) AS row_value;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_get_invoice(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_invoice_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.invoices.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized invoice query'; END IF;
  SELECT pg_catalog.jsonb_build_object(
    'id',invoice.id,'invoice_reference',invoice.invoice_reference,'currency',invoice.currency,
    'subtotal_minor',invoice.subtotal_minor,'tax_minor',invoice.tax_minor,'total_minor',invoice.total_minor,
    'tax_snapshot',invoice.tax_snapshot,'external_tax_decision_reference',invoice.external_tax_decision_reference,
    'status',invoice.status,'issued_object_id',invoice.issued_object_id,
    'issued_document_sha256',CASE WHEN invoice.issued_document_hash IS NULL THEN NULL ELSE pg_catalog.encode(invoice.issued_document_hash,'hex') END,
    'created_at',invoice.created_at,'issued_at',invoice.issued_at,'cancelled_at',invoice.cancelled_at,
    'lines',COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',line.id,'line_number',line.line_number,'description',line.description,
      'quantity',line.quantity,'unit_minor',line.unit_minor,'subtotal_minor',line.subtotal_minor,
      'tax_minor',line.tax_minor,'total_minor',line.total_minor,'tax_rate_basis_points',line.tax_rate_basis_points
    ) ORDER BY line.line_number) FROM billing.invoice_lines AS line
      WHERE line.tenant_id=invoice.tenant_id AND line.invoice_id=invoice.id),'[]'::jsonb)
  ) INTO result FROM billing.invoices AS invoice
  WHERE invoice.deployment_id=p_deployment_id AND invoice.tenant_id=p_tenant_id AND invoice.id=p_invoice_id;
  IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='invoice not found'; END IF;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_create_price_list(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_price_list_id uuid,p_name text,p_currency text,p_effective_from timestamptz,
    p_effective_until timestamptz,p_approver_id uuid,p_approval_evidence_hash bytea,
    p_rules jsonb,p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE next_version integer; rule jsonb; rule_id uuid; capability jsonb; result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.pricing.manage')
     OR p_approver_id IS NULL OR p_approver_id=p_actor_id
     OR NOT billing.control_actor_has_permission(p_tenant_id,p_approver_id,'finance.pricing.approve')
     OR p_price_list_id IS NULL OR p_name IS NULL OR char_length(p_name) NOT BETWEEN 1 AND 200
     OR p_name<>btrim(p_name) OR p_name~'[[:cntrl:]]' OR p_currency!~'^[A-Z]{3}$'
     OR p_effective_from IS NULL OR (p_effective_until IS NOT NULL AND p_effective_until<=p_effective_from)
     OR p_approval_evidence_hash IS NULL OR octet_length(p_approval_evidence_hash)<>32
     OR p_rules IS NULL OR pg_catalog.jsonb_typeof(p_rules)<>'array'
     OR pg_catalog.jsonb_array_length(p_rules) NOT BETWEEN 1 AND 100
     OR pg_catalog.octet_length(p_rules::text)>65536
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized pricing approval';
  END IF;
  IF EXISTS (
    SELECT 1 FROM billing.price_lists AS existing
    WHERE existing.tenant_id=p_tenant_id AND existing.currency=p_currency AND existing.status='approved'
      AND pg_catalog.tstzrange(existing.effective_from,existing.effective_until,'[)')
          && pg_catalog.tstzrange(p_effective_from,p_effective_until,'[)')
  ) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='overlapping approved price list'; END IF;
  SELECT COALESCE(max(list.version),0)+1 INTO next_version
    FROM billing.price_lists AS list WHERE list.tenant_id=p_tenant_id;
  INSERT INTO billing.price_lists(
    id,deployment_id,tenant_id,version,name,currency,status,effective_from,effective_until,
    approved_by,approval_evidence_hash,approved_at,created_by,created_reason,created_request_id,created_at
  ) VALUES(
    p_price_list_id,p_deployment_id,p_tenant_id,next_version,p_name,p_currency,'approved',
    p_effective_from,p_effective_until,p_approver_id,p_approval_evidence_hash,p_at,
    p_actor_id,p_reason,p_request_id,p_at
  );
  FOR rule IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rules) LOOP
    IF pg_catalog.jsonb_typeof(rule)<>'object'
       OR (SELECT count(*) FROM pg_catalog.jsonb_object_keys(rule)) NOT BETWEEN 6 AND 8
       OR COALESCE(rule->>'operator_code','')!~'^(\*|[A-Z0-9][A-Z0-9_-]{1,31})$'
       OR COALESCE(rule->>'message_class','') NOT IN ('commercial','transactional','informational','otp')
       OR COALESCE(rule->>'min_segments','')!~'^[1-9][0-9]{0,8}$'
       OR (rule ? 'max_segments' AND rule->>'max_segments' IS NOT NULL AND rule->>'max_segments'!~'^[1-9][0-9]{0,8}$')
       OR COALESCE(rule->>'unit_minor','')!~'^[1-9][0-9]{0,14}$'
       OR pg_catalog.jsonb_typeof(rule->'capability_snapshot')<>'object'
       OR pg_catalog.octet_length((rule->'capability_snapshot')::text)>4096 THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid pricing rule';
    END IF;
    BEGIN rule_id:=(rule->>'id')::uuid; EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid pricing rule id'; END;
    IF (rule->>'max_segments') IS NOT NULL
       AND (rule->>'max_segments')::bigint<(rule->>'min_segments')::bigint THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid pricing volume'; END IF;
    capability:=rule->'capability_snapshot';
    INSERT INTO billing.price_rules(
      id,deployment_id,tenant_id,price_list_id,operator_code,message_class,
      min_segments,max_segments,unit_minor,currency,route_capability_snapshot,rule_hash,
      created_by,created_reason,created_request_id,created_at
    ) VALUES(
      rule_id,p_deployment_id,p_tenant_id,p_price_list_id,rule->>'operator_code',rule->>'message_class',
      (rule->>'min_segments')::bigint,NULLIF(rule->>'max_segments','')::bigint,
      (rule->>'unit_minor')::bigint,p_currency,capability,
      extensions.digest(pg_catalog.convert_to((rule-'id')::text,'UTF8'),'sha256'),
      p_actor_id,p_reason,p_request_id,p_at
    );
  END LOOP;
  SELECT pg_catalog.jsonb_build_object(
    'id',list.id,'version',list.version,'name',list.name,'currency',list.currency,
    'status',list.status,'effective_from',list.effective_from,'effective_until',list.effective_until,
    'approved_by',list.approved_by,'approved_at',list.approved_at,
    'rule_count',(SELECT count(*) FROM billing.price_rules AS r WHERE r.tenant_id=p_tenant_id AND r.price_list_id=list.id)
  ) INTO result FROM billing.price_lists AS list
  WHERE list.tenant_id=p_tenant_id AND list.id=p_price_list_id;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_create_tax_rules(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_rules jsonb,p_effective_from timestamptz,p_effective_until timestamptz,
    p_external_decision_reference text,p_approver_id uuid,p_approval_evidence_hash bytea,
    p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE rule jsonb; rule_id uuid; next_version integer; seen_types text[]:=ARRAY[]::text[];
        seen_orders smallint[]:=ARRAY[]::smallint[]; result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.taxes.manage')
     OR p_approver_id IS NULL OR p_approver_id=p_actor_id
     OR NOT billing.control_actor_has_permission(p_tenant_id,p_approver_id,'finance.taxes.approve')
     OR p_rules IS NULL OR pg_catalog.jsonb_typeof(p_rules)<>'array' OR pg_catalog.jsonb_array_length(p_rules)<>2
     OR pg_catalog.octet_length(p_rules::text)>8192 OR p_effective_from IS NULL
     OR (p_effective_until IS NOT NULL AND p_effective_until<=p_effective_from)
     OR p_external_decision_reference IS NULL OR char_length(p_external_decision_reference) NOT BETWEEN 1 AND 200
     OR p_external_decision_reference<>btrim(p_external_decision_reference)
     OR p_external_decision_reference~'[[:cntrl:]]'
     OR p_approval_evidence_hash IS NULL OR octet_length(p_approval_evidence_hash)<>32
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized tax approval';
  END IF;
  FOR rule IN SELECT value FROM pg_catalog.jsonb_array_elements(p_rules) LOOP
    IF pg_catalog.jsonb_typeof(rule)<>'object' OR COALESCE(rule->>'tax_type','') NOT IN ('VAT','OIV')
       OR COALESCE(rule->>'rate_basis_points','')!~'^[0-9]{1,5}$'
       OR (rule->>'rate_basis_points')::integer NOT BETWEEN 0 AND 10000
       OR COALESCE(rule->>'calculation_order','') NOT IN ('1','2')
       OR COALESCE(rule->>'compound_on_previous','') NOT IN ('true','false')
       OR (rule->>'tax_type')=ANY(seen_types)
       OR (rule->>'calculation_order')::smallint=ANY(seen_orders) THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid tax rule set';
    END IF;
    BEGIN rule_id:=(rule->>'id')::uuid; EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid tax rule id'; END;
    IF EXISTS (
      SELECT 1 FROM billing.tax_rates AS existing
      WHERE existing.tenant_id=p_tenant_id AND existing.tax_type=rule->>'tax_type'
        AND pg_catalog.tstzrange(existing.effective_from,existing.effective_until,'[)')
            && pg_catalog.tstzrange(p_effective_from,p_effective_until,'[)')
    ) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='overlapping approved tax rule'; END IF;
    SELECT COALESCE(max(tax.version),0)+1 INTO next_version FROM billing.tax_rates AS tax
      WHERE tax.tenant_id=p_tenant_id AND tax.tax_type=rule->>'tax_type';
    INSERT INTO billing.tax_rates(
      id,deployment_id,tenant_id,tax_type,version,rate_basis_points,calculation_order,
      compound_on_previous,jurisdiction_code,effective_from,effective_until,decision_status,
      external_decision_reference,approval_evidence_hash,approved_by,approved_at,
      created_reason,created_request_id,created_at
    ) VALUES(
      rule_id,p_deployment_id,p_tenant_id,rule->>'tax_type',next_version,
      (rule->>'rate_basis_points')::integer,(rule->>'calculation_order')::smallint,
      (rule->>'compound_on_previous')::boolean,'TR',p_effective_from,p_effective_until,
      'approved_external',p_external_decision_reference,p_approval_evidence_hash,p_approver_id,p_at,
      p_reason,p_request_id,p_at
    );
    seen_types:=pg_catalog.array_append(seen_types,rule->>'tax_type');
    seen_orders:=pg_catalog.array_append(seen_orders,(rule->>'calculation_order')::smallint);
  END LOOP;
  IF NOT ('VAT'=ANY(seen_types) AND 'OIV'=ANY(seen_types)) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='VAT and OIV decisions are required'; END IF;
  SELECT pg_catalog.jsonb_build_object(
    'external_decision_reference',p_external_decision_reference,'approved_by',p_approver_id,
    'approved_at',p_at,'effective_from',p_effective_from,'effective_until',p_effective_until,
    'rules',pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'id',tax.id,'tax_type',tax.tax_type,'version',tax.version,
      'rate_basis_points',tax.rate_basis_points,'calculation_order',tax.calculation_order,
      'compound_on_previous',tax.compound_on_previous
    ) ORDER BY tax.calculation_order)
  ) INTO result FROM billing.tax_rates AS tax
  WHERE tax.tenant_id=p_tenant_id AND tax.external_decision_reference=p_external_decision_reference
    AND tax.approved_at=p_at;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_list_settlements(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer,p_status text
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.reconciliation.read')
     OR p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL)
     OR (p_status IS NOT NULL AND p_status NOT IN ('processing','matched','requires_review','failed')) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid settlement query'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(row_value.item ORDER BY row_value.started_at DESC,row_value.id DESC),'[]'::jsonb)
    INTO result FROM (
      SELECT run.started_at,run.id,pg_catalog.jsonb_build_object(
        'id',run.id,'provider_code',run.provider_code,'period_start',run.period_start,
        'period_end',run.period_end,'status',run.status,'expected_minor',run.expected_minor,
        'reported_minor',run.reported_minor,'currency',run.currency,
        'difference_count',run.difference_count,'started_at',run.started_at,
        'completed_at',run.completed_at
      ) AS item
      FROM billing.settlement_runs AS run
      WHERE run.deployment_id=p_deployment_id AND run.tenant_id=p_tenant_id
        AND (p_status IS NULL OR run.status=p_status)
        AND (p_cursor_at IS NULL OR (run.started_at,run.id)<(p_cursor_at,p_cursor_id))
      ORDER BY run.started_at DESC,run.id DESC LIMIT p_limit
    ) AS row_value;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_get_settlement(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_settlement_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.reconciliation.read') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized settlement query'; END IF;
  SELECT pg_catalog.jsonb_build_object(
    'id',run.id,'provider_code',run.provider_code,'period_start',run.period_start,
    'period_end',run.period_end,'status',run.status,'expected_minor',run.expected_minor,
    'reported_minor',run.reported_minor,'currency',run.currency,
    'difference_count',run.difference_count,'started_at',run.started_at,'completed_at',run.completed_at,
    'differences',COALESCE((SELECT pg_catalog.jsonb_agg(item.value ORDER BY item.id)
      FROM (
        SELECT difference.id,pg_catalog.jsonb_build_object(
          'id',difference.id,'difference_type',difference.difference_type,
          'expected_segments',difference.expected_segments,'actual_segments',difference.actual_segments,
          'delta_segments',difference.delta_segments,'expected_minor',difference.expected_minor,
          'actual_minor',difference.actual_minor,'delta_minor',difference.delta_minor,
          'currency',difference.currency,'status',difference.status,
          'resolution_reference',difference.resolution_reference,
          'resolution_reason',difference.resolution_reason,'resolved_at',difference.resolved_at,
          'created_at',difference.created_at
        ) AS value
        FROM billing.settlement_differences AS difference
        WHERE difference.tenant_id=run.tenant_id AND difference.settlement_run_id=run.id
        ORDER BY difference.id LIMIT 200
      ) AS item),'[]'::jsonb)
  ) INTO result FROM billing.settlement_runs AS run
  WHERE run.deployment_id=p_deployment_id AND run.tenant_id=p_tenant_id AND run.id=p_settlement_id;
  IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='settlement not found'; END IF;
  RETURN result;
END;
$function$;

CREATE FUNCTION billing.control_open_settlement(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_settlement_id uuid,p_cdr_import_id uuid,p_source_object_id uuid,
    p_provider_code text,p_period_start timestamptz,p_period_end timestamptz,
    p_currency text,p_source_content_sha256 bytea,p_import_idempotency_key text,
    p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE source_object objectstore.objects%ROWTYPE; replayed boolean;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.reconciliation.manage')
     OR p_settlement_id IS NULL OR p_cdr_import_id IS NULL OR p_source_object_id IS NULL
     OR p_provider_code!~'^[a-z][a-z0-9_-]{1,31}$'
     OR p_period_start IS NULL OR p_period_end IS NULL OR p_period_end<=p_period_start
     OR p_period_end-p_period_start>interval '366 days' OR p_currency!~'^[A-Z]{3}$'
     OR p_source_content_sha256 IS NULL OR octet_length(p_source_content_sha256)<>32
     OR p_import_idempotency_key IS NULL OR char_length(p_import_idempotency_key) NOT BETWEEN 1 AND 120
     OR p_import_idempotency_key<>btrim(p_import_idempotency_key) OR p_import_idempotency_key~'[[:cntrl:]]'
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized settlement import';
  END IF;
  SELECT object.* INTO source_object FROM objectstore.objects AS object
   WHERE object.deployment_id=p_deployment_id AND object.tenant_id=p_tenant_id
     AND object.id=p_source_object_id FOR SHARE;
  IF NOT FOUND OR source_object.bucket<>'imports-quarantine' OR source_object.state<>'available'
     OR source_object.scan_status<>'clean'
     OR source_object.content_sha256 IS DISTINCT FROM p_source_content_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='settlement source is not an available verified object';
  END IF;
  SELECT billing.settlement_open(
    p_tenant_id,p_settlement_id,p_cdr_import_id,p_provider_code,p_period_start,p_period_end,
    p_currency,p_source_content_sha256,'object:'||p_source_object_id::text,p_import_idempotency_key,
    p_actor_id,p_reason,p_at
  ) INTO replayed;
  RETURN pg_catalog.jsonb_build_object(
    'id',p_settlement_id,'cdr_import_id',p_cdr_import_id,'provider_code',p_provider_code,
    'period_start',p_period_start,'period_end',p_period_end,'currency',p_currency,
    'status','processing','replayed',replayed,'started_at',p_at
  );
END;
$function$;

CREATE FUNCTION billing.control_resolve_settlement_difference(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_settlement_id uuid,p_difference_id uuid,p_decision text,
    p_resolution_reference text,p_resolution_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE current_difference billing.settlement_differences%ROWTYPE; run_actor uuid;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'finance.reconciliation.manage')
     OR p_decision NOT IN ('accepted','disputed')
     OR p_resolution_reference IS NULL OR char_length(p_resolution_reference) NOT BETWEEN 1 AND 200
     OR p_resolution_reference<>btrim(p_resolution_reference) OR p_resolution_reference~'[[:cntrl:]]'
     OR p_resolution_reason IS NULL OR char_length(p_resolution_reason) NOT BETWEEN 3 AND 200
     OR p_resolution_reason<>btrim(p_resolution_reason) OR p_resolution_reason~'[[:cntrl:]]' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized settlement decision';
  END IF;
  SELECT difference.* INTO current_difference
    FROM billing.settlement_differences AS difference
   WHERE difference.deployment_id=p_deployment_id AND difference.tenant_id=p_tenant_id
     AND difference.settlement_run_id=p_settlement_id AND difference.id=p_difference_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='settlement difference not found'; END IF;
  SELECT run.actor_id INTO STRICT run_actor FROM billing.settlement_runs AS run
   WHERE run.deployment_id=p_deployment_id AND run.tenant_id=p_tenant_id AND run.id=p_settlement_id;
  IF run_actor=p_actor_id THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='settlement decision requires a distinct reviewer';
  END IF;
  IF current_difference.status<>'manual_review' THEN
    IF current_difference.status=p_decision
       AND current_difference.resolution_reference=p_resolution_reference
       AND current_difference.resolution_reason=p_resolution_reason
       AND current_difference.resolved_by=p_actor_id THEN
      RETURN pg_catalog.jsonb_build_object(
        'id',current_difference.id,'status',current_difference.status,
        'resolution_reference',current_difference.resolution_reference,
        'resolution_reason',current_difference.resolution_reason,
        'resolved_at',current_difference.resolved_at,'replayed',true
      );
    END IF;
    RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='settlement decision conflict';
  END IF;
  UPDATE billing.settlement_differences AS difference
     SET status=p_decision,resolution_reference=p_resolution_reference,resolved_by=p_actor_id,
         resolution_reason=p_resolution_reason,resolved_at=p_at
   WHERE difference.tenant_id=p_tenant_id AND difference.id=p_difference_id;
  RETURN pg_catalog.jsonb_build_object(
    'id',p_difference_id,'status',p_decision,'resolution_reference',p_resolution_reference,
    'resolution_reason',p_resolution_reason,'resolved_at',p_at,'replayed',false
  );
END;
$function$;

CREATE FUNCTION reporting.control_report(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_report_code text,p_from timestamptz,p_until timestamptz
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE rows_value jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'reports.read')
     OR p_report_code NOT IN ('delivery','latency','cost','compliance')
     OR p_from IS NULL OR p_until IS NULL OR p_until<=p_from
     OR p_until-p_from>interval '366 days' OR p_until>statement_timestamp()+interval '5 minutes' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized report query';
  END IF;
  IF p_report_code='delivery' THEN
    SELECT COALESCE(pg_catalog.jsonb_agg(day_row.value ORDER BY day_row.day),'[]'::jsonb) INTO rows_value
    FROM (
      SELECT date_trunc('day',message.accepted_at) AS day,
        pg_catalog.jsonb_build_object(
          'day',date_trunc('day',message.accepted_at),'total',count(*),
          'delivered',count(*) FILTER (WHERE message.state='DELIVERED'),
          'undelivered',count(*) FILTER (WHERE message.state IN ('UNDELIVERED','EXPIRED','REJECTED_BY_PROVIDER','DLR_TIMEOUT')),
          'failed',count(*) FILTER (WHERE message.state IN ('FAILED','INVALID','BLOCKED','NO_ROUTE','INSUFFICIENT_BALANCE')),
          'pending',count(*) FILTER (WHERE message.terminal_at IS NULL)
        ) AS value
      FROM messaging.messages AS message
      WHERE message.deployment_id=p_deployment_id AND message.tenant_id=p_tenant_id
        AND message.accepted_at>=p_from AND message.accepted_at<p_until
      GROUP BY date_trunc('day',message.accepted_at)
    ) AS day_row;
  ELSIF p_report_code='latency' THEN
    SELECT pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
      'terminal_count',count(*),
      'average_ms',round(avg(EXTRACT(epoch FROM (message.terminal_at-message.accepted_at))*1000)::numeric,3),
      'p50_ms',round((pg_catalog.percentile_cont(0.50) WITHIN GROUP
        (ORDER BY EXTRACT(epoch FROM (message.terminal_at-message.accepted_at))*1000))::numeric,3),
      'p95_ms',round((pg_catalog.percentile_cont(0.95) WITHIN GROUP
        (ORDER BY EXTRACT(epoch FROM (message.terminal_at-message.accepted_at))*1000))::numeric,3),
      'p99_ms',round((pg_catalog.percentile_cont(0.99) WITHIN GROUP
        (ORDER BY EXTRACT(epoch FROM (message.terminal_at-message.accepted_at))*1000))::numeric,3)
    )) INTO rows_value
    FROM messaging.messages AS message
    WHERE message.deployment_id=p_deployment_id AND message.tenant_id=p_tenant_id
      AND message.accepted_at>=p_from AND message.accepted_at<p_until
      AND message.terminal_at IS NOT NULL AND message.terminal_at>=message.accepted_at;
  ELSIF p_report_code='cost' THEN
    SELECT COALESCE(pg_catalog.jsonb_agg(cost_row.value ORDER BY cost_row.currency,cost_row.event_type),'[]'::jsonb)
      INTO rows_value FROM (
        SELECT transaction.currency,transaction.event_type,pg_catalog.jsonb_build_object(
          'currency',transaction.currency,'event_type',transaction.event_type,
          'transaction_count',count(*),'amount_minor',sum(transaction.amount_minor)
        ) AS value
        FROM billing.ledger_transactions AS transaction
        WHERE transaction.deployment_id=p_deployment_id AND transaction.tenant_id=p_tenant_id
          AND transaction.occurred_at>=p_from AND transaction.occurred_at<p_until
        GROUP BY transaction.currency,transaction.event_type
      ) AS cost_row;
  ELSE
    SELECT pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
      'consent_onay',(
        SELECT count(*) FROM compliance.iys_consents AS consent
        WHERE consent.deployment_id=p_deployment_id AND consent.tenant_id=p_tenant_id
          AND consent.status='ONAY' AND consent.observed_at>=p_from AND consent.observed_at<p_until),
      'consent_ret',(
        SELECT count(*) FROM compliance.iys_consents AS consent
        WHERE consent.deployment_id=p_deployment_id AND consent.tenant_id=p_tenant_id
          AND consent.status='RET' AND consent.observed_at>=p_from AND consent.observed_at<p_until),
      'opt_out_events',(
        SELECT count(*) FROM compliance.opt_out_events AS event
        WHERE event.deployment_id=p_deployment_id AND event.tenant_id=p_tenant_id
          AND event.occurred_at>=p_from AND event.occurred_at<p_until),
      'cancelled_recipients',(
        SELECT COALESCE(sum(event.cancelled_recipient_count),0) FROM compliance.opt_out_events AS event
        WHERE event.deployment_id=p_deployment_id AND event.tenant_id=p_tenant_id
          AND event.occurred_at>=p_from AND event.occurred_at<p_until)
    )) INTO rows_value;
  END IF;
  RETURN pg_catalog.jsonb_build_object(
    'report_code',p_report_code,'from',p_from,'until',p_until,
    'source_of_truth','postgresql','rows',rows_value
  );
END;
$function$;

CREATE FUNCTION reporting.control_enqueue_export(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_export_id uuid,p_report_code text,p_format text,p_filters jsonb,
    p_idempotency_key text,p_reason text,p_at timestamptz
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result record;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'reports.export')
     OR p_export_id IS NULL OR p_report_code NOT IN ('delivery','latency','cost','compliance')
     OR p_format NOT IN ('csv','xlsx','pdf','parquet')
     OR p_filters IS NULL OR pg_catalog.jsonb_typeof(p_filters)<>'object'
     OR pg_catalog.octet_length(p_filters::text)>16384
     OR p_idempotency_key IS NULL OR char_length(p_idempotency_key) NOT BETWEEN 1 AND 120
     OR p_idempotency_key<>btrim(p_idempotency_key) OR p_idempotency_key~'[[:cntrl:]]'
     OR p_reason!~'^[a-z][a-z0-9_]{1,62}$' THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized export command';
  END IF;
  SELECT * INTO result FROM reporting.export_enqueue(
    p_tenant_id,p_export_id,p_report_code,p_format,p_filters,p_idempotency_key,
    p_actor_id,p_reason,p_at
  );
  RETURN pg_catalog.jsonb_build_object(
    'id',result.result_job_id,'report_code',p_report_code,'format',p_format,
    'status',result.status,'requested_at',p_at,'replayed',result.replayed
  );
END;
$function$;

CREATE FUNCTION reporting.control_list_exports(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,
    p_cursor_at timestamptz,p_cursor_id uuid,p_limit integer,p_status text,p_report_code text
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'reports.export')
     OR p_limit NOT BETWEEN 1 AND 201 OR (p_cursor_at IS NULL)<>(p_cursor_id IS NULL)
     OR (p_status IS NOT NULL AND p_status NOT IN ('pending','running','completed','failed','cancelled'))
     OR (p_report_code IS NOT NULL AND p_report_code NOT IN ('delivery','latency','cost','compliance')) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid or unauthorized export query'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(row_value.item ORDER BY row_value.requested_at DESC,row_value.id DESC),'[]'::jsonb)
    INTO result FROM (
      SELECT export.requested_at,export.id,pg_catalog.jsonb_build_object(
        'id',export.id,'report_code',export.report_code,'format',export.format,'filters',export.filters,
        'status',export.status,'result_object_id',export.result_object_id,
        'result_content_sha256',CASE WHEN export.result_content_hash IS NULL THEN NULL ELSE pg_catalog.encode(export.result_content_hash,'hex') END,
        'safe_error_code',export.safe_error_code,'requested_at',export.requested_at,'completed_at',export.completed_at
      ) AS item
      FROM reporting.export_jobs AS export
      WHERE export.deployment_id=p_deployment_id AND export.tenant_id=p_tenant_id
        AND (p_status IS NULL OR export.status=p_status)
        AND (p_report_code IS NULL OR export.report_code=p_report_code)
        AND (p_cursor_at IS NULL OR (export.requested_at,export.id)<(p_cursor_at,p_cursor_id))
      ORDER BY export.requested_at DESC,export.id DESC LIMIT p_limit
    ) AS row_value;
  RETURN result;
END;
$function$;

CREATE FUNCTION reporting.control_get_export(
    p_deployment_id uuid,p_tenant_id uuid,p_actor_id uuid,p_request_id uuid,p_export_id uuid
)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE result jsonb;
BEGIN
  PERFORM private.require_phase5_control_context(p_deployment_id,p_tenant_id,p_actor_id,p_request_id);
  IF NOT billing.control_actor_has_permission(p_tenant_id,p_actor_id,'reports.export') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unauthorized export query'; END IF;
  SELECT pg_catalog.jsonb_build_object(
    'id',export.id,'report_code',export.report_code,'format',export.format,'filters',export.filters,
    'status',export.status,'result_object_id',export.result_object_id,
    'result_content_sha256',CASE WHEN export.result_content_hash IS NULL THEN NULL ELSE pg_catalog.encode(export.result_content_hash,'hex') END,
    'safe_error_code',export.safe_error_code,'requested_at',export.requested_at,'completed_at',export.completed_at
  ) INTO result FROM reporting.export_jobs AS export
  WHERE export.deployment_id=p_deployment_id AND export.tenant_id=p_tenant_id AND export.id=p_export_id;
  IF result IS NULL THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='export not found'; END IF;
  RETURN result;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA billing,reporting FROM app_authz_definer;

GRANT INSERT (
  deployment_id,tenant_id,occurred_at,actor_type,actor_id,event_type,target_type,
  target_id,reason_code,request_id,metadata
) ON audit.events TO app_audit_definer;

SET LOCAL ROLE owner_private;
CREATE FUNCTION private.audit_phase5_control()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = ''
AS $function$
DECLARE row_data jsonb:=pg_catalog.to_jsonb(NEW); event_name text; target_type_name text;
        reason text; context_actor uuid:=private.current_actor_id();
BEGIN
  event_name:=CASE TG_TABLE_SCHEMA||'.'||TG_TABLE_NAME
    WHEN 'billing.ledger_transactions' THEN 'finance.ledger_transaction_recorded'
    WHEN 'billing.payments' THEN 'finance.payment_changed'
    WHEN 'billing.payment_attempts' THEN 'finance.payment_attempt_recorded'
    WHEN 'billing.invoices' THEN 'finance.invoice_changed'
    WHEN 'billing.price_lists' THEN 'finance.price_list_approved'
    WHEN 'billing.tax_rates' THEN 'finance.tax_rule_approved'
    WHEN 'billing.settlement_runs' THEN 'finance.settlement_opened'
    WHEN 'billing.settlement_differences' THEN 'finance.settlement_difference_decided'
    WHEN 'reporting.export_jobs' THEN 'reporting.export_changed'
    ELSE 'finance.control_changed' END;
  target_type_name:=CASE TG_TABLE_NAME
    WHEN 'ledger_transactions' THEN 'ledger_transaction'
    WHEN 'payment_attempts' THEN 'payment_attempt'
    WHEN 'price_lists' THEN 'price_list'
    WHEN 'tax_rates' THEN 'tax_rate'
    WHEN 'settlement_runs' THEN 'settlement_run'
    WHEN 'settlement_differences' THEN 'settlement_difference'
    WHEN 'export_jobs' THEN 'export_job'
    ELSE rtrim(TG_TABLE_NAME,'s') END;
  reason:=COALESCE(NULLIF(row_data->>'reason_code',''),NULLIF(row_data->>'request_reason',''),
                   NULLIF(row_data->>'created_reason',''),'phase5_control');
  IF reason!~'^[a-z][a-z0-9_]{1,62}$' THEN reason:='phase5_control'; END IF;
  INSERT INTO audit.events(
    deployment_id,tenant_id,occurred_at,actor_type,actor_id,event_type,target_type,
    target_id,reason_code,request_id,metadata
  ) VALUES(
    (row_data->>'deployment_id')::uuid,(row_data->>'tenant_id')::uuid,statement_timestamp(),
    CASE WHEN context_actor IS NULL THEN 'system' ELSE 'user' END,context_actor,event_name,
    target_type_name,(row_data->>'id')::uuid,reason,private.current_request_id(),
    pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
      'status',row_data->>'status','event_type',row_data->>'event_type',
      'currency',row_data->>'currency','version',row_data->>'version',
      'difference_type',row_data->>'difference_type','format',row_data->>'format',
      'report_code',row_data->>'report_code'))
  );
  RETURN NEW;
END;
$function$;
RESET ROLE;
ALTER FUNCTION private.audit_phase5_control() OWNER TO app_audit_definer;
REVOKE ALL ON FUNCTION private.audit_phase5_control() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.audit_phase5_control() TO owner_billing,owner_reporting;

SET LOCAL ROLE owner_billing;
CREATE TRIGGER ledger_transactions_phase5_audit AFTER INSERT ON billing.ledger_transactions
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER payments_phase5_audit AFTER INSERT OR UPDATE ON billing.payments
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER payment_attempts_phase5_audit AFTER INSERT ON billing.payment_attempts
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER invoices_phase5_audit AFTER INSERT OR UPDATE ON billing.invoices
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER price_lists_phase5_audit AFTER INSERT ON billing.price_lists
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER tax_rates_phase5_audit AFTER INSERT ON billing.tax_rates
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER settlement_runs_phase5_audit AFTER INSERT OR UPDATE ON billing.settlement_runs
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
CREATE TRIGGER settlement_differences_phase5_audit AFTER INSERT OR UPDATE ON billing.settlement_differences
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
RESET ROLE;
SET LOCAL ROLE owner_reporting;
CREATE TRIGGER export_jobs_phase5_audit AFTER INSERT OR UPDATE ON reporting.export_jobs
FOR EACH ROW EXECUTE FUNCTION private.audit_phase5_control();
RESET ROLE;

DO $revoke$
DECLARE function_signature text;
BEGIN
  FOR function_signature IN
    SELECT function_oid::pg_catalog.regprocedure::text
    FROM (
      SELECT procedure.oid AS function_oid
      FROM pg_catalog.pg_proc AS procedure
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=procedure.pronamespace
      WHERE namespace.nspname IN ('billing','reporting') AND procedure.proname LIKE 'control\_%' ESCAPE '\'
    ) AS phase5_function
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE ALL ON FUNCTION %s FROM PUBLIC,anon,authenticated,service_role,svc_ingest,svc_compliance,svc_billing,svc_routing,svc_dlr,svc_archive,svc_audit_writer',
      function_signature
    );
  END LOOP;
END;
$revoke$;

GRANT USAGE ON SCHEMA billing,reporting TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_wallets(uuid,uuid,uuid,uuid) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_list_ledger(uuid,uuid,uuid,uuid,timestamptz,uuid,integer,text,timestamptz,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_current_pricing(uuid,uuid,uuid,uuid,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_current_taxes(uuid,uuid,uuid,uuid,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_packages(uuid,uuid,uuid,uuid,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_start_payment(uuid,uuid,uuid,uuid,uuid,uuid,text,bigint,text,bytea,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_apply_payment_attempt(uuid,uuid,uuid,uuid,uuid,uuid,text,text,bytea,text,bytea,text,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_list_payments(uuid,uuid,uuid,uuid,timestamptz,uuid,integer,text) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_get_payment(uuid,uuid,uuid,uuid,uuid) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_list_invoices(uuid,uuid,uuid,uuid,timestamptz,uuid,integer,text) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_get_invoice(uuid,uuid,uuid,uuid,uuid) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_create_price_list(uuid,uuid,uuid,uuid,uuid,text,text,timestamptz,timestamptz,uuid,bytea,jsonb,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_create_tax_rules(uuid,uuid,uuid,uuid,jsonb,timestamptz,timestamptz,text,uuid,bytea,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_list_settlements(uuid,uuid,uuid,uuid,timestamptz,uuid,integer,text) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_get_settlement(uuid,uuid,uuid,uuid,uuid) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_open_settlement(uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,timestamptz,timestamptz,text,bytea,text,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION billing.control_resolve_settlement_difference(uuid,uuid,uuid,uuid,uuid,uuid,text,text,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION reporting.control_report(uuid,uuid,uuid,uuid,text,timestamptz,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION reporting.control_enqueue_export(uuid,uuid,uuid,uuid,uuid,text,text,jsonb,text,text,timestamptz) TO svc_control_api;
GRANT EXECUTE ON FUNCTION reporting.control_list_exports(uuid,uuid,uuid,uuid,timestamptz,uuid,integer,text,text) TO svc_control_api;
GRANT EXECUTE ON FUNCTION reporting.control_get_export(uuid,uuid,uuid,uuid,uuid) TO svc_control_api;

REVOKE ALL PRIVILEGES ON billing.wallet_balances,billing.ledger_accounts,
  billing.ledger_transactions,billing.ledger_postings,billing.wallet_holds,
  billing.price_lists,billing.price_rules,billing.tax_rates,billing.price_quotes,
  billing.payments,billing.payment_attempts,billing.refunds,billing.packages,
  billing.package_purchases,billing.credits,billing.invoices,billing.invoice_lines,
  billing.invoice_provider_events,billing.provider_costs,billing.cdr_imports,
  billing.settlement_runs,billing.provider_cdrs,billing.settlement_differences,
  reporting.export_jobs
FROM svc_control_api,anon,authenticated,service_role;

COMMENT ON FUNCTION reporting.control_report(uuid,uuid,uuid,uuid,text,timestamptz,timestamptz)
IS 'Bounded PostgreSQL aggregate; ClickHouse projections are never financial source of truth';
COMMENT ON FUNCTION billing.control_open_settlement(uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,timestamptz,timestamptz,text,bytea,text,text,timestamptz)
IS 'Accepts only a tenant-scoped, clean, available object and persists no raw bucket key or signed URL';

COMMIT;
