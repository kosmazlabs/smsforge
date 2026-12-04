BEGIN;

-- Phase 5 public-v1 contract alignment. Append-only replacement preserves the
-- existing owner and grants while making payment list/detail reconciliation
-- projections identical.

CREATE OR REPLACE FUNCTION billing.control_get_payment(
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
    'ledger_transaction_id',payment.ledger_transaction_id,
    'reconciliation_required',EXISTS(SELECT 1 FROM billing.payment_attempts AS reconciliation_attempt
      WHERE reconciliation_attempt.tenant_id=payment.tenant_id
        AND reconciliation_attempt.payment_id=payment.id
        AND reconciliation_attempt.reconciliation_required),
    'created_at',payment.created_at,'updated_at',payment.updated_at,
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

COMMENT ON FUNCTION billing.control_get_payment(uuid,uuid,uuid,uuid,uuid) IS
  'Tenant-bound token-free payment detail with list-parity reconciliation state, attempts, and refunds.';

COMMIT;
