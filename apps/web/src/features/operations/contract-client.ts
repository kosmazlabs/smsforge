import type { TenantSession } from "../onboarding/api-client";

const MAX_RESPONSE_BYTES = 1024 * 1024;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{16,128}$/;

export interface PlatformSession {
  readonly credential: TenantSession["credential"];
  readonly permissions: readonly string[];
  readonly roles: readonly string[];
  /** Selected by the authenticated server shell, never a form/query value. */
  readonly selectedTenantId?: string;
  readonly csrfToken?: string;
}

export interface MessageRecipientInput {
  readonly msisdn: string;
}

export type MessageClass = "otp" | "transactional" | "informational" | "commercial";

export interface MessageSubmissionRequest {
  readonly brand_id: string;
  readonly header_id: string;
  readonly message_class: MessageClass;
  readonly body: string;
  readonly recipients: readonly MessageRecipientInput[];
  readonly send_at?: string | null;
  readonly duplicate_policy: "prefer_no_duplicate" | "prefer_delivery";
}

export interface Money {
  readonly amount: string;
  readonly currency: string;
}

export interface RecipientPreview {
  readonly index: number;
  readonly masked_msisdn: string;
  readonly eligible: boolean;
  readonly encoding?: "gsm7" | "gsm7_tr_nli" | "ucs2";
  readonly segments?: number;
  readonly estimated_cost?: Money;
  readonly rejection?: { readonly code: string } | null;
}

export interface MessagePreviewResponse {
  readonly policy_version: string;
  readonly quote_expires_at: string;
  readonly accepted_count: number;
  readonly rejected_count: number;
  readonly estimated_total: Money;
  readonly items: readonly RecipientPreview[];
}

export interface MessageAcceptedResponse {
  readonly batch_id: string;
  readonly accepted_count: number;
  readonly rejected_count: number;
  readonly estimated_total: Money;
  readonly items: readonly {
    readonly index: number;
    readonly status: "accepted" | "rejected";
    readonly message_id?: string | null;
  }[];
}

export const MESSAGE_STATES = [
  "ACCEPTED", "VALIDATED", "INVALID", "CLEARED", "BLOCKED", "QUOTED",
  "NO_ROUTE", "FUNDED", "INSUFFICIENT_BALANCE", "DISPATCH_READY",
  "CANCELLED", "REVOKED", "SUBMITTING", "RETRY_PENDING", "FAILED",
  "ACCEPTED_BY_PROVIDER", "DELIVERED", "UNDELIVERED", "EXPIRED",
  "REJECTED_BY_PROVIDER", "DLR_TIMEOUT",
] as const;

export type MessageState = typeof MESSAGE_STATES[number];

export interface MinorMoney {
  readonly amount_minor: string;
  readonly currency: string;
}

export interface MessageProjection {
  readonly id: string;
  readonly batch_id?: string;
  readonly header_id?: string;
  readonly brand_id?: string;
  readonly message_class: MessageClass;
  readonly encoding?: "gsm7" | "gsm7_tr_nli" | "ucs2";
  readonly encoded_units?: number;
  readonly segments?: number;
  readonly state: MessageState;
  readonly state_version: number;
  readonly route_id?: string;
  readonly provider_id?: string;
  readonly quote?: MinorMoney;
  readonly scheduled_at?: string;
  readonly accepted_at: string;
  readonly updated_at: string;
  readonly terminal_at?: string;
}

export interface MessagePage {
  readonly items: readonly MessageProjection[];
  readonly next_cursor?: string;
}

export interface MessageEvent {
  readonly id: string;
  readonly message_id: string;
  readonly from_state?: MessageState;
  readonly to_state: MessageState;
  readonly state_version: number;
  readonly reason_code?: string;
  readonly event_id?: string;
  readonly provider_occurred_at?: string;
  readonly occurred_at: string;
}

export interface MessageEventPage {
  readonly items: readonly MessageEvent[];
  readonly next_cursor?: string;
}

export interface AdminReviewRequest {
  readonly decision: "start_review" | "request_correction" | "approve" | "reject" | "suspend";
  readonly reason_code: string;
  readonly reason_text: string;
  readonly policy_version: string;
}

export interface AdminReviewResult {
  readonly review_id: string;
  readonly target_id: string;
  readonly request_id: string;
  readonly replayed: boolean;
  readonly created_at: string;
}

export const PLATFORM_OPS_RESOURCES = [
  "overview", "tenants", "onboarding", "header-reviews", "content-reviews",
  "iys", "kep", "esign", "providers", "routes", "traffic", "queues", "dlq",
  "audit", "evidence", "incidents", "system",
] as const;

export type PlatformOpsResource = typeof PLATFORM_OPS_RESOURCES[number];

export interface PlatformOpsItem {
  readonly id: string;
  readonly tenant_id?: string;
  readonly title: string;
  readonly status: string;
  readonly summary: string;
  readonly occurred_at: string;
  readonly facts: Readonly<Record<string, string | number | boolean | null>>;
}

export interface PlatformOpsPage {
  readonly resource: PlatformOpsResource;
  readonly items: readonly PlatformOpsItem[];
  readonly next_cursor?: string;
}

export interface PlatformOverviewFacts {
  readonly tenant_count: number;
  readonly pending_tenant_count: number;
  readonly queue_pending_count: number;
  readonly dlq_unreplayed_count: number;
  readonly open_incident_count: number;
}

export interface PlatformOverviewItem {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly summary: string;
  readonly occurred_at: string;
  readonly facts: PlatformOverviewFacts;
}

export interface PlatformOverviewPage {
  readonly resource: "overview";
  readonly items: readonly PlatformOverviewItem[];
}

export interface CursorPageInput {
  readonly limit?: number;
  readonly cursor?: string;
}

export interface TemplateCreateRequest {
  readonly brand_id: string;
  readonly name: string;
  readonly message_class: MessageClass;
}

export interface TemplateVersionCreateRequest {
  readonly body: string;
  readonly variable_schema: Readonly<Record<string, unknown>>;
  readonly policy_version: string;
}

export interface TemplateReviewRequest {
  readonly reason_code: string;
  readonly reason_text: string;
  readonly policy_version: string;
}

export interface TemplateDecisionRequest extends TemplateReviewRequest {
  readonly decision: "approve" | "reject";
}

export interface TemplateVersion {
  readonly id: string;
  readonly template_id?: string;
  readonly version: number;
  readonly message_class?: MessageClass;
  readonly policy_version: string;
  readonly review_status: "draft" | "submit" | "approve" | "reject";
  readonly created_at: string;
}

export interface TemplateReview {
  readonly id: string;
  readonly template_id: string;
  readonly version_id: string;
  readonly decision: "submit" | "approve" | "reject";
  readonly reason_code: string;
  readonly policy_version: string;
  readonly created_at: string;
}

export interface TemplateProjection {
  readonly id: string;
  readonly brand_id: string;
  readonly name: string;
  readonly message_class: MessageClass;
  readonly status: "draft" | "active" | "archived";
  readonly current_version: number;
  readonly version?: TemplateVersion;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface TemplatePage {
  readonly items: readonly TemplateProjection[];
  readonly next_cursor?: string;
}

export type SegmentOperator = "and" | "or" | "not" | "eq" | "neq" | "in" | "prefix" | "exists";

export interface SegmentRule {
  readonly op: SegmentOperator;
  readonly field?: string;
  readonly value?: string;
  readonly values?: readonly string[];
  readonly children?: readonly SegmentRule[];
}

export interface SegmentCreateRequest {
  readonly name: string;
  readonly description?: string;
}

export interface SegmentVersionCreateRequest {
  readonly rule: SegmentRule;
}

export interface SegmentVersion {
  readonly id: string;
  readonly segment_id?: string;
  readonly version: number;
  readonly rule_ast: SegmentRule;
  readonly estimated_count?: number;
  readonly created_at: string;
}

export interface SegmentProjection {
  readonly id: string;
  readonly name: string;
  readonly description?: string;
  readonly status: "active" | "archived";
  readonly current_version: number;
  readonly version?: SegmentVersion;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface SegmentPage {
  readonly items: readonly SegmentProjection[];
  readonly next_cursor?: string;
}

export interface SegmentEstimate {
  readonly segment_id: string;
  readonly version_id: string;
  readonly version: number;
  readonly estimated_count: number;
  readonly estimated_at: string;
}

export const CAMPAIGN_STATES = [
  "draft", "previewing", "ready_for_review", "approved", "scheduled",
  "reserving", "running", "paused", "completed", "cancelled", "failed",
] as const;

export type CampaignState = typeof CAMPAIGN_STATES[number];

export interface CampaignCreateRequest {
  readonly brand_id: string;
  readonly sender_header_id: string;
  readonly template_version_id: string;
  readonly authorization_session_id: string;
  readonly name: string;
  readonly requested_rate_tps: number;
}

export interface CampaignReviewSubmitRequest {
  readonly expected_version: number;
  readonly reason_code: string;
  readonly policy_version: string;
}

export interface CampaignDecisionRequest {
  readonly expected_version: number;
  readonly reason_code: string;
  readonly reason_text: string;
}

export interface CampaignScheduleRequest {
  readonly expected_version: number;
  readonly scheduled_at: string;
  readonly send_window_start: string;
  readonly send_window_end: string;
  readonly reason_code: string;
}

export interface CampaignOperateRequest {
  readonly expected_version: number;
  readonly reason_code: string;
}

export interface CampaignTestSendRequest {
  readonly recipient: string;
  readonly policy_version: string;
}

export interface CampaignSnapshotFinalizeRequest {
  readonly segment_version_id: string;
  readonly expected_version: number;
}

export interface CampaignSnapshotExpansionRequest {
  readonly segment_version_id: string;
  readonly expected_version: number;
}

export interface CampaignSnapshotExpansionCancelRequest {
  readonly reason_code: string;
}

export interface IdempotentMutationOptions {
  readonly idempotencyKey?: string;
  readonly signal?: AbortSignal;
}

export interface CampaignProjection {
  readonly id: string;
  readonly brand_id: string;
  readonly sender_header_id: string;
  readonly template_version_id: string;
  readonly authorization_session_id?: string;
  readonly name: string;
  readonly message_class: MessageClass;
  readonly timezone: string;
  readonly state: CampaignState;
  readonly review_required: boolean;
  readonly requested_rate_tps: number;
  readonly version: number;
  readonly scheduled_at?: string;
  readonly started_at?: string;
  readonly completed_at?: string;
  readonly paused_at?: string;
  readonly cancelled_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface CampaignPage {
  readonly items: readonly CampaignProjection[];
  readonly next_cursor?: string;
}

export interface CampaignSnapshot {
  readonly id: string;
  readonly campaign_id: string;
  readonly segment_version_id: string;
  readonly template_version_id: string;
  readonly policy_version: string;
  readonly price_version: string;
  readonly total_count: number;
  readonly eligible_count: number;
  readonly suppressed_count: number;
  readonly invalid_count: number;
  readonly finalized_at: string;
  readonly created_at: string;
}

export const CAMPAIGN_SNAPSHOT_EXPANSION_STATUSES = [
  "queued", "running", "cancel_requested", "cancelled", "completed", "failed",
] as const;

export type CampaignSnapshotExpansionStatus = typeof CAMPAIGN_SNAPSHOT_EXPANSION_STATUSES[number];

export interface CampaignSnapshotExpansion {
  readonly id: string;
  readonly campaign_id: string;
  readonly snapshot_id: string;
  readonly segment_version_id: string;
  readonly status: CampaignSnapshotExpansionStatus;
  readonly material_hash: string;
  readonly manifest_hash?: string;
  readonly scanned_count: number;
  readonly total_count: number;
  readonly eligible_count: number;
  readonly suppressed_count: number;
  readonly invalid_count: number;
  readonly attempt_count: number;
  readonly cancellation_reason?: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly finalized_at?: string;
}

export interface CampaignTestSendResponse {
  readonly id: string;
  readonly status: "accepted";
  readonly created_at: string;
}

export interface ConsentLookupRequest {
  readonly brand_id: string;
  readonly recipient: string;
}

export interface ConsentRETRequest extends ConsentLookupRequest {
  readonly status: "RET";
  readonly occurred_at: string;
}

export interface ConsentProjection {
  readonly id: string;
  readonly brand_id: string;
  readonly consent_type: "MESAJ";
  readonly status: "ONAY" | "RET";
  readonly consent_occurred_at: string;
  readonly observed_at: string;
  readonly cache_expires_at: string;
  readonly source: string;
  readonly stale: boolean;
}

export interface ConsentRETResult {
  readonly id: string;
  readonly brand_id: string;
  readonly status: "RET";
  readonly source: "consent_api";
  readonly occurred_at: string;
  readonly committed_at: string;
  readonly cancelled_recipient_count: number;
  readonly replayed: boolean;
}

export const SUPPRESSION_SOURCES = [
  "manual", "ret", "iys", "complaint", "import", "system",
] as const;

export type SuppressionSource = typeof SUPPRESSION_SOURCES[number];
export type SuppressionStatus = "active" | "expired" | "lifted";

export interface SuppressionCreateRequest {
  readonly msisdn: string;
  readonly reason_code: string;
  readonly source: SuppressionSource;
  readonly evidence_object_id: string;
  readonly expires_at?: string;
}

export interface SuppressionLiftRequest {
  readonly reason_code: string;
}

export interface Suppression {
  readonly id: string;
  readonly reason_code: string;
  readonly source: SuppressionSource;
  readonly starts_at: string;
  readonly expires_at?: string;
  readonly lifted_at?: string;
  readonly lift_reason_code?: string;
  readonly status: SuppressionStatus;
  readonly created_at: string;
}

export interface SuppressionPage {
  readonly items: readonly Suppression[];
  readonly next_cursor?: string;
}

export const LEDGER_EVENT_TYPES = [
  "top_up", "message_charge", "refund", "reversal", "tax", "provider_cost", "adjustment",
] as const;
export type LedgerEventType = typeof LEDGER_EVENT_TYPES[number];

export interface WalletBalance {
  readonly id: string;
  readonly currency: string;
  readonly funded_minor: number;
  readonly charged_minor: number;
  readonly ledger_balance_minor: number;
  readonly held_minor: number;
  readonly available_minor: number;
  readonly version: number;
  readonly updated_at: string;
}

export interface LedgerPosting {
  readonly account_type: "prepaid_liability" | "sms_revenue" | "payment_clearing" | "refund" | "tax_payable" | "provider_cost" | "adjustment";
  readonly debit_minor: number;
  readonly credit_minor: number;
  readonly sequence: number;
}

export interface LedgerTransaction {
  readonly id: string;
  readonly wallet_id: string;
  readonly event_type: LedgerEventType;
  readonly business_reference: string;
  readonly external_reference?: string | null;
  readonly currency: string;
  readonly amount_minor: number;
  readonly reverses_transaction_id?: string | null;
  readonly reason_code: string;
  readonly occurred_at: string;
  readonly postings: readonly LedgerPosting[];
}

export interface LedgerPage {
  readonly items: readonly LedgerTransaction[];
  readonly next_cursor?: string;
}

export interface PriceRuleCreateRequest {
  readonly operator_code: string;
  readonly message_class: MessageClass;
  readonly min_segments: number;
  readonly max_segments?: number | null;
  readonly unit_minor: number;
  readonly capability_snapshot: Readonly<Record<string, unknown>>;
}

export interface PriceRule extends PriceRuleCreateRequest {
  readonly id: string;
  readonly currency: string;
}

export interface PriceListCreateRequest {
  readonly name: string;
  readonly currency: string;
  readonly effective_from: string;
  readonly effective_until?: string | null;
  readonly approver_id: string;
  readonly approval_evidence_sha256: string;
  readonly rules: readonly PriceRuleCreateRequest[];
  readonly reason_code: string;
}

export interface PriceList {
  readonly id?: string;
  readonly price_list_id?: string;
  readonly version: number;
  readonly name: string;
  readonly currency: string;
  readonly status?: "approved";
  readonly effective_from: string;
  readonly effective_until?: string | null;
  readonly approved_by?: string;
  readonly approved_at?: string;
  readonly rule_count?: number;
  readonly rules?: readonly PriceRule[];
}

export interface TaxRuleCreateRequest {
  readonly tax_type: "VAT" | "OIV";
  readonly rate_basis_points: number;
  readonly calculation_order: number;
  readonly compound_on_previous: boolean;
}

export interface TaxRule extends TaxRuleCreateRequest {
  readonly id: string;
  readonly version: number;
  readonly jurisdiction_code?: "TR";
  readonly effective_from?: string;
  readonly effective_until?: string | null;
  readonly external_decision_reference?: string;
  readonly approved_at?: string;
}

export interface TaxRuleSetCreateRequest {
  readonly rules: readonly TaxRuleCreateRequest[];
  readonly effective_from: string;
  readonly effective_until?: string | null;
  readonly external_decision_reference: string;
  readonly approver_id: string;
  readonly approval_evidence_sha256: string;
  readonly reason_code: string;
}

export interface TaxRuleSet {
  readonly external_decision_reference: string;
  readonly approved_by: string;
  readonly approved_at: string;
  readonly effective_from: string;
  readonly effective_until?: string | null;
  readonly rules: readonly TaxRule[];
}

export interface BillingPackage {
  readonly id: string;
  readonly version: number;
  readonly name: string;
  readonly credit_minor: number;
  readonly price_minor: number;
  readonly currency: string;
  readonly valid_for_seconds: number;
  readonly approved_at: string;
}

export const PAYMENT_STATUSES = [
  "initiated", "requires_action", "processing", "unknown", "succeeded", "failed",
  "partially_refunded", "refunded",
] as const;
export type PaymentStatus = typeof PAYMENT_STATUSES[number];

export interface PaymentStartRequest {
  readonly amount_minor: number;
  readonly currency: string;
  readonly payment_method_token: string;
  readonly return_target_token: string;
  readonly order_reference: string;
  readonly reason_code: string;
}

export interface PaymentStartResponse {
  readonly payment_id: string;
  readonly status: PaymentStatus;
  readonly provider_session_reference?: string;
  readonly next_action?: "integration_gateway_3ds";
  readonly reconciliation_required: boolean;
}

export interface PaymentAttempt {
  readonly id: string;
  readonly kind: "start" | "callback" | "reconcile" | "refund";
  readonly outcome: "requires_action" | "processing" | "unknown" | "succeeded" | "failed";
  readonly safe_error_code?: string | null;
  readonly ambiguous: boolean;
  readonly reconciliation_required: boolean;
  readonly occurred_at: string;
}

export interface PaymentRefund {
  readonly id: string;
  readonly business_reference: string;
  readonly amount_minor: number;
  readonly currency: string;
  readonly status: "requested" | "processing" | "unknown" | "succeeded" | "rejected";
  readonly requested_at: string;
  readonly completed_at?: string | null;
}

export interface Payment {
  readonly id: string;
  readonly wallet_id: string;
  readonly order_reference: string;
  readonly amount_minor: number;
  readonly currency: string;
  readonly status: PaymentStatus;
  readonly ledger_transaction_id?: string | null;
  readonly reconciliation_required?: boolean;
  readonly created_at: string;
  readonly updated_at?: string;
  readonly attempts?: readonly PaymentAttempt[];
  readonly refunds?: readonly PaymentRefund[];
}

export interface PaymentPage {
  readonly items: readonly Payment[];
  readonly next_cursor?: string;
}

export const INVOICE_STATUSES = ["draft", "issuing", "unknown", "issued", "rejected", "cancelled"] as const;
export type InvoiceStatus = typeof INVOICE_STATUSES[number];

export interface InvoiceLine {
  readonly id: string;
  readonly line_number: number;
  readonly description: string;
  readonly quantity: number;
  readonly unit_minor: number;
  readonly subtotal_minor: number;
  readonly tax_minor: number;
  readonly total_minor: number;
  readonly tax_rate_basis_points: number;
}

export interface Invoice {
  readonly id: string;
  readonly invoice_reference: string;
  readonly currency: string;
  readonly subtotal_minor: number;
  readonly tax_minor: number;
  readonly total_minor: number;
  readonly tax_snapshot?: Readonly<Record<string, unknown>>;
  readonly external_tax_decision_reference?: string;
  readonly status: InvoiceStatus;
  readonly issued_object_id?: string | null;
  readonly issued_document_sha256?: string | null;
  readonly created_at: string;
  readonly issued_at?: string | null;
  readonly cancelled_at?: string | null;
  readonly lines?: readonly InvoiceLine[];
}

export interface InvoicePage {
  readonly items: readonly Invoice[];
  readonly next_cursor?: string;
}

export const FINANCIAL_REPORT_CODES = ["delivery", "latency", "cost", "compliance"] as const;
export type FinancialReportCode = typeof FINANCIAL_REPORT_CODES[number];

export interface FinancialReport {
  readonly report_code: FinancialReportCode;
  readonly from: string;
  readonly until: string;
  readonly source_of_truth: "postgresql";
  readonly rows: readonly Readonly<Record<string, string | number | boolean | null>>[];
}

export const EXPORT_STATUSES = ["pending", "running", "completed", "failed", "cancelled"] as const;
export type ExportStatus = typeof EXPORT_STATUSES[number];
export const EXPORT_FORMATS = ["csv", "xlsx", "pdf", "parquet"] as const;
export type ExportFormat = typeof EXPORT_FORMATS[number];

export interface ExportCreateRequest {
  readonly report_code: FinancialReportCode;
  readonly format: ExportFormat;
  readonly filters: Readonly<Record<string, unknown>>;
  readonly reason_code: string;
}

export interface ExportJob {
  readonly id: string;
  readonly report_code: FinancialReportCode;
  readonly format: ExportFormat;
  readonly filters?: Readonly<Record<string, unknown>>;
  readonly status: ExportStatus;
  readonly result_object_id?: string | null;
  readonly result_content_sha256?: string | null;
  readonly safe_error_code?: string | null;
  readonly requested_at: string;
  readonly completed_at?: string | null;
  readonly replayed?: boolean;
}

export interface ExportPage {
  readonly items: readonly ExportJob[];
  readonly next_cursor?: string;
}

export const SETTLEMENT_STATUSES = ["processing", "matched", "requires_review", "failed"] as const;
export type SettlementStatus = typeof SETTLEMENT_STATUSES[number];

export interface SettlementOpenRequest {
  readonly source_object_id: string;
  readonly provider_code: string;
  readonly period_start: string;
  readonly period_end: string;
  readonly currency: string;
  readonly source_content_sha256: string;
  readonly reason_code: string;
}

export interface SettlementDecisionRequest {
  readonly decision: "accepted" | "disputed";
  readonly resolution_reference: string;
  readonly resolution_reason: string;
}

export interface SettlementDifference {
  readonly id: string;
  readonly difference_type?: string;
  readonly expected_segments?: number | null;
  readonly actual_segments?: number | null;
  readonly delta_segments?: number | null;
  readonly expected_minor?: number | null;
  readonly actual_minor?: number | null;
  readonly delta_minor?: number | null;
  readonly currency?: string;
  readonly status: "manual_review" | "accepted" | "disputed";
  readonly resolution_reference?: string | null;
  readonly resolution_reason?: string | null;
  readonly resolved_at?: string | null;
  readonly created_at?: string;
  readonly replayed?: boolean;
}

export interface Settlement {
  readonly id: string;
  readonly cdr_import_id?: string;
  readonly provider_code: string;
  readonly period_start: string;
  readonly period_end: string;
  readonly status: SettlementStatus;
  readonly expected_minor?: number | null;
  readonly reported_minor?: number | null;
  readonly currency: string;
  readonly difference_count?: number;
  readonly started_at: string;
  readonly completed_at?: string | null;
  readonly replayed?: boolean;
  readonly differences?: readonly SettlementDifference[];
}

export interface SettlementPage {
  readonly items: readonly Settlement[];
  readonly next_cursor?: string;
}

export interface DeveloperAPIKey {
  readonly id: string;
  readonly service_account_id: string;
  readonly service_account_name: string;
  readonly visible_prefix: string;
  readonly scopes: readonly string[];
  readonly ip_allowlist: readonly string[];
  readonly expires_at?: string | null;
  readonly last_used_at?: string | null;
  readonly revoked_at?: string | null;
  readonly created_at: string;
}

export interface DeveloperAPIKeyPage { readonly items: readonly DeveloperAPIKey[] }

export interface DeveloperCatalog {
  readonly service_accounts: readonly { readonly id: string; readonly name: string; readonly status: string }[];
  readonly brands: readonly { readonly id: string; readonly name: string; readonly brand_code: string }[];
  readonly sender_headers: readonly { readonly id: string; readonly display_value: string }[];
}

export interface DeveloperAPIKeyCreateRequest {
  readonly service_account_id: string;
  readonly scopes: readonly ("tenant.read" | "message.read")[];
  readonly ip_allowlist: readonly string[];
  readonly expires_at: string;
}

export interface DeveloperAPIKeyCreated {
  readonly id: string;
  readonly visible_prefix: string;
  readonly secret: string;
  readonly scopes: readonly string[];
  readonly expires_at: string;
}

export interface DeveloperWebhook {
  readonly id: string;
  readonly endpoint_url: string;
  readonly subscribed_events: readonly string[];
  readonly status: "verified" | "disabled";
  readonly verified_at: string;
  readonly disabled_at?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
  readonly delivery_counts: Readonly<Record<"pending" | "in_flight" | "succeeded" | "dlq" | "endpoint_disabled", number>>;
  readonly last_delivery_at?: string | null;
  readonly last_error_code?: string | null;
}

export interface DeveloperWebhookPage { readonly items: readonly DeveloperWebhook[] }

export interface DeveloperSMPPSystem {
  readonly id: string;
  readonly service_account_id: string;
  readonly service_account_name: string;
  readonly system_id: string;
  readonly brand_id: string;
  readonly ip_allowlist: readonly string[];
  readonly allowed_classes: readonly string[];
  readonly max_tps: number;
  readonly max_binds: number;
  readonly window_size: number;
  readonly status: "active" | "suspended" | "revoked";
  readonly expires_at?: string | null;
  readonly password_rotated_at: string;
  readonly last_used_at?: string | null;
  readonly sender_header_ids: readonly string[];
  readonly created_at: string;
  readonly updated_at: string;
}

export interface DeveloperSMPPPage { readonly items: readonly DeveloperSMPPSystem[] }

export interface DeveloperSMPPCreateRequest {
  readonly service_account_id: string;
  readonly system_id: string;
  readonly brand_id: string;
  readonly ip_allowlist: readonly string[];
  readonly allowed_classes: readonly ("commercial" | "transactional" | "otp")[];
  readonly max_tps: number;
  readonly max_binds: number;
  readonly window_size: number;
  readonly expires_at: string;
  readonly sender_header_ids: readonly string[];
}

export interface DeveloperSMPPCreated {
  readonly id: string;
  readonly system_id?: string;
  readonly password: string;
  readonly expires_at?: string;
}

export type OTPPurpose = "login" | "transaction" | "password_reset" | "phone_verification";

export interface OTPSendRequest {
  readonly template_id: string;
  readonly header_id: string;
  readonly recipient: string;
  readonly purpose: OTPPurpose;
  readonly device_id: string;
}

export interface OTPSendResponse {
  readonly challenge_id: string;
  readonly status: "accepted";
  readonly expires_at: string;
  readonly replayed: boolean;
}

export interface OTPVerifyRequest {
  readonly challenge_id: string;
  readonly purpose: OTPPurpose;
  readonly code: string;
  readonly device_id: string;
}

export interface OTPVerification {
  readonly challenge_id: string;
  readonly status: "verified";
  readonly verified_at: string;
}

export interface OTPConfig {
  readonly version: number;
  readonly code_length: 6 | 8;
  readonly ttl_seconds: number;
  readonly max_attempts: number;
  readonly per_recipient_minute: number;
  readonly per_recipient_hour: number;
  readonly per_recipient_day: number;
  readonly server_classification_required: true;
  readonly updated_at: string;
}

export interface OTPConfigUpdate {
  readonly expected_version: number;
  readonly code_length: 6 | 8;
  readonly ttl_seconds: number;
  readonly max_attempts: number;
  readonly per_recipient_minute: number;
  readonly per_recipient_hour: number;
  readonly per_recipient_day: number;
  readonly server_classification_required: true;
}

export interface OTPMetrics {
  readonly window_start: string;
  readonly window_end: string;
  readonly submitted: number;
  readonly delivered: number;
  readonly failed: number;
  readonly delivery_rate_basis_points: number;
  readonly challenge_store_ready: boolean;
  readonly send_verify_available: boolean;
}

export interface InboundProjection {
  readonly id: string;
  readonly provider_id?: string;
  readonly short_code?: string;
  readonly action: string;
  readonly received_at: string;
  readonly created_at: string;
}

export interface InboundPage { readonly items: readonly InboundProjection[]; readonly next_cursor?: string }

export interface AuditEvidenceProjection {
  readonly id: string;
  readonly evidence_id: string;
  readonly sequence: number;
  readonly event_type: string;
  readonly aggregate_type: string;
  readonly aggregate_id: string;
  readonly event_occurred_at: string;
  readonly generated_at: string;
  readonly payload_sha256: string;
  readonly previous_sha256?: string | null;
  readonly chain_sha256: string;
  readonly retention_until: string;
  readonly legal_hold: boolean;
}

export interface AuditEvidencePage { readonly items: readonly AuditEvidenceProjection[]; readonly next_cursor?: string }

export interface ESignSessionProjection {
  readonly id: string;
  readonly method: string;
  readonly purpose: string;
  readonly status: string;
  readonly verified_at: string;
  readonly expires_at: string;
  readonly revoked_at?: string | null;
}

export interface ESignSessionPage { readonly items: readonly ESignSessionProjection[]; readonly next_cursor?: string }

export interface CompanySettings {
  readonly tenant_id: string;
  readonly tenant_code: string;
  readonly tenant_type: string;
  readonly legal_name: string;
  readonly trade_name: string;
  readonly status: string;
  readonly jurisdiction_profile: string;
  readonly timezone: string;
  readonly quiet_start: string;
  readonly quiet_end: string;
  readonly default_transliteration: boolean;
  readonly locale: "tr-TR" | "en-US";
  readonly updated_at: string;
}

export interface CompanySettingsUpdate {
  readonly expected_updated_at: string;
  readonly timezone: string;
  readonly quiet_start: string;
  readonly quiet_end: string;
  readonly default_transliteration: boolean;
  readonly locale: "tr-TR" | "en-US";
}

export interface TeamProjection {
  readonly id: string;
  readonly member_subject_id: string;
  readonly role_code: string;
  readonly role_name: string;
  readonly status: string;
  readonly valid_from: string;
  readonly valid_until?: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface TeamPage { readonly items: readonly TeamProjection[]; readonly next_cursor?: string }

export interface SecuritySettings {
  readonly mfa: { readonly required: true; readonly provider: "supabase_totp"; readonly required_assurance_level: "aal2" };
  readonly bff_session: { readonly ttl_seconds: 28800; readonly cookie_http_only: true; readonly cookie_secure: true; readonly cookie_same_site: "strict" };
  readonly csrf: { readonly exact_origin_required: true; readonly double_submit_token_required: true };
  readonly esign: { readonly maximum_session_ttl_seconds: 28800; readonly fake_adapter_allowed_in_production: false };
  readonly otp: { readonly plaintext_storage_allowed: false; readonly server_classification_required: true };
}

export interface IntegrationProjection {
  readonly kind: string;
  readonly name: string;
  readonly status: string;
  readonly scope: string;
  readonly last_verified_at?: string | null;
  readonly updated_at: string;
}

export interface IntegrationSettings { readonly items: readonly IntegrationProjection[] }

interface ErrorEnvelope {
  readonly error?: {
    readonly code?: string;
    readonly request_id?: string;
    readonly retryable?: boolean;
  };
}

export type ContractMutationOutcome = "ambiguous" | "definitive";

export class ContractApiError extends Error {
  readonly code: string;
  readonly mutationOutcome: ContractMutationOutcome;
  readonly requestId: string;
  readonly retryable: boolean;
  readonly status: number;

  constructor(status: number, envelope?: ErrorEnvelope, mutationOutcome?: ContractMutationOutcome) {
    super("Request could not be completed safely.");
    this.name = "ContractApiError";
    this.status = status;
    this.mutationOutcome = mutationOutcome ?? (status === 0 ? "ambiguous" : "definitive");
    this.code = safeToken(envelope?.error?.code) ?? "invalid_response";
    this.requestId = safeToken(envelope?.error?.request_id) ?? "";
    this.retryable = envelope?.error?.retryable === true;
  }
}

interface ContractClientConfig {
  readonly baseUrl: string;
  readonly session: TenantSession | PlatformSession;
  readonly fetcher: typeof fetch;
  readonly newIdempotencyKey?: () => string;
}

/**
 * Closed-operation browser API client for OpenAPI public-v1.
 * Route modules cannot supply arbitrary paths, methods, or tenant IDs;
 * only contract-backed typed methods may be called, preventing tenant spoofing
 * and arbitrary URL fetches.
 */
export class ContractClient {
  private readonly baseUrl: URL;
  private readonly session: TenantSession | PlatformSession;
  private readonly fetcher: typeof fetch;
  private readonly newIdempotencyKey: () => string;

  constructor(config: ContractClientConfig) {
    const baseUrl = new URL(config.baseUrl);
    if (
      !["http:", "https:"].includes(baseUrl.protocol) ||
      baseUrl.username !== "" ||
      baseUrl.password !== ""
    ) {
      throw new Error("Invalid API base URL.");
    }
    this.baseUrl = baseUrl;
    this.session = Object.freeze({ ...config.session });
    // Browser fetch validates its Window receiver. Calling an unbound native
    // fetch through a class field fails in Chromium with "Illegal invocation".
    this.fetcher = config.fetcher.bind(globalThis);
    this.newIdempotencyKey = config.newIdempotencyKey ?? (() => globalThis.crypto.randomUUID());
  }

  hasPermission(permission: string): boolean {
    return /^[a-z][a-z0-9._-]{1,126}[a-z0-9]$/.test(permission) &&
      this.session.permissions.includes(permission);
  }

  canMutate(permission: string): boolean {
    return this.hasPermission(permission) &&
      (this.session.credential !== "bff_session" ||
        (this.session.csrfToken !== undefined && /^[\x21-\x7e]{16,512}$/.test(this.session.csrfToken)));
  }
  createIdempotencyKey(): string {
    const key = this.newIdempotencyKey();
    if (!IDEMPOTENCY_KEY_PATTERN.test(key)) {
      throw new ContractApiError(500);
    }
    return key;
  }


  async previewMessage(input: MessageSubmissionRequest, signal?: AbortSignal): Promise<MessagePreviewResponse> {
    validateMessageRequest(input);
    return await this.request(
      "/v1/messages/preview",
      projectMessageRequest(input),
      false,
      isMessagePreview,
      signal,
    );
  }

  async sendMessage(input: MessageSubmissionRequest, signal?: AbortSignal): Promise<MessageAcceptedResponse> {
    validateMessageRequest(input);
    return await this.request(
      "/v1/messages",
      projectMessageRequest(input),
      true,
      isMessageAccepted,
      signal,
    );
  }

  async listMessages(
    input: { readonly limit?: number; readonly cursor?: string; readonly state?: MessageState } = {},
    signal?: AbortSignal,
  ): Promise<MessagePage> {
    if (
      (input.limit !== undefined && (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 200)) ||
      (input.cursor !== undefined && !validCursor(input.cursor)) ||
      (input.state !== undefined && !MESSAGE_STATES.includes(input.state))
    ) {
      throw new ContractApiError(400);
    }
    const query = new URLSearchParams();
    if (input.limit !== undefined) query.set("limit", String(input.limit));
    if (input.cursor !== undefined) query.set("cursor", input.cursor);
    if (input.state !== undefined) query.set("state", input.state);
    return await this.get(`/v1/messages${query.size === 0 ? "" : `?${query.toString()}`}`, isMessagePage, signal);
  }

  async getMessage(messageId: string, signal?: AbortSignal): Promise<MessageProjection> {
    if (!UUID_PATTERN.test(messageId)) throw new ContractApiError(400);
    return await this.get(`/v1/messages/${encodeURIComponent(messageId)}`, isMessageProjection, signal);
  }

  async listMessageEvents(
    messageId: string,
    input: { readonly limit?: number; readonly cursor?: string } = {},
    signal?: AbortSignal,
  ): Promise<MessageEventPage> {
    if (
      !UUID_PATTERN.test(messageId) ||
      (input.limit !== undefined && (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 200)) ||
      (input.cursor !== undefined && !validCursor(input.cursor))
    ) {
      throw new ContractApiError(400);
    }
    const query = new URLSearchParams();
    if (input.limit !== undefined) query.set("limit", String(input.limit));
    if (input.cursor !== undefined) query.set("cursor", input.cursor);
    return await this.get(
      `/v1/messages/${encodeURIComponent(messageId)}/events${query.size === 0 ? "" : `?${query.toString()}`}`,
      isMessageEventPage,
      signal,
    );
  }

  async review(
    kind: "application" | "header" | "domain",
    targetId: string,
    input: AdminReviewRequest,
    signal?: AbortSignal,
  ): Promise<AdminReviewResult> {
    if (!UUID_PATTERN.test(targetId) || !validReview(kind, input)) {
      throw new ContractApiError(400);
    }
    const segment = kind === "application"
      ? "onboarding/applications"
      : kind === "header"
        ? "compliance/headers"
        : "compliance/domains";
    return await this.platformRequest(
      `/v1/admin/${segment}/${encodeURIComponent(targetId)}/reviews`,
      {
        decision: input.decision,
        reason_code: input.reason_code,
        reason_text: input.reason_text,
        policy_version: input.policy_version,
      },
      true,
      isReviewResult,
      signal,
    );
  }

  async listPlatformOps(
    resource: PlatformOpsResource,
    input: CursorPageInput & { readonly tenant_id?: string } = {},
    signal?: AbortSignal,
  ): Promise<PlatformOpsPage> {
    if (!PLATFORM_OPS_RESOURCES.includes(resource)) throw new ContractApiError(400);
    const query = pageQuery(input);
    if (input.tenant_id !== undefined) {
      requireUUID(input.tenant_id);
      query.set("tenant_id", input.tenant_id);
    }
    const page = await this.platformGet(
      withQuery(`/v1/admin/ops/${resource}`, query), isPlatformOpsPage, signal,
    );
    if (page.resource !== resource) throw new ContractApiError(502);
    return page;
  }

  async getPlatformOverview(signal?: AbortSignal): Promise<PlatformOverviewPage> {
    return await this.platformGet(
      withQuery("/v1/admin/ops/overview", pageQuery({ limit: 1 })),
      isPlatformOverviewPage,
      signal,
    );
  }

  async getPlatformTenant(tenantId: string, signal?: AbortSignal): Promise<PlatformOpsItem> {
    requireUUID(tenantId);
    return await this.platformGet(
      `/v1/admin/ops/tenants/${encodeURIComponent(tenantId)}`,
      isPlatformOpsItem,
      signal,
    );
  }

  async listTemplates(input: CursorPageInput = {}, signal?: AbortSignal): Promise<TemplatePage> {
    return await this.get(withQuery("/v1/templates", pageQuery(input)), isTemplatePage, signal);
  }

  async createTemplate(input: TemplateCreateRequest, signal?: AbortSignal): Promise<TemplateProjection> {
    validateTemplateCreate(input);
    return await this.request("/v1/templates", {
      brand_id: input.brand_id,
      name: input.name,
      message_class: input.message_class,
    }, true, isTemplateProjection, signal);
  }

  async getTemplate(templateId: string, signal?: AbortSignal): Promise<TemplateProjection> {
    requireUUID(templateId);
    const template = await this.get(
      `/v1/templates/${encodeURIComponent(templateId)}`,
      isTemplateProjection,
      signal,
    );
    const version = template.version;
    if (
      template.id !== templateId ||
      (template.current_version === 0) !== (version === undefined) ||
      (version !== undefined && (
        version.version !== template.current_version ||
        (version.template_id !== undefined && version.template_id !== templateId) ||
        (version.message_class !== undefined && version.message_class !== template.message_class)
      ))
    ) {
      throw new ContractApiError(502);
    }
    return template;
  }

  async createTemplateVersion(
    templateId: string,
    input: TemplateVersionCreateRequest,
    signal?: AbortSignal,
  ): Promise<TemplateVersion> {
    requireUUID(templateId);
    validateTemplateVersionCreate(input);
    return await this.request(`/v1/templates/${encodeURIComponent(templateId)}/versions`, {
      body: input.body,
      variable_schema: projectJSONObject(input.variable_schema),
      policy_version: input.policy_version,
    }, true, isTemplateVersion, signal);
  }

  async submitTemplateReview(
    templateId: string,
    versionId: string,
    input: TemplateReviewRequest,
    signal?: AbortSignal,
  ): Promise<TemplateReview> {
    requireUUID(templateId);
    requireUUID(versionId);
    validateReviewInput(input);
    return await this.request(
      `/v1/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/submit-review`,
      projectTemplateReview(input), true, isTemplateReview, signal,
    );
  }

  async decideTemplateVersion(
    templateId: string,
    versionId: string,
    input: TemplateDecisionRequest,
    signal?: AbortSignal,
  ): Promise<TemplateReview> {
    requireUUID(templateId);
    requireUUID(versionId);
    validateTemplateDecision(input);
    return await this.request(
      `/v1/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/decision`,
      { decision: input.decision, ...projectTemplateReview(input) }, true, isTemplateReview, signal,
    );
  }

  async listSegments(input: CursorPageInput = {}, signal?: AbortSignal): Promise<SegmentPage> {
    return await this.get(withQuery("/v1/segments", pageQuery(input)), isSegmentPage, signal);
  }

  async createSegment(input: SegmentCreateRequest, signal?: AbortSignal): Promise<SegmentProjection> {
    validateSegmentCreate(input);
    return await this.request("/v1/segments", {
      name: input.name,
      ...(input.description === undefined ? {} : { description: input.description }),
    }, true, isSegmentProjection, signal);
  }

  async getSegment(segmentId: string, signal?: AbortSignal): Promise<SegmentProjection> {
    requireUUID(segmentId);
    return await this.get(`/v1/segments/${encodeURIComponent(segmentId)}`, isSegmentProjection, signal);
  }

  async createSegmentVersion(
    segmentId: string,
    input: SegmentVersionCreateRequest,
    signal?: AbortSignal,
  ): Promise<SegmentVersion> {
    requireUUID(segmentId);
    const rule = projectSegmentRule(input.rule);
    return await this.request(`/v1/segments/${encodeURIComponent(segmentId)}/versions`, { rule }, true, isSegmentVersion, signal);
  }

  async estimateSegment(segmentId: string, signal?: AbortSignal): Promise<SegmentEstimate> {
    requireUUID(segmentId);
    return await this.request(`/v1/segments/${encodeURIComponent(segmentId)}/estimate`, {}, true, isSegmentEstimate, signal);
  }

  async listCampaigns(
    input: CursorPageInput & { readonly state?: CampaignState } = {},
    signal?: AbortSignal,
  ): Promise<CampaignPage> {
    if (input.state !== undefined && !CAMPAIGN_STATES.includes(input.state)) throw new ContractApiError(400);
    const query = pageQuery(input);
    if (input.state !== undefined) query.set("state", input.state);
    return await this.get(withQuery("/v1/campaigns", query), isCampaignPage, signal);
  }

  async createCampaign(input: CampaignCreateRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    validateCampaignCreate(input);
    return await this.request("/v1/campaigns", {
      brand_id: input.brand_id,
      sender_header_id: input.sender_header_id,
      template_version_id: input.template_version_id,
      authorization_session_id: input.authorization_session_id,
      name: input.name,
      requested_rate_tps: input.requested_rate_tps,
    }, true, isCampaignProjection, signal);
  }

  async getCampaign(campaignId: string, signal?: AbortSignal): Promise<CampaignProjection> {
    requireUUID(campaignId);
    return await this.get(`/v1/campaigns/${encodeURIComponent(campaignId)}`, isCampaignProjection, signal);
  }

  async getCampaignSnapshot(campaignId: string, signal?: AbortSignal): Promise<CampaignSnapshot> {
    requireUUID(campaignId);
    return await this.get(`/v1/campaigns/${encodeURIComponent(campaignId)}/snapshot`, isCampaignSnapshot, signal);
  }

  async finalizeCampaignSnapshot(
    campaignId: string,
    input: CampaignSnapshotFinalizeRequest,
    signal?: AbortSignal,
  ): Promise<CampaignSnapshot> {
    requireUUID(campaignId);
    requireUUID(input.segment_version_id);
    if (!safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER)) throw new ContractApiError(400);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/snapshot/finalize`, {
      segment_version_id: input.segment_version_id,
      expected_version: input.expected_version,
    }, true, isCampaignSnapshot, signal);
  }

  async getCampaignSnapshotExpansion(
    campaignId: string,
    signal?: AbortSignal,
  ): Promise<CampaignSnapshotExpansion> {
    requireUUID(campaignId);
    if (!this.hasPermission("campaigns.read")) throw new ContractApiError(403);
    const expansion = await this.get<unknown>(
      `/v1/campaigns/${encodeURIComponent(campaignId)}/snapshot/expansions`,
      (_value: unknown): _value is unknown => true,
      signal,
    );
    if (!isCampaignSnapshotExpansion(expansion) || expansion.campaign_id !== campaignId) {
      throw new ContractApiError(502);
    }
    return expansion;
  }

  async enqueueCampaignSnapshotExpansion(
    campaignId: string,
    input: CampaignSnapshotExpansionRequest,
    options: IdempotentMutationOptions = {},
  ): Promise<CampaignSnapshotExpansion> {
    requireUUID(campaignId);
    requireUUID(input.segment_version_id);
    if (!safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER)) throw new ContractApiError(400);
    if (!this.canMutate("campaigns.manage")) throw new ContractApiError(403);
    const expansion = await this.request<unknown>(
      `/v1/campaigns/${encodeURIComponent(campaignId)}/snapshot/expansions`,
      { segment_version_id: input.segment_version_id, expected_version: input.expected_version },
      true,
      (_value: unknown): _value is unknown => true,
      options.signal,
      options.idempotencyKey,
    );
    if (
      !isCampaignSnapshotExpansion(expansion) || expansion.campaign_id !== campaignId ||
      expansion.segment_version_id !== input.segment_version_id
    ) {
      throw new ContractApiError(502, undefined, "ambiguous");
    }
    return expansion;
  }

  async cancelCampaignSnapshotExpansion(
    campaignId: string,
    expansionId: string,
    input: CampaignSnapshotExpansionCancelRequest,
    options: IdempotentMutationOptions = {},
  ): Promise<CampaignSnapshotExpansion> {
    requireUUID(campaignId);
    requireUUID(expansionId);
    if (!validReasonCode(input.reason_code)) throw new ContractApiError(400);
    if (!this.canMutate("campaigns.manage")) throw new ContractApiError(403);
    const expansion = await this.request<unknown>(
      `/v1/campaigns/${encodeURIComponent(campaignId)}/snapshot/expansions/${encodeURIComponent(expansionId)}/cancel`,
      { reason_code: input.reason_code },
      true,
      (_value: unknown): _value is unknown => true,
      options.signal,
      options.idempotencyKey,
    );
    if (
      !isCampaignSnapshotExpansion(expansion) || expansion.campaign_id !== campaignId ||
      expansion.id !== expansionId
    ) {
      throw new ContractApiError(502, undefined, "ambiguous");
    }
    return expansion;
  }

  async submitCampaignReview(
    campaignId: string,
    input: CampaignReviewSubmitRequest,
    signal?: AbortSignal,
  ): Promise<CampaignProjection> {
    requireUUID(campaignId);
    validateCampaignReview(input);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/submit-review`, {
      expected_version: input.expected_version,
      reason_code: input.reason_code,
      policy_version: input.policy_version,
    }, true, isCampaignProjection, signal);
  }

  async approveCampaign(campaignId: string, input: CampaignDecisionRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    return await this.decideCampaign(campaignId, "approve", input, signal);
  }

  async rejectCampaign(campaignId: string, input: CampaignDecisionRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    return await this.decideCampaign(campaignId, "reject", input, signal);
  }

  async scheduleCampaign(
    campaignId: string,
    input: CampaignScheduleRequest,
    signal?: AbortSignal,
  ): Promise<CampaignProjection> {
    requireUUID(campaignId);
    validateCampaignSchedule(input);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/schedule`, {
      expected_version: input.expected_version,
      scheduled_at: input.scheduled_at,
      send_window_start: input.send_window_start,
      send_window_end: input.send_window_end,
      reason_code: input.reason_code,
    }, true, isCampaignProjection, signal);
  }

  async pauseCampaign(campaignId: string, input: CampaignOperateRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    return await this.operateCampaign(campaignId, "pause", input, signal);
  }

  async resumeCampaign(campaignId: string, input: CampaignOperateRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    return await this.operateCampaign(campaignId, "resume", input, signal);
  }

  async cancelCampaign(campaignId: string, input: CampaignOperateRequest, signal?: AbortSignal): Promise<CampaignProjection> {
    return await this.operateCampaign(campaignId, "cancel", input, signal);
  }

  async testSendCampaign(
    campaignId: string,
    input: CampaignTestSendRequest,
    signal?: AbortSignal,
  ): Promise<CampaignTestSendResponse> {
    requireUUID(campaignId);
    validateRecipient(input.recipient);
    validatePolicyVersion(input.policy_version);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/test-send`, {
      recipient: input.recipient,
      policy_version: input.policy_version,
    }, true, isCampaignTestSendResponse, signal);
  }

  async lookupConsent(input: ConsentLookupRequest, signal?: AbortSignal): Promise<ConsentProjection> {
    validateConsentLookup(input);
    return await this.request("/v1/consents/lookup", {
      brand_id: input.brand_id,
      recipient: input.recipient,
    }, false, isConsentProjection, signal);
  }

  async applyConsentRET(input: ConsentRETRequest, signal?: AbortSignal): Promise<ConsentRETResult> {
    validateConsentLookup(input);
    if (input.status !== "RET" || !validDateTime(input.occurred_at)) throw new ContractApiError(400);
    return await this.request("/v1/consents", {
      brand_id: input.brand_id,
      recipient: input.recipient,
      status: "RET",
      occurred_at: input.occurred_at,
    }, true, isConsentRETResult, signal);
  }

  async listSuppressions(
    input: CursorPageInput = {},
    signal?: AbortSignal,
  ): Promise<SuppressionPage> {
    if (!this.hasPermission("contacts.suppression.manage")) throw new ContractApiError(403);
    const query = suppressionPageQuery(input);
    let payload: unknown;
    try {
      payload = await this.get<unknown>(
        withQuery("/v1/suppressions", query), (_value: unknown): _value is unknown => true,
        signal, 200,
      );
    } catch (error: unknown) {
      if (error instanceof ContractApiError) {
        if (error.status >= 200 && error.status < 300) {
          throw new ContractApiError(502);
        }
        throw error;
      }
      throw new ContractApiError(502);
    }
    if (!isSuppressionPage(payload)) throw new ContractApiError(502);
    return payload;
  }

  async createSuppression(
    input: SuppressionCreateRequest,
    options: IdempotentMutationOptions = {},
  ): Promise<Suppression> {
    validateSuppressionCreate(input);
    if (!this.canMutate("contacts.suppression.manage")) throw new ContractApiError(403);
    const suppression = await this.request<unknown>(
      "/v1/suppressions",
      {
        msisdn: input.msisdn,
        reason_code: input.reason_code,
        source: input.source,
        evidence_object_id: input.evidence_object_id,
        ...(input.expires_at === undefined ? {} : { expires_at: input.expires_at }),
      },
      true,
      (_value: unknown): _value is unknown => true,
      options.signal,
      options.idempotencyKey,
      201,
    );
    const expiresMatches = input.expires_at === undefined
      ? isRecord(suppression) && suppression.expires_at === undefined
      : isRecord(suppression) && typeof suppression.expires_at === "string" &&
        Date.parse(suppression.expires_at) === Date.parse(input.expires_at);
    if (
      !isSuppression(suppression) ||
      suppression.reason_code !== input.reason_code ||
      suppression.source !== input.source ||
      suppression.status !== "active" ||
      !expiresMatches
    ) {
      throw new ContractApiError(502, undefined, "ambiguous");
    }
    return suppression;
  }

  async liftSuppression(
    suppressionId: string,
    input: SuppressionLiftRequest,
    options: IdempotentMutationOptions = {},
  ): Promise<Suppression> {
    requireUUID(suppressionId);
    if (!validReasonCode(input.reason_code)) throw new ContractApiError(400);
    if (!this.canMutate("contacts.suppression.manage")) throw new ContractApiError(403);
    const suppression = await this.request<unknown>(
      `/v1/suppressions/${encodeURIComponent(suppressionId)}/lift`,
      { reason_code: input.reason_code },
      true,
      (_value: unknown): _value is unknown => true,
      options.signal,
      options.idempotencyKey,
      200,
    );
    if (
      !isSuppression(suppression) ||
      suppression.id !== suppressionId ||
      suppression.status !== "lifted" ||
      suppression.lift_reason_code !== input.reason_code
    ) {
      throw new ContractApiError(502, undefined, "ambiguous");
    }
    return suppression;
  }

  async getWallets(signal?: AbortSignal): Promise<readonly WalletBalance[]> {
    return await this.get("/v1/wallet", isWalletBalanceList, signal);
  }

  async listLedgerTransactions(
    input: CursorPageInput & {
      readonly event_type?: LedgerEventType;
      readonly from?: string;
      readonly until?: string;
    } = {},
    signal?: AbortSignal,
  ): Promise<LedgerPage> {
    const query = pageQuery(input);
    if (input.event_type !== undefined) {
      if (!LEDGER_EVENT_TYPES.includes(input.event_type)) throw new ContractApiError(400);
      query.set("event_type", input.event_type);
    }
    validateOptionalDateRange(input.from, input.until);
    if (input.from !== undefined && input.until !== undefined) {
      query.set("from", input.from);
      query.set("until", input.until);
    }
    return await this.get(withQuery("/v1/ledger", query), isLedgerPage, signal);
  }

  async getCurrentPricing(signal?: AbortSignal): Promise<readonly PriceList[]> {
    return await this.get("/v1/pricing", isPriceListList, signal);
  }

  async getCurrentTaxRules(signal?: AbortSignal): Promise<readonly TaxRule[]> {
    return await this.get("/v1/tax-rules", isTaxRuleList, signal);
  }

  async listApprovedPackages(signal?: AbortSignal): Promise<readonly BillingPackage[]> {
    return await this.get("/v1/packages", isBillingPackageList, signal);
  }

  async listPayments(
    input: CursorPageInput & { readonly status?: PaymentStatus } = {},
    signal?: AbortSignal,
  ): Promise<PaymentPage> {
    return await this.get(withQuery("/v1/payments", financePageQuery(input, PAYMENT_STATUSES)), isPaymentPage, signal);
  }

  async startPayment(input: PaymentStartRequest, signal?: AbortSignal): Promise<PaymentStartResponse> {
    validatePaymentStart(input);
    return await this.request("/v1/payments", {
      amount_minor: input.amount_minor,
      currency: input.currency,
      payment_method_token: input.payment_method_token,
      return_target_token: input.return_target_token,
      order_reference: input.order_reference,
      reason_code: input.reason_code,
    }, true, isPaymentStartResponse, signal);
  }

  async getPayment(paymentId: string, signal?: AbortSignal): Promise<Payment> {
    requireUUID(paymentId);
    return await this.get(`/v1/payments/${encodeURIComponent(paymentId)}`, isPayment, signal);
  }

  async listInvoices(
    input: CursorPageInput & { readonly status?: InvoiceStatus } = {},
    signal?: AbortSignal,
  ): Promise<InvoicePage> {
    return await this.get(withQuery("/v1/invoices", financePageQuery(input, INVOICE_STATUSES)), isInvoicePage, signal);
  }

  async getInvoice(invoiceId: string, signal?: AbortSignal): Promise<Invoice> {
    requireUUID(invoiceId);
    return await this.get(`/v1/invoices/${encodeURIComponent(invoiceId)}`, isInvoice, signal);
  }

  async getFinancialReport(
    reportCode: FinancialReportCode,
    input: { readonly from: string; readonly until: string },
    signal?: AbortSignal,
  ): Promise<FinancialReport> {
    if (!FINANCIAL_REPORT_CODES.includes(reportCode)) throw new ContractApiError(400);
    validateDateRange(input.from, input.until);
    const query = new URLSearchParams({ from: input.from, until: input.until });
    const report = await this.get(`/v1/reports/${reportCode}?${query.toString()}`, isFinancialReport, signal);
    if (
      report.report_code !== reportCode ||
      Date.parse(report.from) !== Date.parse(input.from) ||
      Date.parse(report.until) !== Date.parse(input.until)
    ) throw new ContractApiError(502);
    return report;
  }

  async listReportExports(
    input: CursorPageInput & { readonly status?: ExportStatus; readonly report_code?: FinancialReportCode } = {},
    signal?: AbortSignal,
  ): Promise<ExportPage> {
    const query = financePageQuery(input, EXPORT_STATUSES);
    if (input.report_code !== undefined) {
      if (!FINANCIAL_REPORT_CODES.includes(input.report_code)) throw new ContractApiError(400);
      query.set("report_code", input.report_code);
    }
    const page = await this.get(withQuery("/v1/exports", query), isExportPage, signal);
    if (
      (input.report_code !== undefined && page.items.some((item) => item.report_code !== input.report_code)) ||
      (input.status !== undefined && page.items.some((item) => item.status !== input.status))
    ) throw new ContractApiError(502);
    return page;
  }

  async enqueueReportExport(input: ExportCreateRequest, signal?: AbortSignal): Promise<ExportJob> {
    const filters = validateExportCreate(input);
    const job = await this.request("/v1/exports", {
      report_code: input.report_code,
      format: input.format,
      filters,
      reason_code: input.reason_code,
    }, true, isExportJob, signal);
    if (job.report_code !== input.report_code || job.format !== input.format) {
      throw new ContractApiError(502);
    }
    return job;
  }

  async getReportExport(exportId: string, signal?: AbortSignal): Promise<ExportJob> {
    requireUUID(exportId);
    const job = await this.get(`/v1/exports/${encodeURIComponent(exportId)}`, isExportJob, signal);
    if (job.id !== exportId) throw new ContractApiError(502);
    return job;
  }

  async adminGetCurrentPricing(signal?: AbortSignal): Promise<readonly PriceList[]> {
    return await this.get("/v1/admin/pricing", isPriceListList, signal);
  }

  async createApprovedPriceList(input: PriceListCreateRequest, signal?: AbortSignal): Promise<PriceList> {
    const rules = validatePriceListCreate(input);
    return await this.request("/v1/admin/pricing", {
      name: input.name,
      currency: input.currency,
      effective_from: input.effective_from,
      ...(input.effective_until === undefined ? {} : { effective_until: input.effective_until }),
      approver_id: input.approver_id,
      approval_evidence_sha256: input.approval_evidence_sha256,
      rules,
      reason_code: input.reason_code,
    }, true, isPriceList, signal);
  }

  async adminGetCurrentTaxRules(signal?: AbortSignal): Promise<readonly TaxRule[]> {
    return await this.get("/v1/admin/tax-rules", isTaxRuleList, signal);
  }

  async createApprovedTaxRules(input: TaxRuleSetCreateRequest, signal?: AbortSignal): Promise<TaxRuleSet> {
    validateTaxRuleSetCreate(input);
    return await this.request("/v1/admin/tax-rules", {
      rules: input.rules.map((rule) => ({
        tax_type: rule.tax_type,
        rate_basis_points: rule.rate_basis_points,
        calculation_order: rule.calculation_order,
        compound_on_previous: rule.compound_on_previous,
      })),
      effective_from: input.effective_from,
      ...(input.effective_until === undefined ? {} : { effective_until: input.effective_until }),
      external_decision_reference: input.external_decision_reference,
      approver_id: input.approver_id,
      approval_evidence_sha256: input.approval_evidence_sha256,
      reason_code: input.reason_code,
    }, true, isTaxRuleSet, signal);
  }

  async adminListPayments(
    input: CursorPageInput & { readonly status?: PaymentStatus } = {},
    signal?: AbortSignal,
  ): Promise<PaymentPage> {
    return await this.get(withQuery("/v1/admin/payments", financePageQuery(input, PAYMENT_STATUSES)), isPaymentPage, signal);
  }

  async adminListInvoices(
    input: CursorPageInput & { readonly status?: InvoiceStatus } = {},
    signal?: AbortSignal,
  ): Promise<InvoicePage> {
    return await this.get(withQuery("/v1/admin/invoices", financePageQuery(input, INVOICE_STATUSES)), isInvoicePage, signal);
  }

  async listSettlements(
    input: CursorPageInput & { readonly status?: SettlementStatus } = {},
    signal?: AbortSignal,
  ): Promise<SettlementPage> {
    return await this.get(
      withQuery("/v1/admin/settlements", financePageQuery(input, SETTLEMENT_STATUSES)),
      isSettlementPage,
      signal,
    );
  }

  async getSettlement(settlementId: string, signal?: AbortSignal): Promise<Settlement> {
    requireUUID(settlementId);
    return await this.get(`/v1/admin/settlements/${encodeURIComponent(settlementId)}`, isSettlement, signal);
  }

  async openSettlement(input: SettlementOpenRequest, signal?: AbortSignal): Promise<Settlement> {
    validateSettlementOpen(input);
    return await this.request("/v1/admin/settlements", {
      source_object_id: input.source_object_id,
      provider_code: input.provider_code,
      period_start: input.period_start,
      period_end: input.period_end,
      currency: input.currency,
      source_content_sha256: input.source_content_sha256,
      reason_code: input.reason_code,
    }, true, isSettlement, signal);
  }

  async decideSettlementDifference(
    settlementId: string,
    differenceId: string,
    input: SettlementDecisionRequest,
    signal?: AbortSignal,
  ): Promise<SettlementDifference> {
    requireUUID(settlementId);
    requireUUID(differenceId);
    validateSettlementDecision(input);
    return await this.request(
      `/v1/admin/settlements/${encodeURIComponent(settlementId)}/differences/${encodeURIComponent(differenceId)}/decision`,
      {
        decision: input.decision,
        resolution_reference: input.resolution_reference,
        resolution_reason: input.resolution_reason,
      },
      true,
      isSettlementDifference,
      signal,
    );
  }

  async listDeveloperAPIKeys(signal?: AbortSignal): Promise<DeveloperAPIKeyPage> {
    return await this.get("/v1/developer/api-keys", isDeveloperAPIKeyPage, signal);
  }

  async getDeveloperCatalog(signal?: AbortSignal): Promise<DeveloperCatalog> {
    return await this.get("/v1/developer/catalog", isDeveloperCatalog, signal);
  }

  async createDeveloperAPIKey(
    input: DeveloperAPIKeyCreateRequest,
    signal?: AbortSignal,
  ): Promise<DeveloperAPIKeyCreated> {
    validateDeveloperAPIKeyCreate(input);
    return await this.request("/v1/developer/api-keys", {
      service_account_id: input.service_account_id,
      scopes: [...input.scopes],
      ip_allowlist: [...input.ip_allowlist],
      expires_at: input.expires_at,
    }, true, isDeveloperAPIKeyCreated, signal);
  }

  async revokeDeveloperAPIKey(apiKeyId: string, signal?: AbortSignal): Promise<void> {
    requireUUID(apiKeyId);
    await this.requestNoContent(
      `/v1/developer/api-keys/${encodeURIComponent(apiKeyId)}/revoke`,
      { confirmation: "ANAHTARI İPTAL ET" }, signal,
    );
  }

  async listDeveloperWebhooks(signal?: AbortSignal): Promise<DeveloperWebhookPage> {
    return await this.get("/v1/developer/webhooks", isDeveloperWebhookPage, signal);
  }

  async disableDeveloperWebhook(webhookId: string, signal?: AbortSignal): Promise<void> {
    requireUUID(webhookId);
    await this.requestNoContent(
      `/v1/developer/webhooks/${encodeURIComponent(webhookId)}/disable`,
      { reason_code: "operator_request" }, signal,
    );
  }

  async listDeveloperSMPP(signal?: AbortSignal): Promise<DeveloperSMPPPage> {
    return await this.get("/v1/developer/smpp", isDeveloperSMPPPage, signal);
  }

  async createDeveloperSMPP(
    input: DeveloperSMPPCreateRequest,
    signal?: AbortSignal,
  ): Promise<DeveloperSMPPCreated> {
    validateDeveloperSMPPCreate(input);
    return await this.request("/v1/developer/smpp", {
      service_account_id: input.service_account_id,
      system_id: input.system_id,
      brand_id: input.brand_id,
      ip_allowlist: [...input.ip_allowlist],
      allowed_classes: [...input.allowed_classes],
      max_tps: input.max_tps,
      max_binds: input.max_binds,
      window_size: input.window_size,
      expires_at: input.expires_at,
      sender_header_ids: [...input.sender_header_ids],
    }, true, isDeveloperSMPPCreated, signal);
  }

  async rotateDeveloperSMPP(smppSystemId: string, signal?: AbortSignal): Promise<DeveloperSMPPCreated> {
    requireUUID(smppSystemId);
    return await this.request(
      `/v1/developer/smpp/${encodeURIComponent(smppSystemId)}/rotate-password`,
      { confirmation: "SMPP ROTASYONU" }, true, isDeveloperSMPPCreated, signal,
    );
  }

  async sendOTP(input: OTPSendRequest, signal?: AbortSignal): Promise<OTPSendResponse> {
    validateOTPSend(input);
    return await this.request("/v1/otp/send", {
      template_id: input.template_id, header_id: input.header_id,
      recipient: input.recipient, purpose: input.purpose, device_id: input.device_id,
    }, true, isOTPSendResponse, signal);
  }

  async verifyOTP(input: OTPVerifyRequest, signal?: AbortSignal): Promise<OTPVerification> {
    validateOTPVerify(input);
    return await this.request("/v1/otp/verify", {
      challenge_id: input.challenge_id, purpose: input.purpose,
      code: input.code, device_id: input.device_id,
    }, false, isOTPVerification, signal);
  }

  async getOTPConfig(signal?: AbortSignal): Promise<OTPConfig> {
    return await this.get("/v1/otp/config", isOTPConfig, signal);
  }

  async updateOTPConfig(input: OTPConfigUpdate, signal?: AbortSignal): Promise<OTPConfig> {
    validateOTPConfigUpdate(input);
    return await this.patch("/v1/otp/config", {
      expected_version: input.expected_version, code_length: input.code_length,
      ttl_seconds: input.ttl_seconds, max_attempts: input.max_attempts,
      per_recipient_minute: input.per_recipient_minute,
      per_recipient_hour: input.per_recipient_hour,
      per_recipient_day: input.per_recipient_day,
      server_classification_required: true,
    }, isOTPConfig, signal);
  }

  async getOTPMetrics(signal?: AbortSignal): Promise<OTPMetrics> {
    return await this.get("/v1/otp/metrics", isOTPMetrics, signal);
  }

  async listInbound(input: CursorPageInput = {}, signal?: AbortSignal): Promise<InboundPage> {
    return await this.get(withQuery("/v1/inbound", pageQuery(input)), isInboundPage, signal);
  }

  async listAuditEvidence(input: CursorPageInput = {}, signal?: AbortSignal): Promise<AuditEvidencePage> {
    return await this.get(withQuery("/v1/audit/evidence", pageQuery(input)), isAuditEvidencePage, signal);
  }

  async listESignSessions(input: CursorPageInput = {}, signal?: AbortSignal): Promise<ESignSessionPage> {
    return await this.get(withQuery("/v1/sessions/esign", pageQuery(input)), isESignSessionPage, signal);
  }

  async getCompanySettings(signal?: AbortSignal): Promise<CompanySettings> {
    return await this.get("/v1/settings/company", isCompanySettings, signal);
  }

  async updateCompanySettings(input: CompanySettingsUpdate, signal?: AbortSignal): Promise<CompanySettings> {
    validateCompanySettingsUpdate(input);
    return await this.patch("/v1/settings/company", {
      expected_updated_at: input.expected_updated_at, timezone: input.timezone,
      quiet_start: input.quiet_start, quiet_end: input.quiet_end,
      default_transliteration: input.default_transliteration, locale: input.locale,
    }, isCompanySettings, signal);
  }

  async listTeamSettings(input: CursorPageInput = {}, signal?: AbortSignal): Promise<TeamPage> {
    return await this.get(withQuery("/v1/settings/team", pageQuery(input)), isTeamPage, signal);
  }

  async getSecuritySettings(signal?: AbortSignal): Promise<SecuritySettings> {
    return await this.get("/v1/settings/security", isSecuritySettings, signal);
  }

  async listIntegrationSettings(signal?: AbortSignal): Promise<IntegrationSettings> {
    return await this.get("/v1/settings/integrations", isIntegrationSettings, signal);
  }

  private async decideCampaign(
    campaignId: string,
    decision: "approve" | "reject",
    input: CampaignDecisionRequest,
    signal?: AbortSignal,
  ): Promise<CampaignProjection> {
    requireUUID(campaignId);
    validateCampaignDecision(input);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/${decision}`, {
      expected_version: input.expected_version,
      reason_code: input.reason_code,
      reason_text: input.reason_text,
    }, true, isCampaignProjection, signal);
  }

  private async operateCampaign(
    campaignId: string,
    operation: "pause" | "resume" | "cancel",
    input: CampaignOperateRequest,
    signal?: AbortSignal,
  ): Promise<CampaignProjection> {
    requireUUID(campaignId);
    validateCampaignOperate(input);
    return await this.request(`/v1/campaigns/${encodeURIComponent(campaignId)}/${operation}`, {
      expected_version: input.expected_version,
      reason_code: input.reason_code,
    }, true, isCampaignProjection, signal);
  }

  private async platformRequest<T>(
    path: string,
    body: unknown,
    idempotentMutation: boolean,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
  ): Promise<T> {
    const headers = new Headers({
      Accept: "application/json",
      "Content-Type": "application/json",
    });
    if (idempotentMutation) {
      const key = this.newIdempotencyKey();
      if (!/^[A-Za-z0-9._:-]{16,128}$/.test(key)) throw new ContractApiError(500);
      headers.set("Idempotency-Key", key);
    }
    if (this.session.credential === "bff_session") {
      if (this.session.csrfToken === undefined ||
        !/^[\x21-\x7e]{16,512}$/.test(this.session.csrfToken)) {
        throw new ContractApiError(403);
      }
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        cache: "no-store",
        credentials: "include",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    const payload = await boundedJSON(response);
    if (!response.ok) {
      throw new ContractApiError(response.status, isErrorEnvelope(payload) ? payload : undefined);
    }
    if (!validate(payload)) throw new ContractApiError(response.status);
    return payload;
  }

  private async platformGet<T>(
    path: string,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
  ): Promise<T> {
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-store",
        credentials: "include",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    const payload = await boundedJSON(response);
    if (!response.ok) {
      throw new ContractApiError(response.status, isErrorEnvelope(payload) ? payload : undefined);
    }
    if (!validate(payload)) throw new ContractApiError(response.status);
    return payload;
  }

  private async request<T>(
    path: string,
    body: unknown,
    idempotentMutation: boolean,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
    idempotencyKey?: string,
    expectedSuccessStatus?: number,
  ): Promise<T> {
    const tenantId = "tenantId" in this.session
      ? this.session.tenantId
      : this.session.selectedTenantId;
    if (tenantId === undefined || !UUID_PATTERN.test(tenantId)) {
      throw new ContractApiError(403);
    }
    const headers = new Headers({
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Tenant-ID": tenantId,
    });
    if (idempotentMutation) {
      const key = idempotencyKey ?? this.createIdempotencyKey();
      if (!IDEMPOTENCY_KEY_PATTERN.test(key)) throw new ContractApiError(500);
      headers.set("Idempotency-Key", key);
    }
    if (this.session.credential === "bff_session") {
      if (
        this.session.csrfToken === undefined ||
        !/^[\x21-\x7e]{16,512}$/.test(this.session.csrfToken)
      ) {
        throw new ContractApiError(403);
      }
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }

    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        cache: "no-store",
        credentials: "include",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    let payload: unknown;
    try {
      payload = await boundedJSON(response);
    } catch {
      const ambiguous = response.ok || response.status >= 500;
      throw new ContractApiError(
        response.ok ? 502 : response.status, undefined, ambiguous ? "ambiguous" : "definitive",
      );
    }
    if (!response.ok) {
      const envelope = isErrorEnvelope(payload) ? payload : undefined;
      throw new ContractApiError(
        response.status, envelope,
        isAmbiguousMutationHTTPError(response.status, envelope) ? "ambiguous" : "definitive",
      );
    }
    if (expectedSuccessStatus !== undefined && response.status !== expectedSuccessStatus) {
      throw new ContractApiError(502, undefined, "ambiguous");
    }
    if (!validate(payload)) throw new ContractApiError(502, undefined, "ambiguous");
    return payload;
  }

  private async requestNoContent(path: string, body: unknown, signal?: AbortSignal): Promise<void> {
    const tenantId = "tenantId" in this.session ? this.session.tenantId : this.session.selectedTenantId;
    if (tenantId === undefined || !UUID_PATTERN.test(tenantId)) throw new ContractApiError(403);
    const key = this.newIdempotencyKey();
    if (!/^[A-Za-z0-9._:-]{16,128}$/.test(key)) throw new ContractApiError(500);
    const headers = new Headers({
      Accept: "application/json", "Content-Type": "application/json",
      "X-Tenant-ID": tenantId, "Idempotency-Key": key,
    });
    if (this.session.credential === "bff_session") {
      if (this.session.csrfToken === undefined || !/^[\x21-\x7e]{16,512}$/.test(this.session.csrfToken)) {
        throw new ContractApiError(403);
      }
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "POST", headers, body: JSON.stringify(body), cache: "no-store",
        credentials: "include", redirect: "error", ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    if (!response.ok) {
      const payload = await boundedJSON(response);
      throw new ContractApiError(response.status, isErrorEnvelope(payload) ? payload : undefined);
    }
    if (response.status !== 204) throw new ContractApiError(response.status);
  }

  private async patch<T>(
    path: string,
    body: unknown,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
  ): Promise<T> {
    const tenantId = "tenantId" in this.session ? this.session.tenantId : this.session.selectedTenantId;
    if (tenantId === undefined || !UUID_PATTERN.test(tenantId)) throw new ContractApiError(403);
    const key = this.newIdempotencyKey();
    if (!/^[A-Za-z0-9._:-]{16,128}$/.test(key)) throw new ContractApiError(500);
    const headers = new Headers({
      Accept: "application/json", "Content-Type": "application/json",
      "X-Tenant-ID": tenantId, "Idempotency-Key": key,
    });
    if (this.session.credential === "bff_session") {
      if (this.session.csrfToken === undefined || !/^[\x21-\x7e]{16,512}$/.test(this.session.csrfToken)) {
        throw new ContractApiError(403);
      }
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "PATCH", headers, body: JSON.stringify(body), cache: "no-store",
        credentials: "include", redirect: "error", ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    const payload = await boundedJSON(response);
    if (!response.ok) {
      throw new ContractApiError(response.status, isErrorEnvelope(payload) ? payload : undefined);
    }
    if (!validate(payload)) throw new ContractApiError(response.status);
    return payload;
  }

  private async get<T>(
    path: string,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
    expectedSuccessStatus?: number,
  ): Promise<T> {
    const tenantId = "tenantId" in this.session
      ? this.session.tenantId
      : this.session.selectedTenantId;
    if (tenantId === undefined || !UUID_PATTERN.test(tenantId)) {
      throw new ContractApiError(403);
    }
    const headers = new Headers({ Accept: "application/json", "X-Tenant-ID": tenantId });
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "GET",
        headers,
        cache: "no-store",
        credentials: "include",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ContractApiError(0);
    }
    const payload = await boundedJSON(response);
    if (!response.ok) {
      throw new ContractApiError(response.status, isErrorEnvelope(payload) ? payload : undefined);
    }
    if (expectedSuccessStatus !== undefined && response.status !== expectedSuccessStatus) {
      throw new ContractApiError(502);
    }
    if (!validate(payload)) throw new ContractApiError(response.status);
    return payload;
  }
}

function requireUUID(value: string): void {
  if (!UUID_PATTERN.test(value)) throw new ContractApiError(400);
}

function pageQuery(input: CursorPageInput): URLSearchParams {
  if (
    (input.limit !== undefined && (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 200)) ||
    (input.cursor !== undefined && !validCursor(input.cursor))
  ) {
    throw new ContractApiError(400);
  }
  const query = new URLSearchParams();
  if (input.limit !== undefined) query.set("limit", String(input.limit));
  if (input.cursor !== undefined) query.set("cursor", input.cursor);
  return query;
}

function suppressionPageQuery(input: CursorPageInput): URLSearchParams {
  if (
    (input.limit !== undefined && (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 200)) ||
    (input.cursor !== undefined && !validSuppressionCursor(input.cursor))
  ) {
    throw new ContractApiError(400);
  }
  const query = new URLSearchParams();
  if (input.limit !== undefined) query.set("limit", String(input.limit));
  if (input.cursor !== undefined) query.set("cursor", input.cursor);
  return query;
}

function withQuery(path: string, query: URLSearchParams): string {
  return query.size === 0 ? path : `${path}?${query.toString()}`;
}

function financePageQuery<T extends string>(
  input: CursorPageInput & { readonly status?: T },
  allowedStatuses: readonly T[],
): URLSearchParams {
  const query = pageQuery(input);
  if (input.status !== undefined) {
    if (!allowedStatuses.includes(input.status)) throw new ContractApiError(400);
    query.set("status", input.status);
  }
  return query;
}

function validateOptionalDateRange(from: string | undefined, until: string | undefined): void {
  if ((from === undefined) !== (until === undefined)) throw new ContractApiError(400);
  if (from !== undefined && until !== undefined) validateDateRange(from, until);
}

function validateDateRange(from: string, until: string): void {
  if (!validRFC3339(from) || !validRFC3339(until)) throw new ContractApiError(400);
  const duration = Date.parse(until) - Date.parse(from);
  if (duration <= 0 || duration > 366 * 24 * 60 * 60 * 1_000) throw new ContractApiError(400);
}

function validatePaymentStart(input: PaymentStartRequest): void {
  if (
    !safePositiveInteger(input.amount_minor, 9_000_000_000_000_000) ||
    !validCurrency(input.currency) ||
    !safeOpaqueInput(input.payment_method_token, 16, 2_048) ||
    !safeOpaqueInput(input.return_target_token, 16, 1_024) ||
    !safeVisibleInput(input.order_reference, 1, 200) ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);
}

function validateExportCreate(input: ExportCreateRequest): Readonly<Record<string, unknown>> {
  if (
    !FINANCIAL_REPORT_CODES.includes(input.report_code) ||
    !EXPORT_FORMATS.includes(input.format) ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);
  return projectBoundedJSONObject(input.filters, 64, 16 * 1_024);
}

function validatePriceListCreate(input: PriceListCreateRequest): readonly PriceRuleCreateRequest[] {
  if (
    !safeVisibleInput(input.name, 1, 200) ||
    !validCurrency(input.currency) ||
    !validRFC3339(input.effective_from) ||
    (input.effective_until !== undefined && input.effective_until !== null &&
      (!validRFC3339(input.effective_until) || Date.parse(input.effective_until) <= Date.parse(input.effective_from))) ||
    !UUID_PATTERN.test(input.approver_id) ||
    !validEvidenceHash(input.approval_evidence_sha256) ||
    !Array.isArray(input.rules) || input.rules.length < 1 || input.rules.length > 100 ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);

  return input.rules.map((rule) => {
    if (
      !validOperatorCode(rule.operator_code) || !isMessageClass(rule.message_class) ||
      !safePositiveInteger(rule.min_segments, 999_999_999) ||
      (rule.max_segments !== undefined && rule.max_segments !== null &&
        (!safePositiveInteger(rule.max_segments, 999_999_999) || rule.max_segments < rule.min_segments)) ||
      !safePositiveInteger(rule.unit_minor, Number.MAX_SAFE_INTEGER)
    ) throw new ContractApiError(400);
    return {
      operator_code: rule.operator_code,
      message_class: rule.message_class,
      min_segments: rule.min_segments,
      ...(rule.max_segments === undefined ? {} : { max_segments: rule.max_segments }),
      unit_minor: rule.unit_minor,
      capability_snapshot: projectBoundedJSONObject(rule.capability_snapshot, 64, 4_096),
    };
  });
}

function validateTaxRuleSetCreate(input: TaxRuleSetCreateRequest): void {
  if (
    !Array.isArray(input.rules) || input.rules.length !== 2 ||
    !validRFC3339(input.effective_from) ||
    (input.effective_until !== undefined && input.effective_until !== null &&
      (!validRFC3339(input.effective_until) || Date.parse(input.effective_until) <= Date.parse(input.effective_from))) ||
    !safeVisibleInput(input.external_decision_reference, 1, 200) ||
    !UUID_PATTERN.test(input.approver_id) ||
    !validEvidenceHash(input.approval_evidence_sha256) ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);
  const types = new Set<string>();
  const orders = new Set<number>();
  for (const rule of input.rules) {
    if (
      !(rule.tax_type === "VAT" || rule.tax_type === "OIV") ||
      !safeCount(rule.rate_basis_points, 10_000) ||
      !safePositiveInteger(rule.calculation_order, 2) ||
      typeof rule.compound_on_previous !== "boolean" ||
      types.has(rule.tax_type) || orders.has(rule.calculation_order)
    ) throw new ContractApiError(400);
    types.add(rule.tax_type);
    orders.add(rule.calculation_order);
  }
}

function validateSettlementOpen(input: SettlementOpenRequest): void {
  if (
    !UUID_PATTERN.test(input.source_object_id) ||
    !/^[a-z][a-z0-9_-]{1,31}$/.test(input.provider_code) ||
    !validCurrency(input.currency) ||
    !validEvidenceHash(input.source_content_sha256) ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);
  validateDateRange(input.period_start, input.period_end);
}

function validateSettlementDecision(input: SettlementDecisionRequest): void {
  if (
    !(input.decision === "accepted" || input.decision === "disputed") ||
    !safeVisibleInput(input.resolution_reference, 1, 200) ||
    !safeVisibleInput(input.resolution_reason, 3, 200)
  ) throw new ContractApiError(400);
}

function validateDeveloperAPIKeyCreate(input: DeveloperAPIKeyCreateRequest): void {
  if (
    !UUID_PATTERN.test(input.service_account_id) ||
    input.scopes.length < 1 || input.scopes.length > 2 ||
    new Set(input.scopes).size !== input.scopes.length ||
    !input.scopes.every((scope) => scope === "tenant.read" || scope === "message.read") ||
    !validDeveloperCIDRs(input.ip_allowlist, 64) || !validRFC3339(input.expires_at)
  ) throw new ContractApiError(400);
}

function validateDeveloperSMPPCreate(input: DeveloperSMPPCreateRequest): void {
  if (
    !UUID_PATTERN.test(input.service_account_id) || !UUID_PATTERN.test(input.brand_id) ||
    !/^[a-z0-9][a-z0-9._-]{2,15}$/.test(input.system_id) ||
    !validDeveloperCIDRs(input.ip_allowlist, 32) ||
    input.allowed_classes.length < 1 || input.allowed_classes.length > 3 ||
    new Set(input.allowed_classes).size !== input.allowed_classes.length ||
    !input.allowed_classes.every((value) => ["commercial", "transactional", "otp"].includes(value)) ||
    !safePositiveInteger(input.max_tps, 100_000) || !safePositiveInteger(input.max_binds, 100) ||
    input.max_tps < input.max_binds || !safePositiveInteger(input.window_size, 1_000) ||
    !validRFC3339(input.expires_at) || input.sender_header_ids.length < 1 ||
    input.sender_header_ids.length > 32 || new Set(input.sender_header_ids).size !== input.sender_header_ids.length ||
    !input.sender_header_ids.every((id) => UUID_PATTERN.test(id))
  ) throw new ContractApiError(400);
}

const OTP_PURPOSES = ["login", "transaction", "password_reset", "phone_verification"] as const;

function validateOTPSend(input: OTPSendRequest): void {
  if (!UUID_PATTERN.test(input.template_id) || !UUID_PATTERN.test(input.header_id) ||
    !/^\+[1-9][0-9]{7,14}$/.test(input.recipient) || !OTP_PURPOSES.includes(input.purpose) ||
    !/^[!-~]{8,128}$/.test(input.device_id)) throw new ContractApiError(400);
}

function validateOTPVerify(input: OTPVerifyRequest): void {
  if (!UUID_PATTERN.test(input.challenge_id) || !OTP_PURPOSES.includes(input.purpose) ||
    !/^(?:[0-9]{6}|[0-9]{8})$/.test(input.code) || !/^[!-~]{8,128}$/.test(input.device_id)) {
    throw new ContractApiError(400);
  }
}

function validateOTPConfigUpdate(input: OTPConfigUpdate): void {
  if (!safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER) ||
    (input.code_length !== 6 && input.code_length !== 8) ||
    !safePositiveInteger(input.ttl_seconds, 900) || input.ttl_seconds < 60 ||
    !safePositiveInteger(input.max_attempts, 10) ||
    !safePositiveInteger(input.per_recipient_minute, 10) ||
    !safePositiveInteger(input.per_recipient_hour, 100) ||
    input.per_recipient_hour < input.per_recipient_minute ||
    !safePositiveInteger(input.per_recipient_day, 500) ||
    input.per_recipient_day < input.per_recipient_hour || input.server_classification_required !== true) {
    throw new ContractApiError(400);
  }
}

function validateCompanySettingsUpdate(input: CompanySettingsUpdate): void {
  if (!validRFC3339(input.expected_updated_at) ||
    !/^(?:UTC|[A-Za-z][A-Za-z0-9._+-]+(?:\/[A-Za-z0-9._+-]+)+)$/.test(input.timezone) ||
    !validClockTime(input.quiet_start) || !validClockTime(input.quiet_end) ||
    input.quiet_start === input.quiet_end || typeof input.default_transliteration !== "boolean" ||
    (input.locale !== "tr-TR" && input.locale !== "en-US")) throw new ContractApiError(400);
}

function validDeveloperCIDRs(values: readonly string[], maximum: number): boolean {
  return values.length >= 1 && values.length <= maximum && new Set(values).size === values.length &&
    values.every((value) => value.length <= 64 && !/[\s\x00-\x1f\x7f]/.test(value) &&
      /^(?:[0-9a-f:.]+)\/(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$/i.test(value) &&
      value !== "0.0.0.0/0" && value !== "::/0");
}

function projectBoundedJSONObject(
  value: Readonly<Record<string, unknown>>,
  maxProperties: number,
  maxBytes: number,
): Readonly<Record<string, unknown>> {
  if (!isRecord(value) || Object.keys(value).length > maxProperties) throw new ContractApiError(400);
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new ContractApiError(400);
  }
  if (serialized === undefined || new TextEncoder().encode(serialized).byteLength > maxBytes) {
    throw new ContractApiError(400);
  }
  const projected: unknown = JSON.parse(serialized);
  if (!isRecord(projected) || Object.keys(projected).length > maxProperties) throw new ContractApiError(400);
  return projected;
}

function safeOpaqueInput(value: unknown, minimum: number, maximum: number): value is string {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum &&
    !/[\x00-\x1f\x7f]/.test(value);
}

function safeVisibleInput(value: unknown, minimum: number, maximum: number): value is string {
  return safeOpaqueInput(value, minimum, maximum) && value.trim().length > 0;
}

function validCurrency(value: unknown): value is string {
  return typeof value === "string" && /^[A-Z]{3}$/.test(value);
}

function validEvidenceHash(value: unknown): value is string {
  return typeof value === "string" && /^(?!0{64}$)[0-9a-f]{64}$/.test(value);
}

function validOperatorCode(value: unknown): value is string {
  return typeof value === "string" && /^(?:\*|[A-Z0-9][A-Z0-9_-]{1,31})$/.test(value);
}

function validRFC3339(value: unknown): value is string {
  return typeof value === "string" && value.length <= 64 &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
    !Number.isNaN(Date.parse(value));
}

function validateTemplateCreate(input: TemplateCreateRequest): void {
  if (
    !UUID_PATTERN.test(input.brand_id) ||
    !safeInputString(input.name, 1, 200, true) ||
    !isMessageClass(input.message_class)
  ) throw new ContractApiError(400);
}

function validateTemplateVersionCreate(input: TemplateVersionCreateRequest): void {
  if (!safeInputString(input.body, 1, 4_096, false)) throw new ContractApiError(400);
  validatePolicyVersion(input.policy_version);
  projectJSONObject(input.variable_schema);
}

function projectJSONObject(value: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
  if (!isRecord(value) || Object.keys(value).length > 128) throw new ContractApiError(400);
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new ContractApiError(400);
  }
  if (
    serialized === undefined ||
    new TextEncoder().encode(serialized).byteLength > 256 * 1024
  ) throw new ContractApiError(400);
  const projected: unknown = JSON.parse(serialized);
  if (!isRecord(projected) || Object.keys(projected).length > 128) throw new ContractApiError(400);
  return projected;
}

function validateReviewInput(input: TemplateReviewRequest): void {
  if (
    !validReasonCode(input.reason_code) ||
    !safeInputString(input.reason_text, 1, 1_000, true)
  ) throw new ContractApiError(400);
  validatePolicyVersion(input.policy_version);
}

function validateTemplateDecision(input: TemplateDecisionRequest): void {
  validateReviewInput(input);
  if (!(["approve", "reject"] as const).includes(input.decision)) throw new ContractApiError(400);
}

function projectTemplateReview(input: TemplateReviewRequest): TemplateReviewRequest {
  return {
    reason_code: input.reason_code,
    reason_text: input.reason_text,
    policy_version: input.policy_version,
  };
}

function validateSegmentCreate(input: SegmentCreateRequest): void {
  if (
    !safeInputString(input.name, 1, 200, true) ||
    (input.description !== undefined && !safeInputString(input.description, 0, 1_000, false))
  ) throw new ContractApiError(400);
}

function projectSegmentRule(input: SegmentRule): SegmentRule {
  let nodeCount = 0;
  const visit = (value: unknown, depth: number): SegmentRule => {
    if (!isRecord(value) || depth > 8 || ++nodeCount > 128 || !isSegmentOperator(value.op)) {
      throw new ContractApiError(400);
    }
    const op = value.op;
    if (op === "and" || op === "or" || op === "not") {
      if (
        !Array.isArray(value.children) ||
        value.children.length < 1 || value.children.length > 128 ||
        (op === "not" && value.children.length !== 1)
      ) throw new ContractApiError(400);
      return { op, children: value.children.map((child) => visit(child, depth + 1)) };
    }
    if (!validSegmentField(value.field)) throw new ContractApiError(400);
    if (op === "exists") return { op, field: value.field };
    if (op === "in") {
      if (
        !Array.isArray(value.values) || value.values.length < 1 || value.values.length > 100 ||
        !value.values.every((item) => safeInputString(item, 1, 256, false)) ||
        new Set(value.values).size !== value.values.length
      ) throw new ContractApiError(400);
      return { op, field: value.field, values: [...value.values] as string[] };
    }
    if (!safeInputString(value.value, 1, 256, false)) throw new ContractApiError(400);
    return { op, field: value.field, value: value.value };
  };
  return visit(input, 1);
}

function validateCampaignCreate(input: CampaignCreateRequest): void {
  if (
    !UUID_PATTERN.test(input.brand_id) ||
    !UUID_PATTERN.test(input.sender_header_id) ||
    !UUID_PATTERN.test(input.template_version_id) ||
    !UUID_PATTERN.test(input.authorization_session_id) ||
    !safeInputString(input.name, 1, 200, true) ||
    !safePositiveInteger(input.requested_rate_tps, 8_000)
  ) throw new ContractApiError(400);
}

function validateCampaignReview(input: CampaignReviewSubmitRequest): void {
  if (!safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER) || !validReasonCode(input.reason_code)) {
    throw new ContractApiError(400);
  }
  validatePolicyVersion(input.policy_version);
}

function validateCampaignDecision(input: CampaignDecisionRequest): void {
  if (
    !safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER) ||
    !validReasonCode(input.reason_code) ||
    !safeInputString(input.reason_text, 1, 1_000, true)
  ) throw new ContractApiError(400);
}

function validateCampaignSchedule(input: CampaignScheduleRequest): void {
  if (
    !safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER) ||
    !validDateTime(input.scheduled_at) ||
    !validClockTime(input.send_window_start) ||
    !validClockTime(input.send_window_end) ||
    !validReasonCode(input.reason_code)
  ) throw new ContractApiError(400);
}

function validateCampaignOperate(input: CampaignOperateRequest): void {
  if (!safePositiveInteger(input.expected_version, Number.MAX_SAFE_INTEGER) || !validReasonCode(input.reason_code)) {
    throw new ContractApiError(400);
  }
}

function validateConsentLookup(input: ConsentLookupRequest): void {
  if (!UUID_PATTERN.test(input.brand_id)) throw new ContractApiError(400);
  validateRecipient(input.recipient);
}

function validateSuppressionCreate(input: SuppressionCreateRequest): void {
  if (
    !safeInputString(input.msisdn, 10, 32, true) ||
    !validReasonCode(input.reason_code) ||
    !SUPPRESSION_SOURCES.includes(input.source) ||
    !UUID_PATTERN.test(input.evidence_object_id) ||
    (input.expires_at !== undefined &&
      (!validRFC3339(input.expires_at) || Date.parse(input.expires_at) <= Date.now()))
  ) throw new ContractApiError(400);
}

function validateRecipient(value: string): void {
  if (!safeInputString(value, 10, 64, true) || !/^[+0-9 ().-]+$/.test(value)) {
    throw new ContractApiError(400);
  }
}

function validatePolicyVersion(value: string): void {
  if (!safeInputString(value, 1, 128, true) || /[\x00-\x1f\x7f]/.test(value)) {
    throw new ContractApiError(400);
  }
}

function validReasonCode(value: unknown): value is string {
  return typeof value === "string" && /^[a-z][a-z0-9_]{1,62}$/.test(value);
}

function validSegmentField(value: unknown): value is string {
  return typeof value === "string" &&
    /^(contact_id|list_id|tag|created_at|attributes\.[a-z][a-z0-9_]{0,62})$/.test(value);
}

function isSegmentOperator(value: unknown): value is SegmentOperator {
  return typeof value === "string" &&
    (["and", "or", "not", "eq", "neq", "in", "prefix", "exists"] as const).includes(value as SegmentOperator);
}

function isMessageClass(value: unknown): value is MessageClass {
  return typeof value === "string" &&
    (["otp", "transactional", "informational", "commercial"] as const).includes(value as MessageClass);
}

function safeInputString(
  value: unknown,
  minimum: number,
  maximum: number,
  requireVisible: boolean,
): value is string {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum &&
    (!requireVisible || value.trim().length > 0) && !/[\x00]/.test(value);
}

function validClockTime(value: unknown): value is string {
  return typeof value === "string" && /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value);
}

async function boundedJSON(response: Response): Promise<unknown> {
  const declared = response.headers.get("content-length");
  if (declared !== null && Number(declared) > MAX_RESPONSE_BYTES) {
    throw new ContractApiError(response.status);
  }
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new ContractApiError(response.status);
  }
  const raw = await response.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) {
    throw new ContractApiError(response.status);
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new ContractApiError(response.status);
  }
}

function validateMessageRequest(input: MessageSubmissionRequest): void {
  if (
    !UUID_PATTERN.test(input.brand_id) ||
    !UUID_PATTERN.test(input.header_id) ||
    !["otp", "transactional", "informational", "commercial"].includes(input.message_class) ||
    input.body.length < 1 ||
    input.body.length > 2_000 ||
    input.recipients.length < 1 ||
    input.recipients.length > 1_000 ||
    !input.recipients.every((item) => /^\+[1-9][0-9]{7,14}$/.test(item.msisdn)) ||
    !["prefer_no_duplicate", "prefer_delivery"].includes(input.duplicate_policy) ||
    (input.send_at !== undefined && input.send_at !== null && !validDateTime(input.send_at))
  ) {
    throw new ContractApiError(400);
  }
}

function projectMessageRequest(input: MessageSubmissionRequest): MessageSubmissionRequest {
  return {
    brand_id: input.brand_id,
    header_id: input.header_id,
    message_class: input.message_class,
    body: input.body,
    recipients: input.recipients.map((recipient) => ({ msisdn: recipient.msisdn })),
    duplicate_policy: input.duplicate_policy,
    ...(input.send_at === undefined ? {} : { send_at: input.send_at }),
  };
}

function validReview(
  kind: "application" | "header" | "domain",
  input: AdminReviewRequest,
): boolean {
  const allowedDecisions = kind === "application"
    ? ["start_review", "request_correction", "approve", "reject"]
    : ["start_review", "request_correction", "approve", "reject", "suspend"];
  return allowedDecisions.includes(input.decision) &&
    /^[a-z][a-z0-9_]{1,62}$/.test(input.reason_code) &&
    input.reason_text.trim().length > 0 && input.reason_text.length <= 1_000 &&
    input.policy_version.length > 0 && input.policy_version.length <= 128 &&
    input.policy_version.trim() === input.policy_version &&
    !/[\x00\r\n\t]/.test(input.policy_version);
}

function validDateTime(value: string): boolean {
  return value.length <= 64 && !Number.isNaN(Date.parse(value));
}

function isMessagePreview(value: unknown): value is MessagePreviewResponse {
  if (!isRecord(value) || !isMoney(value.estimated_total)) return false;
  if (
    !safeCount(value.accepted_count, 1_000) ||
    !safeCount(value.rejected_count, 1_000) ||
    typeof value.policy_version !== "string" || value.policy_version.length > 128 ||
    typeof value.quote_expires_at !== "string" || !Array.isArray(value.items) || value.items.length > 1_000
  ) return false;
  return value.items.every((item) =>
    isRecord(item) && safeCount(item.index, 999) &&
    typeof item.masked_msisdn === "string" && item.masked_msisdn.length <= 32 &&
    typeof item.eligible === "boolean" &&
    (item.encoding === undefined || ["gsm7", "gsm7_tr_nli", "ucs2"].includes(String(item.encoding))) &&
    (item.segments === undefined || (typeof item.segments === "number" && Number.isInteger(item.segments) && item.segments >= 1 && item.segments <= 255)),
  );
}

function isMessageProjection(value: unknown): value is MessageProjection {
  if (!isRecord(value) || !UUID_PATTERN.test(String(value.id)) ||
    !isMessageClass(value.message_class) ||
    !MESSAGE_STATES.includes(value.state as MessageState) ||
    !safeCount(value.state_version, Number.MAX_SAFE_INTEGER) ||
    !validDateValue(value.accepted_at) || !validDateValue(value.updated_at)) return false;
  for (const key of ["batch_id", "header_id", "brand_id"] as const) {
    if (value[key] !== undefined && !UUID_PATTERN.test(String(value[key]))) return false;
  }
  for (const key of ["scheduled_at", "terminal_at"] as const) {
    if (value[key] !== undefined && !validDateValue(value[key])) return false;
  }
  return (value.encoding === undefined || ["gsm7", "gsm7_tr_nli", "ucs2"].includes(String(value.encoding))) &&
    (value.encoded_units === undefined || safePositiveInteger(value.encoded_units, Number.MAX_SAFE_INTEGER)) &&
    (value.segments === undefined || safePositiveInteger(value.segments, 255)) &&
    (value.route_id === undefined || safeIdentifier(value.route_id)) &&
    (value.provider_id === undefined || safeIdentifier(value.provider_id)) &&
    (value.quote === undefined || isMinorMoney(value.quote));
}

function isMessagePage(value: unknown): value is MessagePage {
  return isRecord(value) && Array.isArray(value.items) && value.items.length <= 200 &&
    value.items.every(isMessageProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isMessageEvent(value: unknown): value is MessageEvent {
  return isRecord(value) && UUID_PATTERN.test(String(value.id)) &&
    UUID_PATTERN.test(String(value.message_id)) &&
    (value.from_state === undefined || MESSAGE_STATES.includes(value.from_state as MessageState)) &&
    MESSAGE_STATES.includes(value.to_state as MessageState) &&
    safeCount(value.state_version, Number.MAX_SAFE_INTEGER) &&
    (value.reason_code === undefined || /^[A-Za-z][A-Za-z0-9_.-]{1,127}$/.test(String(value.reason_code))) &&
    (value.event_id === undefined || UUID_PATTERN.test(String(value.event_id))) &&
    (value.provider_occurred_at === undefined || validDateValue(value.provider_occurred_at)) &&
    validDateValue(value.occurred_at);
}

function isMessageEventPage(value: unknown): value is MessageEventPage {
  return isRecord(value) && Array.isArray(value.items) && value.items.length <= 200 &&
    value.items.every(isMessageEvent) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isMessageAccepted(value: unknown): value is MessageAcceptedResponse {
  return isRecord(value) && UUID_PATTERN.test(String(value.batch_id)) &&
    safeCount(value.accepted_count, 1_000) && value.accepted_count > 0 &&
    safeCount(value.rejected_count, 1_000) && isMoney(value.estimated_total) &&
    Array.isArray(value.items) && value.items.length <= 1_000 &&
    value.items.every((item) => isRecord(item) &&
      safeCount(item.index, 999) && ["accepted", "rejected"].includes(String(item.status)));
}

function isReviewResult(value: unknown): value is AdminReviewResult {
  return isRecord(value) && hasOnlyKeys(value, [
    "review_id", "target_id", "request_id", "replayed", "created_at",
  ]) && UUID_PATTERN.test(String(value.review_id)) &&
    UUID_PATTERN.test(String(value.target_id)) && UUID_PATTERN.test(String(value.request_id)) &&
    typeof value.replayed === "boolean" && validDateValue(value.created_at);
}

function isPlatformOpsItem(value: unknown): value is PlatformOpsItem {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "tenant_id", "title", "status", "summary", "occurred_at", "facts",
  ]) && UUID_PATTERN.test(String(value.id)) &&
    (value.tenant_id === undefined || UUID_PATTERN.test(String(value.tenant_id))) &&
    safeResponseString(value.title, 1, 512) && safeResponseString(value.status, 1, 128) &&
    safeResponseString(value.summary, 1, 512) && validDateValue(value.occurred_at) &&
    isPlatformFacts(value.facts);
}

function isPlatformFacts(
  value: unknown,
): value is Readonly<Record<string, string | number | boolean | null>> {
  if (!isRecord(value) || Object.keys(value).length > 32) return false;
  return Object.entries(value).every(([key, fact]) =>
    /^[a-z][a-z0-9_]{0,62}$/.test(key) &&
    (fact === null || typeof fact === "boolean" ||
      (typeof fact === "string" && fact.length <= 512 && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(fact)) ||
      (typeof fact === "number" && Number.isFinite(fact) && Math.abs(fact) <= Number.MAX_SAFE_INTEGER)),
  );
}

function isPlatformOpsPage(value: unknown): value is PlatformOpsPage {
  return isRecord(value) && hasOnlyKeys(value, ["resource", "items", "next_cursor"]) &&
    PLATFORM_OPS_RESOURCES.includes(value.resource as PlatformOpsResource) &&
    Array.isArray(value.items) && value.items.length <= 200 &&
    value.items.every(isPlatformOpsItem) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

const PLATFORM_OVERVIEW_FACT_KEYS = [
  "tenant_count",
  "pending_tenant_count",
  "queue_pending_count",
  "dlq_unreplayed_count",
  "open_incident_count",
] as const satisfies readonly (keyof PlatformOverviewFacts)[];

function isPlatformOverviewFacts(value: unknown): value is PlatformOverviewFacts {
  if (!exactRecord(value, PLATFORM_OVERVIEW_FACT_KEYS)) return false;
  return PLATFORM_OVERVIEW_FACT_KEYS.every(
    (key) => safeCount(value[key], Number.MAX_SAFE_INTEGER),
  ) && Number(value.pending_tenant_count) <= Number(value.tenant_count);
}

function isPlatformOverviewItem(value: unknown): value is PlatformOverviewItem {
  return exactRecord(value, [
    "id", "title", "status", "summary", "occurred_at", "facts",
  ]) && UUID_PATTERN.test(String(value.id)) &&
    safeResponseString(value.title, 1, 512) &&
    safeResponseString(value.status, 1, 128) &&
    safeResponseString(value.summary, 1, 512) &&
    validDateValue(value.occurred_at) &&
    isPlatformOverviewFacts(value.facts);
}

function isPlatformOverviewPage(value: unknown): value is PlatformOverviewPage {
  return exactRecord(value, ["resource", "items"]) &&
    value.resource === "overview" &&
    Array.isArray(value.items) && value.items.length <= 1 &&
    value.items.every(isPlatformOverviewItem);
}

function isTemplateVersion(value: unknown): value is TemplateVersion {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "template_id", "version", "message_class", "policy_version", "review_status", "created_at",
  ]) && UUID_PATTERN.test(String(value.id)) &&
    (value.template_id === undefined || UUID_PATTERN.test(String(value.template_id))) &&
    safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) &&
    (value.message_class === undefined || isMessageClass(value.message_class)) &&
    safeResponseString(value.policy_version, 1, 128) &&
    (["draft", "submit", "approve", "reject"] as const).includes(value.review_status as never) &&
    validDateValue(value.created_at);
}

function isTemplateReview(value: unknown): value is TemplateReview {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "template_id", "version_id", "decision", "reason_code", "policy_version", "created_at",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.template_id)) &&
    UUID_PATTERN.test(String(value.version_id)) &&
    (["submit", "approve", "reject"] as const).includes(value.decision as never) &&
    validReasonCode(value.reason_code) && safeResponseString(value.policy_version, 1, 128) &&
    validDateValue(value.created_at);
}

function isTemplateProjection(value: unknown): value is TemplateProjection {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "brand_id", "name", "message_class", "status", "current_version", "version", "created_at", "updated_at",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.brand_id)) &&
    safeResponseString(value.name, 1, 200) && isMessageClass(value.message_class) &&
    (["draft", "active", "archived"] as const).includes(value.status as never) &&
    safeCount(value.current_version, Number.MAX_SAFE_INTEGER) &&
    (value.version === undefined || isTemplateVersion(value.version)) &&
    validDateValue(value.created_at) && validDateValue(value.updated_at);
}

function isTemplatePage(value: unknown): value is TemplatePage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) &&
    Array.isArray(value.items) && value.items.length <= 200 && value.items.every(isTemplateProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isSegmentRule(value: unknown): value is SegmentRule {
  if (!isRecord(value) || !hasOnlyKeys(value, ["op", "field", "value", "values", "children"])) return false;
  try {
    projectSegmentRule(value as unknown as SegmentRule);
    if (Array.isArray(value.children) && !value.children.every(isSegmentRule)) return false;
    return true;
  } catch {
    return false;
  }
}

function isSegmentVersion(value: unknown): value is SegmentVersion {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "segment_id", "version", "rule_ast", "estimated_count", "created_at",
  ]) && UUID_PATTERN.test(String(value.id)) &&
    (value.segment_id === undefined || UUID_PATTERN.test(String(value.segment_id))) &&
    safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) && isSegmentRule(value.rule_ast) &&
    (value.estimated_count === undefined || safeCount(value.estimated_count, Number.MAX_SAFE_INTEGER)) &&
    validDateValue(value.created_at);
}

function isSegmentProjection(value: unknown): value is SegmentProjection {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "name", "description", "status", "current_version", "version", "created_at", "updated_at",
  ]) && UUID_PATTERN.test(String(value.id)) && safeResponseString(value.name, 1, 200) &&
    (value.description === undefined || safeResponseString(value.description, 0, 1_000)) &&
    (["active", "archived"] as const).includes(value.status as never) &&
    safeCount(value.current_version, Number.MAX_SAFE_INTEGER) &&
    (value.version === undefined || isSegmentVersion(value.version)) &&
    validDateValue(value.created_at) && validDateValue(value.updated_at);
}

function isSegmentPage(value: unknown): value is SegmentPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) &&
    Array.isArray(value.items) && value.items.length <= 200 && value.items.every(isSegmentProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isSegmentEstimate(value: unknown): value is SegmentEstimate {
  return isRecord(value) && hasOnlyKeys(value, [
    "segment_id", "version_id", "version", "estimated_count", "estimated_at",
  ]) && UUID_PATTERN.test(String(value.segment_id)) && UUID_PATTERN.test(String(value.version_id)) &&
    safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.estimated_count, Number.MAX_SAFE_INTEGER) && validDateValue(value.estimated_at);
}

function isCampaignProjection(value: unknown): value is CampaignProjection {
  if (!isRecord(value) || !hasOnlyKeys(value, [
    "id", "brand_id", "sender_header_id", "template_version_id", "authorization_session_id", "name",
    "message_class", "timezone", "state", "review_required", "requested_rate_tps", "version",
    "scheduled_at", "started_at", "completed_at", "paused_at", "cancelled_at", "created_at", "updated_at",
  ])) return false;
  if (
    !UUID_PATTERN.test(String(value.id)) || !UUID_PATTERN.test(String(value.brand_id)) ||
    !UUID_PATTERN.test(String(value.sender_header_id)) || !UUID_PATTERN.test(String(value.template_version_id)) ||
    (value.authorization_session_id !== undefined && !UUID_PATTERN.test(String(value.authorization_session_id))) ||
    !safeResponseString(value.name, 1, 200) || !isMessageClass(value.message_class) ||
    !safeResponseString(value.timezone, 1, 64) || !CAMPAIGN_STATES.includes(value.state as CampaignState) ||
    typeof value.review_required !== "boolean" || !safePositiveInteger(value.requested_rate_tps, 8_000) ||
    !safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) ||
    !validDateValue(value.created_at) || !validDateValue(value.updated_at)
  ) return false;
  return ["scheduled_at", "started_at", "completed_at", "paused_at", "cancelled_at"]
    .every((key) => value[key] === undefined || validDateValue(value[key]));
}

function isCampaignPage(value: unknown): value is CampaignPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) &&
    Array.isArray(value.items) && value.items.length <= 200 && value.items.every(isCampaignProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isCampaignSnapshot(value: unknown): value is CampaignSnapshot {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "campaign_id", "segment_version_id", "template_version_id", "policy_version", "price_version",
    "total_count", "eligible_count", "suppressed_count", "invalid_count", "finalized_at", "created_at",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.campaign_id)) &&
    UUID_PATTERN.test(String(value.segment_version_id)) && UUID_PATTERN.test(String(value.template_version_id)) &&
    safeResponseString(value.policy_version, 1, 128) && safeResponseString(value.price_version, 1, 128) &&
    safeCount(value.total_count, Number.MAX_SAFE_INTEGER) && safeCount(value.eligible_count, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.suppressed_count, Number.MAX_SAFE_INTEGER) && safeCount(value.invalid_count, Number.MAX_SAFE_INTEGER) &&
    validDateValue(value.finalized_at) && validDateValue(value.created_at);
}

function isCampaignSnapshotExpansion(value: unknown): value is CampaignSnapshotExpansion {
  if (!isRecord(value) || !hasOnlyKeys(value, [
    "id", "campaign_id", "snapshot_id", "segment_version_id", "status", "material_hash", "manifest_hash",
    "scanned_count", "total_count", "eligible_count", "suppressed_count", "invalid_count", "attempt_count",
    "cancellation_reason", "created_at", "updated_at", "finalized_at",
  ])) return false;
  if (
    !UUID_PATTERN.test(String(value.id)) || !UUID_PATTERN.test(String(value.campaign_id)) ||
    !UUID_PATTERN.test(String(value.snapshot_id)) || !UUID_PATTERN.test(String(value.segment_version_id)) ||
    !CAMPAIGN_SNAPSHOT_EXPANSION_STATUSES.includes(value.status as CampaignSnapshotExpansionStatus) ||
    !/^[0-9a-f]{64}$/.test(String(value.material_hash)) ||
    (value.manifest_hash !== undefined && !/^[0-9a-f]{64}$/.test(String(value.manifest_hash))) ||
    !safeCount(value.scanned_count, 1_000_000) || !safeCount(value.total_count, 1_000_000) ||
    !safeCount(value.eligible_count, 1_000_000) || !safeCount(value.suppressed_count, 1_000_000) ||
    !safeCount(value.invalid_count, 1_000_000) ||
    !safeCount(value.attempt_count, Number.MAX_SAFE_INTEGER) ||
    (value.cancellation_reason !== undefined && !validReasonCode(value.cancellation_reason)) ||
    !validDateValue(value.created_at) || !validDateValue(value.updated_at) ||
    (value.finalized_at !== undefined && !validDateValue(value.finalized_at))
  ) return false;
  return value.total_count === value.eligible_count + value.suppressed_count + value.invalid_count &&
    value.total_count <= value.scanned_count;
}

function isCampaignTestSendResponse(value: unknown): value is CampaignTestSendResponse {
  return isRecord(value) && hasOnlyKeys(value, ["id", "status", "created_at"]) &&
    UUID_PATTERN.test(String(value.id)) && value.status === "accepted" && validDateValue(value.created_at);
}

function isConsentProjection(value: unknown): value is ConsentProjection {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "brand_id", "consent_type", "status", "consent_occurred_at", "observed_at",
    "cache_expires_at", "source", "stale",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.brand_id)) &&
    value.consent_type === "MESAJ" && (["ONAY", "RET"] as const).includes(value.status as never) &&
    validDateValue(value.consent_occurred_at) && validDateValue(value.observed_at) &&
    validDateValue(value.cache_expires_at) && safeResponseString(value.source, 1, 64) && typeof value.stale === "boolean";
}

function isConsentRETResult(value: unknown): value is ConsentRETResult {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "brand_id", "status", "source", "occurred_at", "committed_at", "cancelled_recipient_count", "replayed",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.brand_id)) &&
    value.status === "RET" && value.source === "consent_api" && validDateValue(value.occurred_at) &&
    validDateValue(value.committed_at) && safeCount(value.cancelled_recipient_count, Number.MAX_SAFE_INTEGER) &&
    typeof value.replayed === "boolean";
}

function isSuppression(value: unknown): value is Suppression {
  if (!isRecord(value) || !hasOnlyKeys(value, [
    "id", "reason_code", "source", "starts_at", "expires_at", "lifted_at",
    "lift_reason_code", "status", "created_at",
  ])) return false;
  if (
    !UUID_PATTERN.test(String(value.id)) ||
    !validReasonCode(value.reason_code) ||
    !SUPPRESSION_SOURCES.includes(value.source as SuppressionSource) ||
    !(["active", "expired", "lifted"] as const).includes(value.status as SuppressionStatus) ||
    !validRFC3339(value.starts_at) ||
    !validRFC3339(value.created_at) ||
    (value.expires_at !== undefined && !validRFC3339(value.expires_at)) ||
    (value.lifted_at !== undefined && !validRFC3339(value.lifted_at)) ||
    (value.lift_reason_code !== undefined && !validReasonCode(value.lift_reason_code))
  ) return false;
  const startsAt = Date.parse(value.starts_at);
  const createdAt = Date.parse(value.created_at);
  if (createdAt > startsAt) return false;
  if (value.expires_at !== undefined && Date.parse(value.expires_at) <= startsAt) return false;
  if (value.lifted_at !== undefined && Date.parse(value.lifted_at) < startsAt) return false;
  const hasLiftedAt = value.lifted_at !== undefined;
  const hasLiftReason = value.lift_reason_code !== undefined;
  if (value.status === "lifted") {
    return hasLiftedAt && hasLiftReason;
  }
  if (hasLiftedAt || hasLiftReason) return false;
  return value.status === "active" || (value.status === "expired" && value.expires_at !== undefined);
}

function isSuppressionPage(value: unknown): value is SuppressionPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) &&
    Array.isArray(value.items) && value.items.length <= 200 && value.items.every(isSuppression) &&
    (value.next_cursor === undefined || validSuppressionCursor(value.next_cursor));
}

function isWalletBalance(value: unknown): value is WalletBalance {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "currency", "funded_minor", "charged_minor", "ledger_balance_minor", "held_minor",
    "available_minor", "version", "updated_at",
  ]) && UUID_PATTERN.test(String(value.id)) && validCurrency(value.currency) &&
    safeCount(value.funded_minor, Number.MAX_SAFE_INTEGER) && safeCount(value.charged_minor, Number.MAX_SAFE_INTEGER) &&
    safeSignedInteger(value.ledger_balance_minor) && safeCount(value.held_minor, Number.MAX_SAFE_INTEGER) &&
    safeSignedInteger(value.available_minor) && safeCount(value.version, Number.MAX_SAFE_INTEGER) &&
    validDateValue(value.updated_at);
}

function isWalletBalanceList(value: unknown): value is readonly WalletBalance[] {
  return Array.isArray(value) && value.length <= 32 && value.every(isWalletBalance);
}

function isLedgerPosting(value: unknown): value is LedgerPosting {
  return isRecord(value) && hasOnlyKeys(value, ["account_type", "debit_minor", "credit_minor", "sequence"]) &&
    (["prepaid_liability", "sms_revenue", "payment_clearing", "refund", "tax_payable", "provider_cost", "adjustment"] as const)
      .includes(value.account_type as never) &&
    safeCount(value.debit_minor, Number.MAX_SAFE_INTEGER) && safeCount(value.credit_minor, Number.MAX_SAFE_INTEGER) &&
    safePositiveInteger(value.sequence, Number.MAX_SAFE_INTEGER);
}

function isLedgerTransaction(value: unknown): value is LedgerTransaction {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "wallet_id", "event_type", "business_reference", "external_reference", "currency", "amount_minor",
    "reverses_transaction_id", "reason_code", "occurred_at", "postings",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.wallet_id)) &&
    LEDGER_EVENT_TYPES.includes(value.event_type as LedgerEventType) &&
    safeResponseString(value.business_reference, 0, 200) && nullableResponseString(value.external_reference, 200) &&
    validCurrency(value.currency) && safeCount(value.amount_minor, Number.MAX_SAFE_INTEGER) &&
    nullableUUID(value.reverses_transaction_id) && validReasonCode(value.reason_code) && validDateValue(value.occurred_at) &&
    Array.isArray(value.postings) && value.postings.length >= 2 && value.postings.length <= 32 &&
    value.postings.every(isLedgerPosting);
}

function isLedgerPage(value: unknown): value is LedgerPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isLedgerTransaction) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isPriceRule(value: unknown): value is PriceRule {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "operator_code", "message_class", "min_segments", "max_segments", "unit_minor", "currency", "capability_snapshot",
  ]) && UUID_PATTERN.test(String(value.id)) && safeResponseString(value.operator_code, 1, 32) &&
    isMessageClass(value.message_class) && safePositiveInteger(value.min_segments, Number.MAX_SAFE_INTEGER) &&
    nullablePositiveInteger(value.max_segments) && safePositiveInteger(value.unit_minor, Number.MAX_SAFE_INTEGER) &&
    validCurrency(value.currency) && isBoundedJSONObject(value.capability_snapshot, 64);
}

function isPriceList(value: unknown): value is PriceList {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "price_list_id", "version", "name", "currency", "status", "effective_from", "effective_until",
    "approved_by", "approved_at", "rule_count", "rules",
  ]) && optionalUUID(value.id) && optionalUUID(value.price_list_id) &&
    safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) && safeResponseString(value.name, 0, 200) &&
    validCurrency(value.currency) && (value.status === undefined || value.status === "approved") &&
    validDateValue(value.effective_from) && optionalNullableDate(value.effective_until) && optionalUUID(value.approved_by) &&
    (value.approved_at === undefined || validDateValue(value.approved_at)) &&
    (value.rule_count === undefined || safeCount(value.rule_count, 100)) &&
    (value.rules === undefined || (Array.isArray(value.rules) && value.rules.length <= 100 && value.rules.every(isPriceRule)));
}

function isPriceListList(value: unknown): value is readonly PriceList[] {
  return Array.isArray(value) && value.length <= 200 && value.every(isPriceList);
}

function isTaxRule(value: unknown): value is TaxRule {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "tax_type", "version", "rate_basis_points", "calculation_order", "compound_on_previous",
    "jurisdiction_code", "effective_from", "effective_until", "external_decision_reference", "approved_at",
  ]) && UUID_PATTERN.test(String(value.id)) && (value.tax_type === "VAT" || value.tax_type === "OIV") &&
    safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) && safeCount(value.rate_basis_points, 10_000) &&
    safePositiveInteger(value.calculation_order, 2) && typeof value.compound_on_previous === "boolean" &&
    (value.jurisdiction_code === undefined || value.jurisdiction_code === "TR") &&
    (value.effective_from === undefined || validDateValue(value.effective_from)) && optionalNullableDate(value.effective_until) &&
    (value.external_decision_reference === undefined || safeResponseString(value.external_decision_reference, 0, 200)) &&
    (value.approved_at === undefined || validDateValue(value.approved_at));
}

function isTaxRuleList(value: unknown): value is readonly TaxRule[] {
  return Array.isArray(value) && value.length <= 32 && value.every(isTaxRule);
}

function isTaxRuleSet(value: unknown): value is TaxRuleSet {
  return isRecord(value) && hasOnlyKeys(value, [
    "external_decision_reference", "approved_by", "approved_at", "effective_from", "effective_until", "rules",
  ]) && safeResponseString(value.external_decision_reference, 0, 200) && UUID_PATTERN.test(String(value.approved_by)) &&
    validDateValue(value.approved_at) && validDateValue(value.effective_from) && optionalNullableDate(value.effective_until) &&
    Array.isArray(value.rules) && value.rules.length === 2 && value.rules.every(isTaxRule);
}

function isBillingPackage(value: unknown): value is BillingPackage {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "version", "name", "credit_minor", "price_minor", "currency", "valid_for_seconds", "approved_at",
  ]) && UUID_PATTERN.test(String(value.id)) && safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) &&
    safeResponseString(value.name, 0, 200) && safeCount(value.credit_minor, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.price_minor, Number.MAX_SAFE_INTEGER) && validCurrency(value.currency) &&
    safePositiveInteger(value.valid_for_seconds, Number.MAX_SAFE_INTEGER) && validDateValue(value.approved_at);
}

function isBillingPackageList(value: unknown): value is readonly BillingPackage[] {
  return Array.isArray(value) && value.length <= 200 && value.every(isBillingPackage);
}

function isPaymentStartResponse(value: unknown): value is PaymentStartResponse {
  return isRecord(value) && hasOnlyKeys(value, [
    "payment_id", "status", "provider_session_reference", "next_action", "reconciliation_required",
  ]) && UUID_PATTERN.test(String(value.payment_id)) && PAYMENT_STATUSES.includes(value.status as PaymentStatus) &&
    (value.provider_session_reference === undefined || safeResponseString(value.provider_session_reference, 1, 256)) &&
    (value.next_action === undefined || value.next_action === "integration_gateway_3ds") &&
    typeof value.reconciliation_required === "boolean";
}

function isPaymentAttempt(value: unknown): value is PaymentAttempt {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "kind", "outcome", "safe_error_code", "ambiguous", "reconciliation_required", "occurred_at",
  ]) && UUID_PATTERN.test(String(value.id)) && (["start", "callback", "reconcile", "refund"] as const).includes(value.kind as never) &&
    (["requires_action", "processing", "unknown", "succeeded", "failed"] as const).includes(value.outcome as never) &&
    nullableResponseString(value.safe_error_code, 63) && typeof value.ambiguous === "boolean" &&
    typeof value.reconciliation_required === "boolean" && validDateValue(value.occurred_at);
}

function isPaymentRefund(value: unknown): value is PaymentRefund {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "business_reference", "amount_minor", "currency", "status", "requested_at", "completed_at",
  ]) && UUID_PATTERN.test(String(value.id)) && safeResponseString(value.business_reference, 0, 200) &&
    safeCount(value.amount_minor, Number.MAX_SAFE_INTEGER) && validCurrency(value.currency) &&
    (["requested", "processing", "unknown", "succeeded", "rejected"] as const).includes(value.status as never) &&
    validDateValue(value.requested_at) && optionalNullableDate(value.completed_at);
}

function isPayment(value: unknown): value is Payment {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "wallet_id", "order_reference", "amount_minor", "currency", "status", "ledger_transaction_id",
    "reconciliation_required", "created_at", "updated_at", "attempts", "refunds",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.wallet_id)) &&
    safeResponseString(value.order_reference, 0, 200) && safeCount(value.amount_minor, Number.MAX_SAFE_INTEGER) &&
    validCurrency(value.currency) && PAYMENT_STATUSES.includes(value.status as PaymentStatus) &&
    nullableUUID(value.ledger_transaction_id) &&
    (value.reconciliation_required === undefined || typeof value.reconciliation_required === "boolean") &&
    validDateValue(value.created_at) && (value.updated_at === undefined || validDateValue(value.updated_at)) &&
    (value.attempts === undefined || (Array.isArray(value.attempts) && value.attempts.length <= 200 && value.attempts.every(isPaymentAttempt))) &&
    (value.refunds === undefined || (Array.isArray(value.refunds) && value.refunds.length <= 200 && value.refunds.every(isPaymentRefund)));
}

function isPaymentPage(value: unknown): value is PaymentPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isPayment) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isInvoiceLine(value: unknown): value is InvoiceLine {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "line_number", "description", "quantity", "unit_minor", "subtotal_minor", "tax_minor", "total_minor",
    "tax_rate_basis_points",
  ]) && UUID_PATTERN.test(String(value.id)) && safePositiveInteger(value.line_number, Number.MAX_SAFE_INTEGER) &&
    safeResponseString(value.description, 0, 500) && safePositiveInteger(value.quantity, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.unit_minor, Number.MAX_SAFE_INTEGER) && safeCount(value.subtotal_minor, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.tax_minor, Number.MAX_SAFE_INTEGER) && safeCount(value.total_minor, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.tax_rate_basis_points, 10_000);
}

function isInvoice(value: unknown): value is Invoice {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "invoice_reference", "currency", "subtotal_minor", "tax_minor", "total_minor", "tax_snapshot",
    "external_tax_decision_reference", "status", "issued_object_id", "issued_document_sha256", "created_at",
    "issued_at", "cancelled_at", "lines",
  ]) && UUID_PATTERN.test(String(value.id)) && safeResponseString(value.invoice_reference, 0, 200) &&
    validCurrency(value.currency) && safeCount(value.subtotal_minor, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.tax_minor, Number.MAX_SAFE_INTEGER) && safeCount(value.total_minor, Number.MAX_SAFE_INTEGER) &&
    (value.tax_snapshot === undefined || isBoundedJSONObject(value.tax_snapshot, 64)) &&
    (value.external_tax_decision_reference === undefined || safeResponseString(value.external_tax_decision_reference, 0, 200)) &&
    INVOICE_STATUSES.includes(value.status as InvoiceStatus) && nullableUUID(value.issued_object_id) &&
    optionalNullableHash(value.issued_document_sha256) && validDateValue(value.created_at) &&
    optionalNullableDate(value.issued_at) && optionalNullableDate(value.cancelled_at) &&
    (value.lines === undefined || (Array.isArray(value.lines) && value.lines.length <= 1_000 && value.lines.every(isInvoiceLine)));
}

function isInvoicePage(value: unknown): value is InvoicePage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isInvoice) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isFinancialReport(value: unknown): value is FinancialReport {
  return isRecord(value) && hasOnlyKeys(value, ["report_code", "from", "until", "source_of_truth", "rows"]) &&
    FINANCIAL_REPORT_CODES.includes(value.report_code as FinancialReportCode) && validDateValue(value.from) &&
    validDateValue(value.until) && value.source_of_truth === "postgresql" && Array.isArray(value.rows) &&
    value.rows.length <= 366 && value.rows.every(isReportRow);
}

function isReportRow(value: unknown): value is Readonly<Record<string, string | number | boolean | null>> {
  return isRecord(value) && Object.keys(value).length <= 32 && Object.values(value).every((entry) =>
    entry === null || typeof entry === "string" || typeof entry === "boolean" ||
    (typeof entry === "number" && Number.isFinite(entry)));
}

function isExportJob(value: unknown): value is ExportJob {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "report_code", "format", "filters", "status", "result_object_id", "result_content_sha256",
    "safe_error_code", "requested_at", "completed_at", "replayed",
  ]) && UUID_PATTERN.test(String(value.id)) && FINANCIAL_REPORT_CODES.includes(value.report_code as FinancialReportCode) &&
    EXPORT_FORMATS.includes(value.format as ExportFormat) &&
    (value.filters === undefined || isBoundedJSONObject(value.filters, 64)) && EXPORT_STATUSES.includes(value.status as ExportStatus) &&
    nullableUUID(value.result_object_id) && optionalNullableHash(value.result_content_sha256) &&
    nullableResponseString(value.safe_error_code, 63) && validDateValue(value.requested_at) &&
    optionalNullableDate(value.completed_at) && (value.replayed === undefined || typeof value.replayed === "boolean");
}

function isExportPage(value: unknown): value is ExportPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isExportJob) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isSettlementDifference(value: unknown): value is SettlementDifference {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "difference_type", "expected_segments", "actual_segments", "delta_segments", "expected_minor", "actual_minor",
    "delta_minor", "currency", "status", "resolution_reference", "resolution_reason", "resolved_at", "created_at", "replayed",
  ]) && UUID_PATTERN.test(String(value.id)) &&
    (value.difference_type === undefined || safeResponseString(value.difference_type, 0, 63)) &&
    optionalNullableSignedInteger(value.expected_segments) && optionalNullableSignedInteger(value.actual_segments) &&
    optionalNullableSignedInteger(value.delta_segments) && optionalNullableSignedInteger(value.expected_minor) &&
    optionalNullableSignedInteger(value.actual_minor) && optionalNullableSignedInteger(value.delta_minor) &&
    (value.currency === undefined || validCurrency(value.currency)) &&
    (["manual_review", "accepted", "disputed"] as const).includes(value.status as never) &&
    nullableResponseString(value.resolution_reference, 200) && nullableResponseString(value.resolution_reason, 200) &&
    optionalNullableDate(value.resolved_at) && (value.created_at === undefined || validDateValue(value.created_at)) &&
    (value.replayed === undefined || typeof value.replayed === "boolean");
}

function isSettlement(value: unknown): value is Settlement {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "cdr_import_id", "provider_code", "period_start", "period_end", "status", "expected_minor", "reported_minor",
    "currency", "difference_count", "started_at", "completed_at", "replayed", "differences",
  ]) && UUID_PATTERN.test(String(value.id)) && optionalUUID(value.cdr_import_id) &&
    safeResponseString(value.provider_code, 0, 32) && validDateValue(value.period_start) && validDateValue(value.period_end) &&
    SETTLEMENT_STATUSES.includes(value.status as SettlementStatus) && optionalNullableSignedInteger(value.expected_minor) &&
    optionalNullableSignedInteger(value.reported_minor) && validCurrency(value.currency) &&
    (value.difference_count === undefined || safeCount(value.difference_count, Number.MAX_SAFE_INTEGER)) &&
    validDateValue(value.started_at) && optionalNullableDate(value.completed_at) &&
    (value.replayed === undefined || typeof value.replayed === "boolean") &&
    (value.differences === undefined || (Array.isArray(value.differences) && value.differences.length <= 200 &&
      value.differences.every(isSettlementDifference)));
}

function isSettlementPage(value: unknown): value is SettlementPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isSettlement) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isDeveloperAPIKey(value: unknown): value is DeveloperAPIKey {
  return isRecord(value) && UUID_PATTERN.test(String(value.id)) &&
    UUID_PATTERN.test(String(value.service_account_id)) && safeVisibleInput(value.service_account_name, 1, 200) &&
    safeVisibleInput(value.visible_prefix, 8, 32) && validSafeStringList(value.scopes, 1, 16, 128) &&
    validSafeStringList(value.ip_allowlist, 1, 64, 64) && validRFC3339(value.created_at) &&
    validOptionalTimestamp(value.expires_at) && validOptionalTimestamp(value.last_used_at) &&
    validOptionalTimestamp(value.revoked_at) && !("secret" in value) && !("secret_hash" in value);
}

function isDeveloperAPIKeyPage(value: unknown): value is DeveloperAPIKeyPage {
  return isRecord(value) && Array.isArray(value.items) && value.items.length <= 10_000 &&
    value.items.every(isDeveloperAPIKey);
}

function isDeveloperCatalog(value: unknown): value is DeveloperCatalog {
  if (!isRecord(value) || !Array.isArray(value.service_accounts) || !Array.isArray(value.brands) ||
    !Array.isArray(value.sender_headers) || value.service_accounts.length > 10_000 ||
    value.brands.length > 10_000 || value.sender_headers.length > 10_000) return false;
  return value.service_accounts.every((item) => isRecord(item) && UUID_PATTERN.test(String(item.id)) &&
    safeVisibleInput(item.name, 1, 200) && safeVisibleInput(item.status, 1, 32)) &&
    value.brands.every((item) => isRecord(item) && UUID_PATTERN.test(String(item.id)) &&
      safeVisibleInput(item.name, 1, 200) && safeVisibleInput(item.brand_code, 1, 64)) &&
    value.sender_headers.every((item) => isRecord(item) && UUID_PATTERN.test(String(item.id)) &&
      safeVisibleInput(item.display_value, 1, 64));
}

function isDeveloperAPIKeyCreated(value: unknown): value is DeveloperAPIKeyCreated {
  return isRecord(value) && UUID_PATTERN.test(String(value.id)) && safeVisibleInput(value.visible_prefix, 8, 32) &&
    safeOpaqueInput(value.secret, 40, 512) && validSafeStringList(value.scopes, 1, 2, 128) &&
    validRFC3339(value.expires_at);
}

function isDeveloperWebhook(value: unknown): value is DeveloperWebhook {
  const counts = isRecord(value) && isRecord(value.delivery_counts) ? value.delivery_counts : undefined;
  if (!isRecord(value) || !UUID_PATTERN.test(String(value.id)) ||
    !safeOpaqueInput(value.endpoint_url, 12, 2_048) || !validSafeStringList(value.subscribed_events, 1, 9, 64) ||
    (value.status !== "verified" && value.status !== "disabled") || !validRFC3339(value.verified_at) ||
    !validRFC3339(value.created_at) || !validRFC3339(value.updated_at) ||
    !validOptionalTimestamp(value.disabled_at) || !validOptionalTimestamp(value.last_delivery_at) ||
    !(value.last_error_code === undefined || value.last_error_code === null || safeVisibleInput(value.last_error_code, 1, 128)) ||
    counts === undefined || "secret_ref" in value || "secret" in value) return false;
  return ["pending", "in_flight", "succeeded", "dlq", "endpoint_disabled"]
    .every((key) => safeCount(counts[key], Number.MAX_SAFE_INTEGER));
}

function isDeveloperWebhookPage(value: unknown): value is DeveloperWebhookPage {
  return isRecord(value) && Array.isArray(value.items) && value.items.length <= 10_000 &&
    value.items.every(isDeveloperWebhook);
}

function isDeveloperSMPPSystem(value: unknown): value is DeveloperSMPPSystem {
  return isRecord(value) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.service_account_id)) &&
    UUID_PATTERN.test(String(value.brand_id)) && safeVisibleInput(value.service_account_name, 1, 200) &&
    /^[a-z0-9][a-z0-9._-]{2,15}$/.test(String(value.system_id)) &&
    validSafeStringList(value.ip_allowlist, 1, 32, 64) && validSafeStringList(value.allowed_classes, 1, 3, 32) &&
    safePositiveInteger(value.max_tps, 100_000) && safePositiveInteger(value.max_binds, 100) &&
    safePositiveInteger(value.window_size, 1_000) && ["active", "suspended", "revoked"].includes(String(value.status)) &&
    validOptionalTimestamp(value.expires_at) && validRFC3339(value.password_rotated_at) &&
    validOptionalTimestamp(value.last_used_at) && validSafeStringList(value.sender_header_ids, 1, 32, 36) &&
    value.sender_header_ids.every((id) => UUID_PATTERN.test(id)) && validRFC3339(value.created_at) &&
    validRFC3339(value.updated_at) && !("password" in value) && !("password_hash" in value);
}

function isDeveloperSMPPPage(value: unknown): value is DeveloperSMPPPage {
  return isRecord(value) && Array.isArray(value.items) && value.items.length <= 10_000 &&
    value.items.every(isDeveloperSMPPSystem);
}

function isDeveloperSMPPCreated(value: unknown): value is DeveloperSMPPCreated {
  return isRecord(value) && UUID_PATTERN.test(String(value.id)) &&
    (value.system_id === undefined || /^[a-z0-9][a-z0-9._-]{2,15}$/.test(String(value.system_id))) &&
    safeOpaqueInput(value.password, 12, 72) && validOptionalTimestamp(value.expires_at);
}

function isOTPSendResponse(value: unknown): value is OTPSendResponse {
  return isRecord(value) && hasOnlyKeys(value, ["challenge_id", "status", "expires_at", "replayed"]) &&
    UUID_PATTERN.test(String(value.challenge_id)) && value.status === "accepted" &&
    validDateValue(value.expires_at) && typeof value.replayed === "boolean";
}

function isOTPVerification(value: unknown): value is OTPVerification {
  return isRecord(value) && hasOnlyKeys(value, ["challenge_id", "status", "verified_at"]) &&
    UUID_PATTERN.test(String(value.challenge_id)) && value.status === "verified" && validDateValue(value.verified_at);
}

function isOTPConfig(value: unknown): value is OTPConfig {
  return isRecord(value) && hasOnlyKeys(value, [
    "version", "code_length", "ttl_seconds", "max_attempts", "per_recipient_minute",
    "per_recipient_hour", "per_recipient_day", "server_classification_required", "updated_at",
  ]) && safePositiveInteger(value.version, Number.MAX_SAFE_INTEGER) &&
    (value.code_length === 6 || value.code_length === 8) &&
    safePositiveInteger(value.ttl_seconds, 900) && value.ttl_seconds >= 60 &&
    safePositiveInteger(value.max_attempts, 10) && safePositiveInteger(value.per_recipient_minute, 10) &&
    safePositiveInteger(value.per_recipient_hour, 100) && value.per_recipient_hour >= value.per_recipient_minute &&
    safePositiveInteger(value.per_recipient_day, 500) && value.per_recipient_day >= value.per_recipient_hour &&
    value.server_classification_required === true && validDateValue(value.updated_at);
}

function isOTPMetrics(value: unknown): value is OTPMetrics {
  return isRecord(value) && hasOnlyKeys(value, [
    "window_start", "window_end", "submitted", "delivered", "failed", "delivery_rate_basis_points",
    "challenge_store_ready", "send_verify_available",
  ]) && validDateValue(value.window_start) && validDateValue(value.window_end) &&
    safeCount(value.submitted, Number.MAX_SAFE_INTEGER) && safeCount(value.delivered, Number.MAX_SAFE_INTEGER) &&
    safeCount(value.failed, Number.MAX_SAFE_INTEGER) && safeCount(value.delivery_rate_basis_points, 10_000) &&
    typeof value.challenge_store_ready === "boolean" && typeof value.send_verify_available === "boolean";
}

function isInboundProjection(value: unknown): value is InboundProjection {
  return isRecord(value) && hasOnlyKeys(value, ["id", "provider_id", "short_code", "action", "received_at", "created_at"]) &&
    UUID_PATTERN.test(String(value.id)) &&
    (value.provider_id === undefined || safeResponseString(value.provider_id, 1, 128)) &&
    (value.short_code === undefined || safeResponseString(value.short_code, 1, 32)) &&
    typeof value.action === "string" && /^[a-z][a-z0-9_.-]{0,63}$/.test(value.action) &&
    validDateValue(value.received_at) && validDateValue(value.created_at) &&
    !("body" in value) && !("source" in value) && !("source_address" in value);
}

function isInboundPage(value: unknown): value is InboundPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isInboundProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isAuditEvidenceProjection(value: unknown): value is AuditEvidenceProjection {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "evidence_id", "sequence", "event_type", "aggregate_type", "aggregate_id", "event_occurred_at",
    "generated_at", "payload_sha256", "previous_sha256", "chain_sha256", "retention_until", "legal_hold",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.evidence_id)) &&
    safeCount(value.sequence, Number.MAX_SAFE_INTEGER) && safeResponseString(value.event_type, 1, 128) &&
    safeResponseString(value.aggregate_type, 1, 128) && UUID_PATTERN.test(String(value.aggregate_id)) &&
    validDateValue(value.event_occurred_at) && validDateValue(value.generated_at) &&
    typeof value.payload_sha256 === "string" && /^[0-9a-f]{64}$/.test(value.payload_sha256) &&
    optionalNullableHash(value.previous_sha256) && typeof value.chain_sha256 === "string" &&
    /^[0-9a-f]{64}$/.test(value.chain_sha256) && validDateValue(value.retention_until) &&
    typeof value.legal_hold === "boolean" && !("payload" in value);
}

function isAuditEvidencePage(value: unknown): value is AuditEvidencePage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isAuditEvidenceProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isESignSessionProjection(value: unknown): value is ESignSessionProjection {
  return isRecord(value) && hasOnlyKeys(value, ["id", "method", "purpose", "status", "verified_at", "expires_at", "revoked_at"]) &&
    UUID_PATTERN.test(String(value.id)) && safeResponseString(value.method, 1, 64) &&
    safeResponseString(value.purpose, 1, 128) && safeResponseString(value.status, 1, 32) &&
    validDateValue(value.verified_at) && validDateValue(value.expires_at) && optionalNullableDate(value.revoked_at) &&
    !("signature" in value) && !("certificate" in value) && !("challenge" in value);
}

function isESignSessionPage(value: unknown): value is ESignSessionPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isESignSessionProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function isCompanySettings(value: unknown): value is CompanySettings {
  return isRecord(value) && hasOnlyKeys(value, [
    "tenant_id", "tenant_code", "tenant_type", "legal_name", "trade_name", "status", "jurisdiction_profile",
    "timezone", "quiet_start", "quiet_end", "default_transliteration", "locale", "updated_at",
  ]) && UUID_PATTERN.test(String(value.tenant_id)) && safeResponseString(value.tenant_code, 1, 64) &&
    safeResponseString(value.tenant_type, 1, 64) && safeResponseString(value.legal_name, 1, 256) &&
    safeResponseString(value.trade_name, 1, 256) && safeResponseString(value.status, 1, 64) &&
    safeResponseString(value.jurisdiction_profile, 1, 64) && safeResponseString(value.timezone, 3, 64) &&
    validClockTime(value.quiet_start) && validClockTime(value.quiet_end) && value.quiet_start !== value.quiet_end &&
    typeof value.default_transliteration === "boolean" && (value.locale === "tr-TR" || value.locale === "en-US") &&
    validDateValue(value.updated_at);
}

function isTeamProjection(value: unknown): value is TeamProjection {
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "member_subject_id", "role_code", "role_name", "status", "valid_from", "valid_until", "created_at", "updated_at",
  ]) && UUID_PATTERN.test(String(value.id)) && UUID_PATTERN.test(String(value.member_subject_id)) &&
    safeResponseString(value.role_code, 1, 128) && safeResponseString(value.role_name, 1, 256) &&
    safeResponseString(value.status, 1, 64) && validDateValue(value.valid_from) && optionalNullableDate(value.valid_until) &&
    validDateValue(value.created_at) && validDateValue(value.updated_at);
}

function isTeamPage(value: unknown): value is TeamPage {
  return isRecord(value) && hasOnlyKeys(value, ["items", "next_cursor"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isTeamProjection) &&
    (value.next_cursor === undefined || validCursor(value.next_cursor));
}

function exactRecord(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return isRecord(value) && Object.keys(value).length === keys.length && hasOnlyKeys(value, keys);
}

function isSecuritySettings(value: unknown): value is SecuritySettings {
  if (!exactRecord(value, ["mfa", "bff_session", "csrf", "esign", "otp"]) ||
    !exactRecord(value.mfa, ["required", "provider", "required_assurance_level"]) ||
    !exactRecord(value.bff_session, ["ttl_seconds", "cookie_http_only", "cookie_secure", "cookie_same_site"]) ||
    !exactRecord(value.csrf, ["exact_origin_required", "double_submit_token_required"]) ||
    !exactRecord(value.esign, ["maximum_session_ttl_seconds", "fake_adapter_allowed_in_production"]) ||
    !exactRecord(value.otp, ["plaintext_storage_allowed", "server_classification_required"])) return false;
  return value.mfa.required === true && value.mfa.provider === "supabase_totp" &&
    value.mfa.required_assurance_level === "aal2" && value.bff_session.ttl_seconds === 28800 &&
    value.bff_session.cookie_http_only === true && value.bff_session.cookie_secure === true &&
    value.bff_session.cookie_same_site === "strict" && value.csrf.exact_origin_required === true &&
    value.csrf.double_submit_token_required === true && value.esign.maximum_session_ttl_seconds === 28800 &&
    value.esign.fake_adapter_allowed_in_production === false && value.otp.plaintext_storage_allowed === false &&
    value.otp.server_classification_required === true;
}

function isIntegrationProjection(value: unknown): value is IntegrationProjection {
  return isRecord(value) && hasOnlyKeys(value, ["kind", "name", "status", "scope", "last_verified_at", "updated_at"]) &&
    safeResponseString(value.kind, 1, 64) && safeResponseString(value.name, 1, 256) &&
    safeResponseString(value.status, 1, 64) && safeResponseString(value.scope, 1, 128) &&
    optionalNullableDate(value.last_verified_at) && validDateValue(value.updated_at) &&
    !("secret" in value) && !("secret_ref" in value) && !("token" in value) && !("credentials" in value);
}

function isIntegrationSettings(value: unknown): value is IntegrationSettings {
  return exactRecord(value, ["items"]) && Array.isArray(value.items) &&
    value.items.length <= 200 && value.items.every(isIntegrationProjection);
}

function validOptionalTimestamp(value: unknown): boolean {
  return value === undefined || value === null || validRFC3339(value);
}

function validSafeStringList(value: unknown, minimum: number, maximum: number, maxLength: number): value is string[] {
  return Array.isArray(value) && value.length >= minimum && value.length <= maximum &&
    value.every((item) => safeOpaqueInput(item, 1, maxLength)) && new Set(value).size === value.length;
}

function isMoney(value: unknown): value is Money {
  return isRecord(value) && typeof value.amount === "string" &&
    /^-?[0-9]+(\.[0-9]{1,6})?$/.test(value.amount) &&
    typeof value.currency === "string" && /^[A-Z]{3}$/.test(value.currency);
}

function isMinorMoney(value: unknown): value is MinorMoney {
  return isRecord(value) && typeof value.amount_minor === "string" && /^[0-9]+$/.test(value.amount_minor) &&
    typeof value.currency === "string" && /^[A-Z]{3}$/.test(value.currency);
}

function hasOnlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return Object.keys(value).every((key) => allowedSet.has(key));
}

function safeResponseString(value: unknown, minimum: number, maximum: number): value is string {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum && !value.includes("\0");
}

function validCursor(value: unknown): value is string {
  return typeof value === "string" && value.length >= 65 && value.length <= 768 &&
    /^[A-Za-z0-9._-]+$/.test(value);
}

function validSuppressionCursor(value: unknown): value is string {
  return typeof value === "string" && value.length >= 65 && value.length <= 512 &&
    /^[A-Za-z0-9._-]+$/.test(value);
}

function validDateValue(value: unknown): value is string {
  return typeof value === "string" && validDateTime(value);
}

function safePositiveInteger(value: unknown, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= maximum;
}

function safeSignedInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function nullablePositiveInteger(value: unknown): boolean {
  return value === undefined || value === null || safePositiveInteger(value, Number.MAX_SAFE_INTEGER);
}

function optionalNullableSignedInteger(value: unknown): boolean {
  return value === undefined || value === null || safeSignedInteger(value);
}

function optionalUUID(value: unknown): boolean {
  return value === undefined || (typeof value === "string" && UUID_PATTERN.test(value));
}

function nullableUUID(value: unknown): boolean {
  return value === undefined || value === null || (typeof value === "string" && UUID_PATTERN.test(value));
}

function optionalNullableDate(value: unknown): boolean {
  return value === undefined || value === null || validDateValue(value);
}

function optionalNullableHash(value: unknown): boolean {
  return value === undefined || value === null || (typeof value === "string" && /^[0-9a-f]{64}$/.test(value));
}

function nullableResponseString(value: unknown, maximum: number): boolean {
  return value === undefined || value === null || safeResponseString(value, 0, maximum);
}

function isBoundedJSONObject(value: unknown, maxProperties: number): value is Readonly<Record<string, unknown>> {
  return isRecord(value) && Object.keys(value).length <= maxProperties;
}

function safeIdentifier(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value);
}

function safeCount(value: unknown, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= maximum;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  return isRecord(value) && (value.error === undefined || isRecord(value.error));
}

function isAmbiguousMutationHTTPError(status: number, envelope?: ErrorEnvelope): boolean {
  return status >= 500 && (
    envelope?.error?.retryable === true || status === 502 || status === 503 || status === 504
  );
}
function safeToken(value: unknown): string | undefined {
  return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value)
    ? value
    : undefined;
}
