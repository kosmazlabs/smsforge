import type { RouteTitleKey } from "../i18n/route-titles";

export type TenantRole =
  | "owner"
  | "admin"
  | "campaign_manager"
  | "sender"
  | "compliance"
  | "reporter"
  | "finance"
  | "developer"
  | "reseller_manager";

export type PlatformRole =
  | "platform_owner"
  | "platform_admin"
  | "platform_operator"
  | "platform_compliance"
  | "platform_finance"
  | "platform_auditor"
  | "platform_incident_manager";

export type AppRole = TenantRole | PlatformRole;
export type RouteScope = "public" | "tenant" | "platform";
/**
 * A route's observable runtime depth, not a phase-completion claim.
 *
 * - write-backed: at least one primary route action reaches a real backend.
 * - mixed: live reads/writes exist, but one or more named actions stay absent.
 * - read-only: the rendered route intentionally exposes no mutation.
 * - fail-closed: the primary action is unavailable until its safe adapter exists.
 */
export type RouteMaturity = "write-backed" | "mixed" | "read-only" | "fail-closed";
export type RouteComponent =
  | "login"
  | "dashboard"
  | "operations"
  | "quick-send"
  | "onboarding"
  | "contacts"
  | "contact-lists"
  | "contact-imports"
  | "sender-headers"
  | "domains";

export interface RouteDefinition {
  readonly id: string;
  readonly path: `/${string}`;
  readonly titleKey: RouteTitleKey;
  readonly scope: RouteScope;
  readonly maturity: RouteMaturity;
  readonly component: RouteComponent;
  readonly allowedRoles: readonly AppRole[];
}

const tenantAll = [
  "owner", "admin", "campaign_manager", "sender", "compliance",
  "reporter", "finance", "developer", "reseller_manager",
] as const satisfies readonly TenantRole[];
const tenantAdmins = ["owner", "admin"] as const satisfies readonly TenantRole[];
const campaignWriters = [
  "owner", "admin", "campaign_manager", "sender",
] as const satisfies readonly TenantRole[];
const reportingRoles = [
  "owner", "admin", "campaign_manager", "compliance", "reporter", "finance",
] as const satisfies readonly TenantRole[];
const complianceRoles = ["owner", "admin", "compliance"] as const satisfies readonly TenantRole[];
const financeRoles = ["owner", "admin", "finance"] as const satisfies readonly TenantRole[];
const developerRoles = ["owner", "admin", "developer"] as const satisfies readonly TenantRole[];

const platformGeneral = [
  "platform_owner", "platform_admin", "platform_operator", "platform_compliance",
  "platform_finance", "platform_auditor", "platform_incident_manager",
] as const satisfies readonly PlatformRole[];
const platformOperations = [
  "platform_owner", "platform_admin", "platform_operator", "platform_incident_manager",
] as const satisfies readonly PlatformRole[];
const platformCompliance = [
  "platform_owner", "platform_admin", "platform_compliance", "platform_auditor",
] as const satisfies readonly PlatformRole[];
const platformFinance = [
  "platform_owner", "platform_admin", "platform_finance", "platform_auditor",
] as const satisfies readonly PlatformRole[];
const platformAdmins = [
  "platform_owner", "platform_admin",
] as const satisfies readonly PlatformRole[];

/**
 * Executable route inventory for SMSForge console.
 * allowedRoles controls client-side navigation visibility only; authoritative
 * authorization is enforced server-side in Go APIs and PostgreSQL RLS.
 */
export const routeManifest = [
  { id: "login", path: "/login", titleKey: "route.login", scope: "public", maturity: "write-backed", component: "login", allowedRoles: [] },
  { id: "auth-mfa", path: "/auth/mfa", titleKey: "route.authMfa", scope: "public", maturity: "write-backed", component: "operations", allowedRoles: [] },
  { id: "auth-esign", path: "/auth/esign", titleKey: "route.authEsign", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: complianceRoles },
  { id: "onboarding", path: "/onboarding", titleKey: "route.onboarding", scope: "tenant", maturity: "write-backed", component: "onboarding", allowedRoles: tenantAdmins },
  { id: "dashboard", path: "/dashboard", titleKey: "route.dashboard", scope: "tenant", maturity: "read-only", component: "dashboard", allowedRoles: tenantAll },
  { id: "quick-send", path: "/send/quick", titleKey: "route.quickSend", scope: "tenant", maturity: "write-backed", component: "quick-send", allowedRoles: campaignWriters },
  { id: "campaigns", path: "/campaigns", titleKey: "route.campaigns", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: campaignWriters },
  { id: "campaign-new", path: "/campaigns/new", titleKey: "route.campaignNew", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: campaignWriters },
  { id: "campaign-detail", path: "/campaigns/:id", titleKey: "route.campaignDetail", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: reportingRoles },
  { id: "templates", path: "/templates", titleKey: "route.templates", scope: "tenant", maturity: "mixed", component: "operations", allowedRoles: campaignWriters },
  { id: "contacts", path: "/contacts", titleKey: "route.contacts", scope: "tenant", maturity: "write-backed", component: "contacts", allowedRoles: [...campaignWriters, "compliance"] },
  { id: "lists", path: "/lists", titleKey: "route.lists", scope: "tenant", maturity: "write-backed", component: "contact-lists", allowedRoles: [...campaignWriters, "compliance"] },
  { id: "segments", path: "/segments", titleKey: "route.segments", scope: "tenant", maturity: "mixed", component: "operations", allowedRoles: [...campaignWriters, "compliance"] },
  { id: "imports", path: "/imports", titleKey: "route.imports", scope: "tenant", maturity: "write-backed", component: "contact-imports", allowedRoles: [...campaignWriters, "compliance"] },
  { id: "headers", path: "/headers", titleKey: "route.headers", scope: "tenant", maturity: "write-backed", component: "sender-headers", allowedRoles: complianceRoles },
  { id: "messages", path: "/messages", titleKey: "route.messages", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: reportingRoles },
  { id: "message-detail", path: "/messages/:id", titleKey: "route.messageDetail", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: reportingRoles },
  { id: "consents", path: "/consents", titleKey: "route.consents", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: complianceRoles },
  { id: "inbound", path: "/inbound", titleKey: "route.inbound", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: [...reportingRoles, "developer"] },
  { id: "otp", path: "/otp", titleKey: "route.otp", scope: "tenant", maturity: "fail-closed", component: "operations", allowedRoles: developerRoles },
  { id: "wallet", path: "/wallet", titleKey: "route.wallet", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: financeRoles },
  { id: "ledger", path: "/ledger", titleKey: "route.ledger", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: financeRoles },
  { id: "payments", path: "/payments", titleKey: "route.payments", scope: "tenant", maturity: "mixed", component: "operations", allowedRoles: financeRoles },
  { id: "invoices", path: "/invoices", titleKey: "route.invoices", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: financeRoles },
  { id: "delivery-reports", path: "/reports/delivery", titleKey: "route.deliveryReports", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: reportingRoles },
  { id: "cost-reports", path: "/reports/cost", titleKey: "route.costReports", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: reportingRoles },
  { id: "compliance-reports", path: "/reports/compliance", titleKey: "route.complianceReports", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: reportingRoles },
  { id: "audit-evidence", path: "/audit/evidence", titleKey: "route.auditEvidence", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: complianceRoles },
  { id: "api-keys", path: "/developers/api-keys", titleKey: "route.apiKeys", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: developerRoles },
  { id: "webhooks", path: "/developers/webhooks", titleKey: "route.webhooks", scope: "tenant", maturity: "mixed", component: "operations", allowedRoles: developerRoles },
  { id: "sandbox", path: "/developers/sandbox", titleKey: "route.sandbox", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: developerRoles },
  { id: "developer-docs", path: "/developers/docs", titleKey: "route.developerDocs", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: [...developerRoles, "reporter"] },
  { id: "smpp", path: "/developers/smpp", titleKey: "route.smpp", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: developerRoles },
  { id: "company-settings", path: "/settings/company", titleKey: "route.companySettings", scope: "tenant", maturity: "write-backed", component: "operations", allowedRoles: tenantAdmins },
  { id: "team-settings", path: "/settings/team", titleKey: "route.teamSettings", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: tenantAdmins },
  { id: "security-settings", path: "/settings/security", titleKey: "route.securitySettings", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: tenantAdmins },
  { id: "domain-settings", path: "/settings/domains", titleKey: "route.domainSettings", scope: "tenant", maturity: "write-backed", component: "domains", allowedRoles: [...tenantAdmins, "compliance"] },
  { id: "integration-settings", path: "/settings/integrations", titleKey: "route.integrationSettings", scope: "tenant", maturity: "read-only", component: "operations", allowedRoles: [...tenantAdmins, "developer"] },
  { id: "ops-overview", path: "/ops/overview", titleKey: "route.opsOverview", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformGeneral },
  { id: "ops-tenants", path: "/ops/tenants", titleKey: "route.opsTenants", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformGeneral },
  { id: "ops-tenant-detail", path: "/ops/tenants/:id", titleKey: "route.opsTenantDetail", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformGeneral },
  { id: "ops-onboarding", path: "/ops/onboarding", titleKey: "route.opsOnboarding", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-header-reviews", path: "/ops/header-reviews", titleKey: "route.opsHeaderReviews", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-content-reviews", path: "/ops/content-reviews", titleKey: "route.opsContentReviews", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-iys", path: "/ops/iys", titleKey: "route.opsIys", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-kep", path: "/ops/kep", titleKey: "route.opsKep", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-esign", path: "/ops/esign", titleKey: "route.opsEsign", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-providers", path: "/ops/providers", titleKey: "route.opsProviders", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-routes", path: "/ops/routes", titleKey: "route.opsRoutes", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-traffic", path: "/ops/traffic", titleKey: "route.opsTraffic", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-queues", path: "/ops/queues", titleKey: "route.opsQueues", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-dlq", path: "/ops/dlq", titleKey: "route.opsDlq", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-pricing", path: "/ops/pricing", titleKey: "route.opsPricing", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformFinance },
  { id: "ops-taxes", path: "/ops/taxes", titleKey: "route.opsTaxes", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformFinance },
  { id: "ops-payments", path: "/ops/payments", titleKey: "route.opsPayments", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformFinance },
  { id: "ops-invoices", path: "/ops/invoices", titleKey: "route.opsInvoices", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformFinance },
  { id: "ops-settlements", path: "/ops/settlements", titleKey: "route.opsSettlements", scope: "platform", maturity: "write-backed", component: "operations", allowedRoles: platformFinance },
  { id: "ops-audit", path: "/ops/audit", titleKey: "route.opsAudit", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: ["platform_owner", "platform_admin", "platform_auditor"] },
  { id: "ops-evidence", path: "/ops/evidence", titleKey: "route.opsEvidence", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformCompliance },
  { id: "ops-incidents", path: "/ops/incidents", titleKey: "route.opsIncidents", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformOperations },
  { id: "ops-system", path: "/ops/system", titleKey: "route.opsSystem", scope: "platform", maturity: "read-only", component: "operations", allowedRoles: platformAdmins },
] as const satisfies readonly RouteDefinition[];

export type RouteManifestEntry = (typeof routeManifest)[number];
export type RouteId = RouteManifestEntry["id"];
export type RoutePath = RouteManifestEntry["path"];

type PathForId<Id extends RouteId> =
  Extract<RouteManifestEntry, { readonly id: Id }>["path"];
type ExtractPathParameter<Path extends string> =
  Path extends `${string}:${infer Parameter}/${infer Rest}`
    ? Parameter | ExtractPathParameter<`/${Rest}`>
    : Path extends `${string}:${infer Parameter}`
      ? Parameter
      : never;

export type RouteParameters<Id extends RouteId> =
  [ExtractPathParameter<PathForId<Id>>] extends [never]
    ? Record<string, never>
    : Record<ExtractPathParameter<PathForId<Id>>, string>;

export function getRouteById<Id extends RouteId>(
  id: Id,
): Extract<RouteManifestEntry, { readonly id: Id }> {
  const route = routeManifest.find((candidate) => candidate.id === id);
  if (route === undefined) {
    throw new Error("Unknown route ID: " + id);
  }

  return route as Extract<RouteManifestEntry, { readonly id: Id }>;
}

export function buildRoute<Id extends RouteId>(
  id: Id,
  parameters: RouteParameters<Id>,
): string {
  let path: string = getRouteById(id).path;
  for (const [name, value] of Object.entries(parameters)) {
    path = path.replace(":" + name, encodeURIComponent(value));
  }

  if (path.includes(":")) {
    throw new Error("Missing route parameter: " + path);
  }

  return path;
}
