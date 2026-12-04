import { useState, type PropsWithChildren } from "react";
import { NavLink, useNavigate, type NavLinkRenderProps } from "react-router-dom";

import { useRuntimeConfig } from "../config/runtime-config-context";
import {
  AuthorizedTenantProvider,
  useTenantSessionState,
} from "../features/onboarding/tenant-session-context";
import type { TenantSession } from "../features/onboarding/api-client";
import type { PlatformSession } from "../features/operations/contract-client";
import {
  AuthorizedPlatformProvider,
  usePlatformSessionState,
} from "../features/operations/platform-session-context";
import { logoutBrowserSession } from "../features/auth/browser-auth";
import { useLocale, type TranslationKey } from "../i18n";
import { buildRoute, getRouteById, type RouteId } from "../routes/manifest";

interface NavItem {
  readonly labelKey: TranslationKey;
  readonly routeId: RouteId;
}

const primaryNavigation = [
  { labelKey: "nav.onboarding", routeId: "onboarding" },
  { labelKey: "nav.dashboard", routeId: "dashboard" },
  { labelKey: "nav.quickSend", routeId: "quick-send" },
  { labelKey: "nav.campaigns", routeId: "campaigns" },
  { labelKey: "nav.templates", routeId: "templates" },
  { labelKey: "nav.contacts", routeId: "contacts" },
  { labelKey: "nav.lists", routeId: "lists" },
  { labelKey: "nav.segments", routeId: "segments" },
  { labelKey: "nav.imports", routeId: "imports" },
  { labelKey: "nav.headers", routeId: "headers" },
  { labelKey: "nav.messages", routeId: "messages" },
  { labelKey: "nav.consents", routeId: "consents" },
  { labelKey: "nav.inbound", routeId: "inbound" },
  { labelKey: "nav.otp", routeId: "otp" },
  { labelKey: "nav.wallet", routeId: "wallet" },
  { labelKey: "nav.ledger", routeId: "ledger" },
  { labelKey: "nav.payments", routeId: "payments" },
  { labelKey: "nav.invoices", routeId: "invoices" },
  { labelKey: "nav.reports", routeId: "delivery-reports" },
  { labelKey: "nav.costReports", routeId: "cost-reports" },
  { labelKey: "nav.complianceReports", routeId: "compliance-reports" },
  { labelKey: "nav.auditEvidence", routeId: "audit-evidence" },
  { labelKey: "nav.developers", routeId: "developer-docs" },
  { labelKey: "nav.apiKeys", routeId: "api-keys" },
  { labelKey: "nav.webhooks", routeId: "webhooks" },
  { labelKey: "nav.sandbox", routeId: "sandbox" },
  { labelKey: "nav.smpp", routeId: "smpp" },
  { labelKey: "nav.companySettings", routeId: "company-settings" },
  { labelKey: "nav.teamSettings", routeId: "team-settings" },
  { labelKey: "nav.securitySettings", routeId: "security-settings" },
  { labelKey: "nav.domainSettings", routeId: "domain-settings" },
  { labelKey: "nav.integrationSettings", routeId: "integration-settings" },
] as const satisfies readonly NavItem[];

const platformNavigation = [
  { labelKey: "nav.opsOverview", routeId: "ops-overview" },
  { labelKey: "nav.opsTenants", routeId: "ops-tenants" },
  { labelKey: "nav.opsOnboarding", routeId: "ops-onboarding" },
  { labelKey: "nav.opsHeaderReviews", routeId: "ops-header-reviews" },
  { labelKey: "nav.opsContentReviews", routeId: "ops-content-reviews" },
  { labelKey: "nav.opsIys", routeId: "ops-iys" },
  { labelKey: "nav.opsKep", routeId: "ops-kep" },
  { labelKey: "nav.opsEsign", routeId: "ops-esign" },
  { labelKey: "nav.opsProviders", routeId: "ops-providers" },
  { labelKey: "nav.opsRoutes", routeId: "ops-routes" },
  { labelKey: "nav.opsTraffic", routeId: "ops-traffic" },
  { labelKey: "nav.opsQueues", routeId: "ops-queues" },
  { labelKey: "nav.opsDlq", routeId: "ops-dlq" },
  { labelKey: "nav.opsPricing", routeId: "ops-pricing" },
  { labelKey: "nav.opsTaxes", routeId: "ops-taxes" },
  { labelKey: "nav.opsPayments", routeId: "ops-payments" },
  { labelKey: "nav.opsInvoices", routeId: "ops-invoices" },
  { labelKey: "nav.opsSettlements", routeId: "ops-settlements" },
  { labelKey: "nav.opsAudit", routeId: "ops-audit" },
  { labelKey: "nav.opsEvidence", routeId: "ops-evidence" },
  { labelKey: "nav.opsIncidents", routeId: "ops-incidents" },
  { labelKey: "nav.opsSystem", routeId: "ops-system" },
] as const satisfies readonly NavItem[];

export interface AppShellProps extends PropsWithChildren {
  readonly scope?: "tenant" | "platform";
  readonly authorizedTenantSession?: TenantSession;
  readonly tenantFetcher?: typeof fetch;
  readonly authorizedPlatformSession?: PlatformSession;
  readonly platformFetcher?: typeof fetch;
}

export function AppShell({
  authorizedTenantSession,
  authorizedPlatformSession,
  children,
  scope = "tenant",
  tenantFetcher,
  platformFetcher,
}: AppShellProps) {
  if (scope === "platform") {
    return (
      <AuthorizedPlatformProvider
        {...(authorizedPlatformSession === undefined
          ? {}
          : { initialSession: authorizedPlatformSession })}
        {...(platformFetcher === undefined ? {} : { fetcher: platformFetcher })}
      >
        <PlatformAppShellLayout>{children}</PlatformAppShellLayout>
      </AuthorizedPlatformProvider>
    );
  }
  return (
    <AuthorizedTenantProvider
      {...(authorizedTenantSession === undefined
        ? {}
        : { initialSession: authorizedTenantSession })}
      {...(tenantFetcher === undefined ? {} : { fetcher: tenantFetcher })}
    >
      <TenantAppShellLayout>{children}</TenantAppShellLayout>
    </AuthorizedTenantProvider>
  );
}

function PlatformAppShellLayout({ children }: PropsWithChildren) {
  const { state } = usePlatformSessionState();
  const { t } = useLocale();
  return (
    <AppShellLayout
      scope="platform"
      scopeLabel={state.status === "ready"
        ? t("app.platformScopeReady")
        : state.status === "loading"
          ? t("app.platformScopeLoading")
          : t("app.platformScopeDenied")}
      {...(state.status === "ready" ? { roles: state.session.roles } : {})}
    >
      {children}
    </AppShellLayout>
  );
}

function TenantAppShellLayout({ children }: PropsWithChildren) {
  const config = useRuntimeConfig();
  const navigate = useNavigate();
  const { t } = useLocale();
  const { fetcher, state } = useTenantSessionState();
  const [logoutState, setLogoutState] = useState<"idle" | "submitting" | "error">("idle");
  const tenantLabel = state.status === "ready"
    ? `…${state.session.tenantId.slice(-8)}`
    : state.status === "loading"
      ? t("app.tenantScopeLoading")
      : t("app.tenantScopeDenied");

  async function logout() {
    if (state.status !== "ready" || logoutState === "submitting") return;
    setLogoutState("submitting");
    try {
      await logoutBrowserSession(config.apiBaseUrl, state.session.csrfToken ?? "", fetcher);
      navigate(buildRoute("login", {}), { replace: true });
    } catch {
      setLogoutState("error");
    }
  }

  return (
    <AppShellLayout
      scope="tenant"
      scopeLabel={tenantLabel}
      {...(state.status === "ready" ? { onLogout: logout, logoutState } : {})}
      {...(state.status !== "ready" || state.session.roles === undefined
        ? {}
        : { roles: state.session.roles })}
    >
      {children}
    </AppShellLayout>
  );
}

function AppShellLayout({
  children,
  roles,
  scope,
  scopeLabel,
  onLogout,
  logoutState = "idle",
}: PropsWithChildren<{
  readonly roles?: readonly string[];
  readonly scope: "tenant" | "platform";
  readonly scopeLabel: string;
  readonly onLogout?: () => void;
  readonly logoutState?: "idle" | "submitting" | "error";
}>) {
  const config = useRuntimeConfig();
  const { locale, setLocale, t } = useLocale();
  const navigation = scope === "platform" ? platformNavigation : primaryNavigation;
  const visibleNavigation = roles === undefined || roles.length === 0
    ? navigation
    : navigation.filter((item) =>
        (getRouteById(item.routeId).allowedRoles as readonly string[])
          .some((role) => roles.includes(role)),
      );

  return (
    <div className="app-frame">
      <a className="skip-link" href="#main-content">
        {t("app.skipToContent")}
      </a>

      <header className="topbar">
        <div className="brand" aria-label={t("app.name")}>
          <span className="brand-mark" aria-hidden="true">S</span>
          <span>{t("app.name")}</span>
        </div>

        <dl className="topbar-status" aria-label={locale === "tr" ? "Hesap ve sistem özeti" : "Account and system summary"}>
          <div>
            <dt>{scope === "platform" ? (locale === "tr" ? "Kapsam" : "Scope") : t("app.tenant")}</dt>
            <dd>{scopeLabel}</dd>
          </div>
          <div>
            <dt>{scope === "platform" ? (locale === "tr" ? "Roller" : "Roles") : t("app.balance")}</dt>
            <dd>
              {scope === "platform"
                ? roles?.join(", ") || (locale === "tr" ? "Doğrulanmadı" : "Unverified")
                : t("app.balanceUnknown")}
            </dd>
          </div>
          <div>
            <dt>{scope === "platform" ? (locale === "tr" ? "Hassas işlem" : "Sensitive actions") : t("app.esign")}</dt>
            <dd>
              {scope === "platform"
                ? (locale === "tr" ? "Dört göz gerekli" : "Four-eyes required")
                : t("app.esignUnknown")}
            </dd>
          </div>
          <div>
            <dt>{t("app.systemStatus")}</dt>
            <dd><span className="status-dot" aria-hidden="true" />{t("app.systemStatusUnknown")}</dd>
          </div>
        </dl>

        <div className="topbar-actions">
          <div className="locale-switch" role="group" aria-label={t("app.language")}>
            <button
              type="button"
              className={locale === "en" ? "locale-button is-active" : "locale-button"}
              aria-pressed={locale === "en"}
              onClick={() => setLocale("en")}
            >
              EN
            </button>
            <button
              type="button"
              className={locale === "tr" ? "locale-button is-active" : "locale-button"}
              aria-pressed={locale === "tr"}
              onClick={() => setLocale("tr")}
            >
              TR
            </button>
          </div>

          {onLogout !== undefined && (
            <div>
              <button
                className="secondary-button"
                type="button"
                onClick={onLogout}
                disabled={logoutState === "submitting"}
              >
                {logoutState === "submitting" ? t("app.signingOut") : t("app.signOut")}
              </button>
              {logoutState === "error" && (
                <p className="form-error" role="alert">{t("app.signOutError")}</p>
              )}
            </div>
          )}
        </div>
      </header>

      <div className="app-grid">
        <aside className="sidebar">
          <div className="environment-chip">
            <span>{t("app.environment")}</span>
            <strong>{config.environment}</strong>
          </div>
          <nav aria-label={t("nav.primary")}>
            <ul className="nav-list">
              {visibleNavigation.map((item) => (
                <li key={item.routeId}>
                  <NavLink
                    className={({ isActive }: NavLinkRenderProps) => isActive ? "nav-link is-active" : "nav-link"}
                    to={buildRoute(item.routeId, {})}
                  >
                    {t(item.labelKey)}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
        </aside>

        <main id="main-content" className="main-content" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}
