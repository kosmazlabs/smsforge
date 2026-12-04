import { Suspense, lazy, type ReactElement } from "react";
import { Navigate, createBrowserRouter } from "react-router-dom";

import { AppShell } from "../components/AppShell";
import { useLocale } from "../i18n";
import type { TenantSession } from "../features/onboarding/api-client";
import type { SendGateSnapshot } from "../features/operations/QuickSendPage";
import type { PlatformSession } from "../features/operations/contract-client";
import { DashboardPage } from "../pages/DashboardPage";
import { LoginPage } from "../pages/LoginPage";
import { NotFoundPage } from "../pages/NotFoundPage";
import { buildRoute, routeManifest, type RouteManifestEntry } from "./manifest";

const ContactsPage = lazy(() => import("../features/contacts/ContactsPage")
  .then((module) => ({ default: module.ContactsPage })));
const ImportsPage = lazy(() => import("../features/contacts/ImportsPage")
  .then((module) => ({ default: module.ImportsPage })));
const ListsPage = lazy(() => import("../features/contacts/ListsPage")
  .then((module) => ({ default: module.ListsPage })));
const OnboardingPage = lazy(() => import("../features/onboarding/OnboardingPage")
  .then((module) => ({ default: module.OnboardingPage })));
const SenderHeadersPage = lazy(() => import("../features/onboarding/SenderApprovalsPage")
  .then((module) => ({ default: module.SenderHeadersPage })));
const DomainsPage = lazy(() => import("../features/onboarding/SenderApprovalsPage")
  .then((module) => ({ default: module.DomainsPage })));
const QuickSendPage = lazy(() => import("../features/operations/QuickSendPage")
  .then((module) => ({ default: module.QuickSendPage })));
const RouteModulePage = lazy(() => import("../features/operations/RouteModulePage")
  .then((module) => ({ default: module.RouteModulePage })));

export function RouteLoadingFallback() {
  const { locale } = useLocale();
  return (
    <div
      className="operations-state state-loading"
      role="status"
      aria-live="polite"
      aria-busy="true"
      aria-atomic="true"
    >
      <strong>{locale === "tr" ? "Sayfa yükleniyor…" : "Loading page..."}</strong>
    </div>
  );
}

function routeContent(route: RouteManifestEntry, options: AppRouterOptions): ReactElement {
  switch (route.component) {
    case "login":
      return <LoginPage />;
    case "dashboard":
      return <DashboardPage />;
    case "onboarding":
      return <OnboardingPage />;
    case "contacts":
      return <ContactsPage />;
    case "contact-lists":
      return <ListsPage />;
    case "contact-imports":
      return <ImportsPage />;
    case "sender-headers":
      return <SenderHeadersPage />;
    case "domains":
      return <DomainsPage />;
    case "quick-send":
      return <QuickSendPage {...(options.sendGate === undefined ? {} : { sendGate: options.sendGate })} />;
    case "operations":
      return (
        <RouteModulePage
          route={route}
          {...(options.authorizedPlatformSession === undefined
            ? {}
            : { platformSession: options.authorizedPlatformSession })}
          {...(options.platformFetcher === undefined
            ? {}
            : { platformFetcher: options.platformFetcher })}
        />
      );
  }
}

export interface AppRouterOptions {
  readonly authorizedTenantSession?: TenantSession;
  readonly tenantFetcher?: typeof fetch;
  readonly authorizedPlatformSession?: PlatformSession;
  readonly platformFetcher?: typeof fetch;
  readonly sendGate?: SendGateSnapshot;
}

function routeElement(
  route: RouteManifestEntry,
  options: AppRouterOptions,
): ReactElement {
  const content = (
    <Suspense fallback={<RouteLoadingFallback />}>
      {routeContent(route, options)}
    </Suspense>
  );
  if (route.component === "login") {
    return content;
  }

  if (route.scope === "public") {
    return (
      <main id="main-content" className="fatal-page" tabIndex={-1}>
        <div className="fatal-card">{content}</div>
      </main>
    );
  }

  return (
    <AppShell
      scope={route.scope === "platform" ? "platform" : "tenant"}
      {...(options.authorizedTenantSession === undefined
        ? {}
        : { authorizedTenantSession: options.authorizedTenantSession })}
      {...(options.tenantFetcher === undefined
        ? {}
        : { tenantFetcher: options.tenantFetcher })}
      {...(options.authorizedPlatformSession === undefined
        ? {}
        : { authorizedPlatformSession: options.authorizedPlatformSession })}
      {...(options.platformFetcher === undefined
        ? {}
        : { platformFetcher: options.platformFetcher })}
    >
      {content}
    </AppShell>
  );
}

export function createAppRouter(options: AppRouterOptions = {}) {
  return createBrowserRouter([
    {
      path: "/",
      element: <Navigate replace to={buildRoute("login", {})} />,
    },
    ...routeManifest.map((route) => ({
      path: route.path,
      element: routeElement(route, options),
    })),
    {
      path: "*",
      element: <NotFoundPage />,
    },
  ]);
}
