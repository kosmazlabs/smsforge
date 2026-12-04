import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";

import { useRuntimeConfig } from "../../config/runtime-config-context";
import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import { translateRouteTitle } from "../../i18n/route-titles";
import type { RouteManifestEntry, RouteMaturity } from "../../routes/manifest";
import { MFAWorkspace } from "../auth/MFAWorkspace";
import type { TenantSession } from "../onboarding/api-client";
import { useTenantSessionState } from "../onboarding/tenant-session-context";
import {
  ContractApiError,
  ContractClient,
  MESSAGE_STATES,
  type AdminReviewRequest,
  type MessageEvent,
  type MessageProjection,
  type MessageState,
  type PlatformSession,
} from "./contract-client";
import {
  getLocalizedModule,
  type ModuleDefinition,
  type OperationalRouteId,
} from "./module-catalog";
import {
  APIKeysWorkspace,
  DeveloperDocsWorkspace,
  SandboxWorkspace,
  SMPPWorkspace,
  WebhooksWorkspace,
} from "./DeveloperWorkspaces";
import {
  CustomerWorkspace,
  isCustomerWorkspaceRoute,
} from "./CustomerWorkspaces";
import {
  CampaignDetailWorkspace,
  CampaignNewWorkspace,
  CampaignsWorkspace,
  ConsentsWorkspace,
  SegmentsWorkspace,
  TemplatesWorkspace,
} from "./Phase4Workspaces";
import {
  AdminPricingWorkspace,
  AdminSettlementsWorkspace,
  AdminTaxesWorkspace,
  InvoicesWorkspace,
  LedgerWorkspace,
  PaymentsWorkspace,
  ReportWorkspace,
  WalletWorkspace,
} from "./Phase5Workspaces";
import {
  isLivePlatformOpsRoute,
  PlatformOpsWorkspace,
} from "./PlatformOpsWorkspaces";
import { usePlatformSessionState } from "./platform-session-context";

export interface RouteModulePageProps {
  readonly route: RouteManifestEntry;
  readonly platformSession?: PlatformSession;
  readonly platformFetcher?: typeof fetch;
}

interface AccessSession {
  readonly permissions: readonly string[];
  readonly roles?: readonly string[];
}

function getRouteMaturityText(maturity: RouteMaturity, locale: SupportedLocale): string {
  switch (maturity) {
    case "write-backed":
      return pickLocale(
        "At least one primary action is backed by the live backend; this does not mean every action on the screen is complete.",
        "En az bir ana işlem canlı backend'e bağlıdır; bu, ekranın bütünüyle tamamlandığı anlamına gelmez.",
        locale,
      );
    case "mixed":
      return pickLocale(
        "Live operations are available, while some actions on this screen are missing, read-only, or safely disabled.",
        "Canlı işlemler vardır; ancak bu ekrandaki bazı işlemler eksik, salt-okunur veya güvenli biçimde kapalıdır.",
        locale,
      );
    case "read-only":
      return pickLocale(
        "This screen displays live data read-only and does not perform mutations.",
        "Bu ekran gerçek veriyi salt-okunur gösterir ve mutasyon üretmez.",
        locale,
      );
    case "fail-closed":
      return pickLocale(
        "The primary action on this screen remains closed until the required secure backend adapter is ready.",
        "Bu ekranın ana işlemi gerekli güvenli backend adaptörü hazır olana kadar kapalıdır.",
        locale,
      );
  }
}

export function hasModuleAccess(
  route: RouteManifestEntry,
  definition: ModuleDefinition,
  session: AccessSession,
): boolean {
  const roleAllowed = session.roles === undefined || session.roles.length === 0
    ? true
    : session.roles.some((role) => route.allowedRoles.includes(role as never));
  const permissionAllowed = definition.requiredPermissions.length === 0 ||
    definition.requiredPermissions.some((permission) => session.permissions.includes(permission));
  return roleAllowed && permissionAllowed;
}

export function RouteModulePage({
  route,
  platformSession,
  platformFetcher = globalThis.fetch,
}: RouteModulePageProps) {
  const { locale } = useLocale();
  const definition = getLocalizedModule(route.id as OperationalRouteId, locale);
  if (route.scope === "public") {
    return <PublicModule route={route} definition={definition} />;
  }
  if (route.scope === "platform") {
    if (platformSession === undefined) {
      return <PlatformContextModule route={route} definition={definition} />;
    }
    return (
      <AuthorizedModule
        route={route}
        definition={definition}
        session={platformSession}
        fetcher={platformFetcher}
      />
    );
  }
  return <TenantModule route={route} definition={definition} />;
}

function PlatformContextModule({
  route,
  definition,
}: {
  readonly route: RouteManifestEntry;
  readonly definition: ModuleDefinition;
}) {
  const { l } = useLocale();
  const { fetcher, state } = usePlatformSessionState();
  if (state.status === "loading") {
    return <ModuleFrame route={route} definition={definition}><DataStatePanel state="loading" /></ModuleFrame>;
  }
  if (state.status === "error") {
    return (
      <ModuleFrame route={route} definition={definition}>
        <DataStatePanel
          state={state.code === "platform_permission_missing" ? "permission" : "error"}
          detail={l(
            `Platform session could not be loaded. Error code: ${state.code}`,
            `Platform oturumu yüklenemedi. Hata kodu: ${state.code}`,
          )}
        />
      </ModuleFrame>
    );
  }
  return <AuthorizedModule route={route} definition={definition} session={state.session} fetcher={fetcher} />;
}

function TenantModule({ route, definition }: { readonly route: RouteManifestEntry; readonly definition: ModuleDefinition }) {
  const { l } = useLocale();
  const { fetcher, state } = useTenantSessionState();
  if (state.status === "loading") {
    return (
      <ModuleFrame route={route} definition={definition}>
        <DataStatePanel state="loading" />
      </ModuleFrame>
    );
  }
  if (state.status === "error") {
    return (
      <ModuleFrame route={route} definition={definition}>
        <DataStatePanel
          state="error"
          detail={l(
            "Authorized company context could not be loaded; please try again.",
            "Yetkili firma bağlamı alınamadı; yeniden deneyin.",
          )}
        />
      </ModuleFrame>
    );
  }
  return <AuthorizedModule route={route} definition={definition} session={state.session} fetcher={fetcher} />;
}

function AuthorizedModule({
  route,
  definition,
  session,
  fetcher,
}: {
  readonly route: RouteManifestEntry;
  readonly definition: ModuleDefinition;
  readonly session: TenantSession | PlatformSession;
  readonly fetcher: typeof fetch;
}) {
  const { l } = useLocale();
  const config = useRuntimeConfig();
  const client = useMemo(
    () => new ContractClient({ baseUrl: config.apiBaseUrl, session, fetcher }),
    [config.apiBaseUrl, fetcher, session],
  );
  if (!hasModuleAccess(route, definition, session)) {
    return (
      <ModuleFrame route={route} definition={definition}>
        <DataStatePanel
          state="permission"
          detail={l(
            "The required role or permission for this module is missing from the server session.",
            "Bu modül için gereken rol veya permission sunucu oturumunda bulunmuyor.",
          )}
        />
      </ModuleFrame>
    );
  }
  const impersonationRoute = route.id === "ops-tenant-detail";
  const livePlatformOps = isLivePlatformOpsRoute(route.id);
  const liveCustomerWorkspace = isCustomerWorkspaceRoute(route.id);
  return (
    <ModuleFrame route={route} definition={definition}>
      {livePlatformOps ? (
        <PlatformOpsWorkspace client={client} routeId={route.id} />
      ) : liveCustomerWorkspace ? (
        <CustomerWorkspace client={client} routeId={route.id} />
      ) : route.id === "messages" ? (
        <MessageCollectionWorkspace client={client} />
      ) : route.id === "message-detail" ? (
        <MessageDetailWorkspace client={client} />
      ) : route.id === "templates" ? (
        <TemplatesWorkspace client={client} />
      ) : route.id === "segments" ? (
        <SegmentsWorkspace client={client} />
      ) : route.id === "campaigns" ? (
        <CampaignsWorkspace client={client} />
      ) : route.id === "campaign-new" ? (
        <CampaignNewWorkspace client={client} />
      ) : route.id === "campaign-detail" ? (
        <CampaignDetailWorkspace client={client} />
      ) : route.id === "consents" ? (
        <ConsentsWorkspace client={client} />
      ) : route.id === "wallet" ? (
        <WalletWorkspace client={client} />
      ) : route.id === "ledger" ? (
        <LedgerWorkspace client={client} />
      ) : route.id === "payments" ? (
        <PaymentsWorkspace client={client} />
      ) : route.id === "invoices" ? (
        <InvoicesWorkspace client={client} />
      ) : route.id === "delivery-reports" ? (
        <ReportWorkspace client={client} initialCode="delivery" />
      ) : route.id === "cost-reports" ? (
        <ReportWorkspace client={client} initialCode="cost" />
      ) : route.id === "compliance-reports" ? (
        <ReportWorkspace client={client} initialCode="compliance" />
      ) : route.id === "ops-pricing" ? (
        <AdminPricingWorkspace client={client} />
      ) : route.id === "ops-taxes" ? (
        <AdminTaxesWorkspace client={client} />
      ) : route.id === "ops-payments" ? (
        <PaymentsWorkspace client={client} admin />
      ) : route.id === "ops-invoices" ? (
        <InvoicesWorkspace client={client} admin />
      ) : route.id === "ops-settlements" ? (
        <AdminSettlementsWorkspace client={client} />
      ) : route.id === "api-keys" ? (
        <APIKeysWorkspace client={client} />
      ) : route.id === "webhooks" ? (
        <WebhooksWorkspace client={client} />
      ) : route.id === "sandbox" ? (
        <SandboxWorkspace client={client} />
      ) : route.id === "developer-docs" ? (
        <DeveloperDocsWorkspace />
      ) : route.id === "smpp" ? (
        <SMPPWorkspace client={client} />
      ) : definition.mode === "collection" ? (
        <CollectionWorkspace definition={definition} />
      ) : (
        <WorkflowWorkspace route={route} definition={definition} />
      )}
      {!livePlatformOps && !liveCustomerWorkspace && definition.adminReview !== undefined && (
        <AdminReviewPanel client={client} kind={definition.adminReview} />
      )}
      {!livePlatformOps && !liveCustomerWorkspace && definition.dangerousAction !== undefined && (
        <DangerousActionPanel
          action={definition.dangerousAction}
          impersonation={impersonationRoute}
        />
      )}
      {definition.mode === "documentation" && route.id !== "sandbox" && route.id !== "developer-docs" && (
        <DocumentationPanel routeId={route.id} apiBaseUrl={config.apiBaseUrl} />
      )}
    </ModuleFrame>
  );
}

function MessageCollectionWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawState = searchParams.get("state") ?? "";
  const cursor = searchParams.get("cursor") ?? undefined;
  const selectedState = MESSAGE_STATES.includes(rawState as MessageState)
    ? rawState as MessageState
    : undefined;
  const [filterState, setFilterState] = useState(rawState);
  const [result, setResult] = useState<{
    readonly status: "loading" | "ready" | "error";
    readonly items: readonly MessageProjection[];
    readonly nextCursor?: string;
    readonly code?: string;
  }>({ status: "loading", items: [] });

  useEffect(() => {
    const controller = new AbortController();
    setResult({ status: "loading", items: [] });
    client.listMessages({ limit: 50, ...(selectedState === undefined ? {} : { state: selectedState }), ...(cursor === undefined ? {} : { cursor }) }, controller.signal)
      .then((page) => setResult({
        status: "ready",
        items: page.items,
        ...(page.next_cursor === undefined ? {} : { nextCursor: page.next_cursor }),
      }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setResult({
            status: "error", items: [],
            code: error instanceof ContractApiError ? error.code : "message_query_unavailable",
          });
        }
      });
    return () => controller.abort();
  }, [client, cursor, selectedState]);

  function applyFilter(event: FormEvent) {
    event.preventDefault();
    const next = new URLSearchParams();
    if (MESSAGE_STATES.includes(filterState as MessageState)) next.set("state", filterState);
    setSearchParams(next, { replace: true });
  }

  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="message-filters-title">
        <h2 id="message-filters-title">{l("Message filters", "Mesaj filtreleri")}</h2>
        <form className="filter-grid" onSubmit={applyFilter}>
          <label htmlFor="message-state-filter">{l("Message state", "Mesaj durumu")}
            <select id="message-state-filter" value={filterState} onChange={(event) => setFilterState(event.target.value)}>
              <option value="">{l("All", "Tümü")}</option>
              {MESSAGE_STATES.map((state) => <option key={state} value={state}>{state}</option>)}
            </select>
          </label>
          <button className="secondary-button" type="submit">{l("Apply filters", "Filtreleri uygula")}</button>
        </form>
      </section>
      <section className="operations-card operations-full" aria-labelledby="message-results-title">
        <div className="operations-card-heading">
          <h2 id="message-results-title">{l("Message results", "Mesaj sonuçları")}</h2>
          <span className="status-pill">{l("Up to 50 records", "En fazla 50 kayıt")}</span>
        </div>
        {result.status === "loading" && <DataStatePanel state="loading" />}
        {result.status === "error" && (
          <DataStatePanel
            state="error"
            detail={l(
              `Error code: ${result.code ?? "message_query_unavailable"}`,
              `Hata kodu: ${result.code ?? "message_query_unavailable"}`,
            )}
          />
        )}
        {result.status === "ready" && result.items.length === 0 && <DataStatePanel state="empty" />}
        {result.status === "ready" && result.items.length > 0 && (
          <div className="table-scroll" tabIndex={0} aria-label={l("Message results table", "Mesaj sonuç tablosu")}>
            <table>
              <thead>
                <tr>
                  <th scope="col">{l("Message", "Mesaj")}</th>
                  <th scope="col">{l("Class", "Sınıf")}</th>
                  <th scope="col">{l("State", "Durum")}</th>
                  <th scope="col">{l("Segments", "Segment")}</th>
                  <th scope="col">{l("Amount", "Tutar")}</th>
                  <th scope="col">{l("Updated", "Güncellenme")}</th>
                </tr>
              </thead>
              <tbody>{result.items.map((message) => (
                <tr key={message.id}>
                  <td><Link to={`/messages/${encodeURIComponent(message.id)}`}><code>…{message.id.slice(-8)}</code></Link></td>
                  <td>{message.message_class}</td>
                  <td><span className="status-pill">{message.state}</span></td>
                  <td>{message.segments ?? "—"}</td>
                  <td>{message.quote === undefined ? "—" : `${message.quote.amount_minor} ${message.quote.currency}`}</td>
                  <td>{formatDateTime(message.updated_at, locale)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
        <nav className="cursor-nav" aria-label={l("Message result pages", "Mesaj sonuç sayfaları")}>
          <button
            className="secondary-button"
            type="button"
            disabled={cursor === undefined}
            onClick={() => setSearchParams(selectedState === undefined ? {} : { state: selectedState }, { replace: true })}
          >{l("First page", "İlk sayfa")}</button>
          <span>{cursor === undefined ? l("First page", "İlk sayfa") : `Cursor …${cursor.slice(-8)}`}</span>
          <button
            className="secondary-button"
            type="button"
            disabled={result.status !== "ready" || result.nextCursor === undefined}
            onClick={() => {
              if (result.nextCursor === undefined) return;
              setSearchParams({ ...(selectedState === undefined ? {} : { state: selectedState }), cursor: result.nextCursor });
            }}
          >{l("Next", "Sonraki")}</button>
        </nav>
      </section>
    </>
  );
}

function MessageDetailWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const { id = "" } = useParams();
  const [result, setResult] = useState<{
    readonly status: "loading" | "ready" | "error";
    readonly message?: MessageProjection;
    readonly events: readonly MessageEvent[];
    readonly code?: string;
  }>({ status: "loading", events: [] });

  useEffect(() => {
    const controller = new AbortController();
    setResult({ status: "loading", events: [] });
    Promise.all([
      client.getMessage(id, controller.signal),
      client.listMessageEvents(id, { limit: 200 }, controller.signal),
    ])
      .then(([message, events]) => setResult({ status: "ready", message, events: events.items }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setResult({
            status: "error", events: [],
            code: error instanceof ContractApiError ? error.code : "message_detail_unavailable",
          });
        }
      });
    return () => controller.abort();
  }, [client, id]);

  if (result.status === "loading") return <DataStatePanel state="loading" />;
  if (result.status === "error" || result.message === undefined) {
    return (
      <DataStatePanel
        state="error"
        detail={l(
          `Error code: ${result.code ?? "message_detail_unavailable"}`,
          `Hata kodu: ${result.code ?? "message_detail_unavailable"}`,
        )}
      />
    );
  }
  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="message-summary-title">
        <h2 id="message-summary-title">{l("Message summary", "Mesaj özeti")}</h2>
        <dl className="metric-grid">
          <div><dt>{l("ID", "Kimlik")}</dt><dd><code>{result.message.id}</code></dd></div>
          <div><dt>{l("State", "Durum")}</dt><dd>{result.message.state}</dd></div>
          <div><dt>{l("Version", "Sürüm")}</dt><dd>{result.message.state_version}</dd></div>
          <div><dt>{l("Class", "Sınıf")}</dt><dd>{result.message.message_class}</dd></div>
          <div><dt>{l("Segments", "Segment")}</dt><dd>{result.message.segments ?? "—"}</dd></div>
          <div><dt>{l("Provider", "Provider")}</dt><dd>{result.message.provider_id ?? l("Unassigned", "Atanmadı")}</dd></div>
          <div><dt>{l("Accepted", "Kabul")}</dt><dd>{formatDateTime(result.message.accepted_at, locale)}</dd></div>
          <div><dt>{l("Updated", "Güncelleme")}</dt><dd>{formatDateTime(result.message.updated_at, locale)}</dd></div>
        </dl>
      </section>
      <section className="operations-card operations-full" aria-labelledby="message-events-title">
        <h2 id="message-events-title">{l("Canonical state timeline", "Canonical durum zaman çizelgesi")}</h2>
        {result.events.length === 0 ? (
          <DataStatePanel
            state="empty"
            detail={l("No visible state events for this message.", "Bu mesaj için görünür durum olayı yok.")}
          />
        ) : (
          <ol className="documentation-steps">{result.events.map((event) => (
            <li key={event.id}>
              <strong>{event.from_state ?? l("START", "BAŞLANGIÇ")} → {event.to_state}</strong>
              {` · v${event.state_version} · ${formatDateTime(event.occurred_at, locale)}`}
              {event.reason_code === undefined ? "" : ` · ${event.reason_code}`}
            </li>
          ))}</ol>
        )}
      </section>
    </>
  );
}

function PublicModule({ route, definition }: { readonly route: RouteManifestEntry; readonly definition: ModuleDefinition }) {
  return (
    <ModuleFrame route={route} definition={definition}>
      {route.id === "auth-mfa" ? <MFAWorkspace /> : null}
    </ModuleFrame>
  );
}

function ModuleFrame({
  children,
  definition,
  route,
}: {
  readonly children: ReactNode;
  readonly definition: ModuleDefinition;
  readonly route: RouteManifestEntry;
}) {
  const { l, locale } = useLocale();
  const parameters = useParams();
  const dynamicId = parameters.id;
  return (
    <div className="operations-page" data-route-id={route.id}>
      <header className="operations-heading">
        <p className="eyebrow">{definition.eyebrow}</p>
        <h1>{translateRouteTitle(route.titleKey, locale)}</h1>
        <p className="page-description">{definition.description}</p>
        <p className={`route-maturity route-maturity-${route.maturity}`}>
          <strong>{l("Surface status:", "Yüzey durumu:")}</strong> {getRouteMaturityText(route.maturity, locale)}
        </p>
        {dynamicId !== undefined && (
          <p className="route-context">{l("Requested record:", "İstenen kayıt:")} <code>{safeDisplayId(dynamicId, locale)}</code></p>
        )}
      </header>
      <section className="operations-card operations-full" aria-labelledby={`${route.id}-capabilities`}>
        <h2 id={`${route.id}-capabilities`}>{l("Workflow on this screen", "Bu ekrandaki iş akışı")}</h2>
        <ul className="capability-list">
          {definition.capabilities.map((capability) => <li key={capability}>{capability}</li>)}
        </ul>
        {definition.eventChannels !== undefined && (
          <p className="event-note">
            {l(
              `Related AsyncAPI channels: ${definition.eventChannels.join(", ")}.`,
              `İlgili AsyncAPI kanalları: ${definition.eventChannels.join(", ")}.`,
            )}
          </p>
        )}
      </section>
      {children}
    </div>
  );
}

function CollectionWorkspace({ definition }: { readonly definition: ModuleDefinition }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState(searchParams.get("q") ?? "");
  const [status, setStatus] = useState(searchParams.get("status") ?? "");
  const [from, setFrom] = useState(searchParams.get("from") ?? "");
  const [to, setTo] = useState(searchParams.get("to") ?? "");
  const [viewName, setViewName] = useState("");
  const [savedViews, setSavedViews] = useState<readonly { readonly name: string; readonly query: string }[]>([]);
  const [filterErrorCode, setFilterErrorCode] = useState<"" | "bounds" | "view_name">("");
  const cursor = searchParams.get("cursor");

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    if (
      query.length > 128 || status.length > 64 ||
      !safeDate(from) || !safeDate(to)
    ) {
      setFilterErrorCode("bounds");
      return;
    }
    const next = new URLSearchParams();
    if (query.trim() !== "") next.set("q", query.trim());
    if (status !== "") next.set("status", status);
    if (from !== "") next.set("from", from);
    if (to !== "") next.set("to", to);
    next.set("limit", "50");
    setSearchParams(next, { replace: true });
    setFilterErrorCode("");
  }

  function saveView() {
    const normalized = viewName.trim();
    if (!/^[\p{L}\p{N} ._-]{2,48}$/u.test(normalized)) {
      setFilterErrorCode("view_name");
      return;
    }
    const serialized = searchParams.toString();
    setSavedViews((current) => [
      ...current.filter((item) => item.name !== normalized),
      { name: normalized, query: serialized },
    ].slice(-10));
    setViewName("");
    setFilterErrorCode("");
  }

  const filterError = filterErrorCode === "bounds"
    ? l("Filter values are outside safe bounds.", "Filtre değerleri güvenli sınırların dışında.")
    : filterErrorCode === "view_name"
      ? l("View name must be 2–48 safe characters.", "Görünüm adı 2–48 güvenli karakter olmalıdır.")
      : "";

  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="filters-title">
        <div className="operations-card-heading">
          <h2 id="filters-title">{l("Filters", "Filtreler")}</h2>
          <span className="status-pill">{l("Shareable via URL", "URL ile paylaşılabilir")}</span>
        </div>
        <form className="filter-grid" onSubmit={applyFilters}>
          <label htmlFor="filter-q">{l("Search", "Arama")}
            <input id="filter-q" value={query} onChange={(event) => setQuery(event.target.value)} maxLength={128} />
          </label>
          <label htmlFor="filter-status">{l("Status", "Durum")}
            <select id="filter-status" value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="">{l("All", "Tümü")}</option>
              <option value="active">{l("Active", "Aktif")}</option>
              <option value="pending">{l("Pending", "Bekliyor")}</option>
              <option value="failed">{l("Failed", "Başarısız")}</option>
              <option value="completed">{l("Completed", "Tamamlandı")}</option>
            </select>
          </label>
          <label htmlFor="filter-from">{l("Start", "Başlangıç")}
            <input id="filter-from" type="date" value={from} onChange={(event) => setFrom(event.target.value)} />
          </label>
          <label htmlFor="filter-to">{l("End", "Bitiş")}
            <input id="filter-to" type="date" value={to} onChange={(event) => setTo(event.target.value)} />
          </label>
          <button className="secondary-button" type="submit">{l("Apply filters", "Filtreleri uygula")}</button>
        </form>
        {filterError !== "" && <p className="form-error" role="alert">{filterError}</p>}
        {definition.supportsSavedViews === true && (
          <div className="saved-view-row">
            <label htmlFor="saved-view-name">{l("Session view name", "Oturum görünümü adı")}
              <input id="saved-view-name" value={viewName} onChange={(event) => setViewName(event.target.value)} maxLength={48} />
            </label>
            <button className="secondary-button" type="button" onClick={saveView}>{l("Save for this session", "Bu oturumda kaydet")}</button>
            <label htmlFor="saved-view-select">{l("Saved view", "Kayıtlı görünüm")}
              <select
                id="saved-view-select"
                defaultValue=""
                onChange={(event) => {
                  const selected = savedViews.find((item) => item.name === event.target.value);
                  if (selected !== undefined) setSearchParams(new URLSearchParams(selected.query));
                }}
              >
                <option value="">{l("Select", "Seçin")}</option>
                {savedViews.map((view) => <option key={view.name} value={view.name}>{view.name}</option>)}
              </select>
            </label>
          </div>
        )}
        <p className="field-help">
          {l(
            "Persistent saved views require a tenant-bound backend endpoint; tenant data is never written to browser storage.",
            "Kalıcı saved view için tenant-bound backend endpoint'i gerekir; tarayıcı depolamasına tenant verisi yazılmaz.",
          )}
        </p>
      </section>

      <section className="operations-card operations-full" aria-labelledby="results-title">
        <div className="operations-card-heading">
          <h2 id="results-title">
            {l(`${capitalize(definition.resourceName, locale)} results`, `${capitalize(definition.resourceName, locale)} sonuçları`)}
          </h2>
          <button className="secondary-button" type="button" disabled>
            {l("Create async export", "Async export oluştur")}
          </button>
        </div>
        <DataStatePanel state="unavailable" detail={definition.backendDependency} />
        <nav className="cursor-nav" aria-label={l("Result pages", "Sonuç sayfaları")}>
          <button className="secondary-button" type="button" disabled>{l("Previous", "Önceki")}</button>
          <span>{cursor === null ? l("First page", "İlk sayfa") : `Cursor …${cursor.slice(-8)}`}</span>
          <button className="secondary-button" type="button" disabled>{l("Next", "Sonraki")}</button>
        </nav>
      </section>
    </>
  );
}

function WorkflowWorkspace({ route, definition }: { readonly route: RouteManifestEntry; readonly definition: ModuleDefinition }) {
  const { l, locale } = useLocale();
  return (
    <section className="operations-card operations-full" aria-labelledby={`${route.id}-workflow`}>
      <h2 id={`${route.id}-workflow`}>
        {l(`${capitalize(definition.resourceName, locale)} workspace`, `${capitalize(definition.resourceName, locale)} çalışma alanı`)}
      </h2>
      <DataStatePanel state="unavailable" detail={definition.backendDependency} />
    </section>
  );
}

function AdminReviewPanel({
  client,
  kind,
}: {
  readonly client: ContractClient;
  readonly kind: "application" | "header" | "domain";
}) {
  const { l } = useLocale();
  const [targetId, setTargetId] = useState("");
  const [decision, setDecision] = useState<AdminReviewRequest["decision"]>("start_review");
  const [reasonCode, setReasonCode] = useState("");
  const [reasonText, setReasonText] = useState("");
  const [policyVersion, setPolicyVersion] = useState("");
  const [result, setResult] = useState<{ readonly status: "idle" | "submitting" | "success" | "error"; readonly code?: string }>({ status: "idle" });

  async function submit(event: FormEvent) {
    event.preventDefault();
    setResult({ status: "submitting" });
    try {
      const review = await client.review(kind, targetId.trim(), {
        decision,
        reason_code: reasonCode.trim(),
        reason_text: reasonText,
        policy_version: policyVersion,
      });
      setResult({ status: "success", code: review.request_id });
      setReasonText("");
    } catch (error: unknown) {
      setResult({
        status: "error",
        code: error instanceof ContractApiError ? error.code : "review_unavailable",
      });
    }
  }

  return (
    <section className="operations-card operations-full" aria-labelledby="admin-review-title">
      <h2 id="admin-review-title">{l("Documented review decision", "Gerekçeli inceleme kararı")}</h2>
      <p>
        {l(
          "Target tenant ID is never read from the form; the server-derived selection from the auth-owned platform session is used.",
          "Hedef tenant kimliği formdan alınmaz; auth-owned platform oturumunun server-derived seçimi kullanılır.",
        )}
      </p>
      <form className="operations-form review-form" onSubmit={submit}>
        <label htmlFor="review-target">{l("Target record UUID", "Hedef kayıt UUID")}
          <input id="review-target" value={targetId} onChange={(event) => setTargetId(event.target.value)} required autoComplete="off" />
        </label>
        <label htmlFor="review-decision">{l("Decision", "Karar")}
          <select id="review-decision" value={decision} onChange={(event) => setDecision(event.target.value as AdminReviewRequest["decision"])}>
            <option value="start_review">{l("Start review", "İncelemeyi başlat")}</option>
            <option value="request_correction">{l("Request correction", "Düzeltme iste")}</option>
            <option value="approve">{l("Approve", "Onayla")}</option>
            <option value="reject">{l("Reject", "Reddet")}</option>
            {kind !== "application" && <option value="suspend">{l("Suspend", "Askıya al")}</option>}
          </select>
        </label>
        <label htmlFor="review-reason-code">{l("Reason code", "Gerekçe kodu")}
          <input id="review-reason-code" value={reasonCode} onChange={(event) => setReasonCode(event.target.value)} maxLength={64} required />
        </label>
        <label htmlFor="review-policy">{l("Policy version", "Politika sürümü")}
          <input id="review-policy" value={policyVersion} onChange={(event) => setPolicyVersion(event.target.value)} maxLength={128} required />
        </label>
        <label htmlFor="review-reason">{l("Decision rationale", "Karar gerekçesi")}
          <textarea id="review-reason" value={reasonText} onChange={(event) => setReasonText(event.target.value)} maxLength={1_000} required />
        </label>
        <button className="primary-button" type="submit" disabled={result.status === "submitting"}>
          {result.status === "submitting"
            ? l("Saving decision…", "Karar kaydediliyor…")
            : l("Apply decision on server", "Kararı sunucuda uygula")}
        </button>
      </form>
      {result.status === "success" && (
        <p className="form-status" role="status">
          {l("Decision recorded atomically. Request ID:", "Karar atomik olarak kaydedildi. Request ID:")} <code>{result.code}</code>
        </p>
      )}
      {result.status === "error" && (
        <p className="form-error" role="alert">
          {l("Action not applied. Error code:", "İşlem uygulanmadı. Hata kodu:")} <code>{result.code}</code>
        </p>
      )}
    </section>
  );
}

function DangerousActionPanel({
  action,
  impersonation,
}: {
  readonly action: NonNullable<ModuleDefinition["dangerousAction"]>;
  readonly impersonation: boolean;
}) {
  const { l } = useLocale();
  const [reason, setReason] = useState("");
  const [approval, setApproval] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [duration, setDuration] = useState("15");
  return (
    <section className="operations-card operations-full danger-zone" aria-labelledby="danger-title">
      <h2 id="danger-title">{l("Sensitive action — closed by default", "Hassas işlem — varsayılan kapalı")}</h2>
      <p>{impersonation
        ? l(
            "Impersonation can only be enabled with a time limit, rationale, re-authentication, four-eyes approval, and audit logging.",
            "Impersonation yalnız süreli, gerekçeli, yeniden doğrulanmış, dört göz onaylı ve audit kaydıyla açılabilir.",
          )
        : l(
            "This action cannot be applied without re-authentication, rationale, and second approval where required.",
            "Bu işlem yeniden doğrulama, gerekçe ve gerekiyorsa ikinci onay olmadan uygulanamaz.",
          )}</p>
      <dl className="metric-grid" aria-label={l("Sensitive action server prerequisites", "Hassas işlem sunucu önkoşulları")}>
        <div><dt>{l("Re-authentication", "Yeniden doğrulama")}</dt><dd>{l("Unverified — closed", "Doğrulanamadı — kapalı")}</dd></div>
        <div><dt>{l("Second approval", "İkinci onay")}</dt><dd>{action.needsFourEyes ? l("Required", "Zorunlu") : l("Policy-dependent", "Politikaya bağlı")}</dd></div>
        <div><dt>{l("Audit", "Audit")}</dt><dd>{l("Append-only record required", "Append-only kayıt zorunlu")}</dd></div>
        <div><dt>{l("Automatic expiry", "Otomatik süre sonu")}</dt><dd>{action.needsDuration ? l("Required", "Zorunlu") : l("Not applicable", "Uygulanmaz")}</dd></div>
      </dl>
      <form className="operations-form" onSubmit={(event) => event.preventDefault()}>
        <label htmlFor="danger-reason">{l("Rationale", "Gerekçe")}
          <textarea id="danger-reason" value={reason} onChange={(event) => setReason(event.target.value)} maxLength={1_000} required />
        </label>
        {action.needsDuration && (
          <label htmlFor="danger-duration">{l("Duration (minutes, max 30)", "Süre (dakika, en fazla 30)")}
            <input id="danger-duration" type="number" min="1" max="30" value={duration} onChange={(event) => setDuration(event.target.value)} required />
          </label>
        )}
        {action.needsFourEyes && (
          <label htmlFor="danger-approval">{l("Second approval reference", "İkinci onay referansı")}
            <input id="danger-approval" value={approval} onChange={(event) => setApproval(event.target.value)} maxLength={128} required />
          </label>
        )}
        <label htmlFor="danger-confirmation">{l("Confirmation phrase:", "Onay metni:")} <strong>{action.confirmation}</strong>
          <input id="danger-confirmation" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="off" required />
        </label>
        <button className="danger-button" type="submit" disabled>{action.label}</button>
      </form>
      <p className="dependency-note" role="status">
        {l(
          "This action cannot be unlocked client-side without contracted mutation and four-eyes evidence endpoints.",
          "Sözleşmeli mutation ve dört-göz kanıt endpoint'i bulunmadığı için işlem istemci tarafında açılamaz.",
        )}
      </p>
    </section>
  );
}

function DocumentationPanel({ routeId, apiBaseUrl }: { readonly routeId: string; readonly apiBaseUrl: string }) {
  const { l } = useLocale();
  return (
    <section className="operations-card operations-full" aria-labelledby="quickstart-title">
      <h2 id="quickstart-title">{l("Secure quickstart", "Güvenli quickstart")}</h2>
      <ol className="documentation-steps">
        <li>{l("Authenticate with a Supabase Bearer JWT or a narrowly scoped API key.", "Kimliği Supabase Bearer JWT veya dar kapsamlı API key ile doğrulayın.")}</li>
        <li>
          {l("Select the tenant exclusively via the ", "Tenant seçimini yalnız yetkili üyelikten gelen ")}
          <code>X-Tenant-ID</code>
          {l(" header from an authorized membership.", " header'ı ile yapın.")}
        </li>
        <li>
          {l("Include a 16–128 character ", "Mutation isteklerinde 16–128 karakterlik ")}
          <code>Idempotency-Key</code>
          {l(" header on mutation requests.", " kullanın.")}
        </li>
        <li>{l("Honor Retry-After and the retryable field on 429/503 responses; never log PII.", "429/503 için Retry-After ve retryable alanını izleyin; PII'yi loglamayın.")}</li>
      </ol>
      <pre className="code-sample" tabIndex={0} aria-label={l("API base URL example", "API base URL örneği")}><code>{`API_BASE=${new URL(apiBaseUrl).origin}\n${l("# Never place secret values in source code or browser storage.", "# Secret değerleri source code veya browser storage'a koymayın.")}`}</code></pre>
      <p>{routeId === "developer-docs"
        ? l(
            "OpenAPI and AsyncAPI artifacts must be published by the deployment with a matching release hash.",
            "OpenAPI ve AsyncAPI artifact'i deployment tarafından aynı sürüm hash'iyle yayınlanmalıdır.",
          )
        : l(
            "Sandbox requests must enforce the same canonical validation rules as production.",
            "Sandbox çağrıları da production ile aynı canonical validation kurallarını kullanmalıdır.",
          )}</p>
    </section>
  );
}

function SMPPProtocolPanel() {
  const { l } = useLocale();
  return (
    <section className="operations-card operations-full" aria-labelledby="smpp-protocol-title">
      <h2 id="smpp-protocol-title">{l("SMPP protocol scope", "SMPP protokol kapsamı")}</h2>
      <div className="table-scroll" tabIndex={0} aria-label={l("SMPP command scope", "SMPP komut kapsamı")}>
        <table>
          <thead><tr><th scope="col">{l("Command", "Komut")}</th><th scope="col">{l("Direction", "Yön")}</th><th scope="col">{l("Rule", "Kural")}</th></tr></thead>
          <tbody>
            <tr><td>bind_transceiver</td><td>{l("Tenant → Platform", "Tenant → Platform")}</td><td>{l("Verifies system_id, IP allowlist, and credentials", "system_id, IP allowlist ve credential doğrulanır")}</td></tr>
            <tr><td>submit_sm</td><td>{l("Tenant → Platform", "Tenant → Platform")}</td><td>{l("Same sender ID, consent, balance, and rate limits as REST", "REST ile aynı header, izin, bakiye ve rate limit")}</td></tr>
            <tr><td>enquire_link</td><td>{l("Bidirectional", "Çift yön")}</td><td>{l("Bound session health and timeout", "Bound session health ve timeout")}</td></tr>
            <tr><td>deliver_sm</td><td>{l("Platform → Tenant", "Platform → Tenant")}</td><td>{l("Canonical DLR and authorized MO", "Canonical DLR ve izinli MO")}</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  );
}

export type DataState = "loading" | "empty" | "error" | "permission" | "partial" | "ready" | "unavailable";

export function DataStatePanel({ state, detail }: { readonly state: DataState; readonly detail?: string }) {
  const { l } = useLocale();
  const content: Record<DataState, { readonly title: string; readonly fallback: string }> = {
    loading: {
      title: l("Loading", "Yükleniyor"),
      fallback: l("Fetching data from a secure source…", "Veriler güvenli kaynaktan alınıyor…"),
    },
    empty: {
      title: l("No records", "Kayıt yok"),
      fallback: l("No records matched these filters.", "Bu filtrelerle eşleşen kayıt bulunamadı."),
    },
    error: {
      title: l("Unable to load data", "Veri alınamadı"),
      fallback: l("Request was not applied; please retry safely.", "İstek uygulanmadı; güvenli biçimde yeniden deneyin."),
    },
    permission: {
      title: l("Access denied", "Erişim kapalı"),
      fallback: l("You do not have permission to view this screen.", "Bu ekran için yetkiniz yok."),
    },
    partial: {
      title: l("Partial result", "Kısmi sonuç"),
      fallback: l("Some records were processed and some were rejected.", "Bazı kayıtlar işlendi, bazıları reddedildi."),
    },
    ready: {
      title: l("Data ready", "Veri hazır"),
      fallback: l("Latest results loaded.", "Güncel sonuçlar yüklendi."),
    },
    unavailable: {
      title: l("Backend dependency not ready", "Backend bağımlılığı hazır değil"),
      fallback: l("No data is shown because no contracted endpoint is available.", "Sözleşmeli endpoint bulunmadığı için veri gösterilmiyor."),
    },
  };
  const selected = content[state];
  return (
    <div
      className={`operations-state state-${state}`}
      role={state === "error" || state === "permission" ? "alert" : "status"}
      aria-busy={state === "loading" ? "true" : undefined}
    >
      <h3>{selected.title}</h3>
      <p>{detail ?? selected.fallback}</p>
    </div>
  );
}

function safeDate(value: string): boolean {
  return value === "" || /^\d{4}-\d{2}-\d{2}$/.test(value);
}

function safeDisplayId(value: string, locale: SupportedLocale): string {
  return /^[A-Za-z0-9._:-]{1,128}$/.test(value) ? value : pickLocale("invalid-id", "geçersiz-kimlik", locale);
}

function capitalize(value: string, locale: SupportedLocale): string {
  return value.length === 0 ? value : value[0]!.toLocaleUpperCase(locale === "tr" ? "tr-TR" : "en-US") + value.slice(1);
}

function formatDateTime(value: string, locale: SupportedLocale): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? pickLocale("Invalid date", "Geçersiz tarih", locale)
    : new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
        dateStyle: "short", timeStyle: "short", timeZone: "Europe/Istanbul",
      }).format(parsed);
}
