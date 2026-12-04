import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useParams, useSearchParams } from "react-router-dom";

import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import {
  ContractApiError,
  type ContractClient,
  type PlatformOverviewItem,
  type PlatformOpsItem,
  type PlatformOpsResource,
} from "./contract-client";

export const LIVE_PLATFORM_OPS_ROUTES = {
  "ops-overview": "overview",
  "ops-tenants": "tenants",
  "ops-tenant-detail": "tenants",
  "ops-onboarding": "onboarding",
  "ops-header-reviews": "header-reviews",
  "ops-content-reviews": "content-reviews",
  "ops-iys": "iys",
  "ops-kep": "kep",
  "ops-esign": "esign",
  "ops-providers": "providers",
  "ops-routes": "routes",
  "ops-traffic": "traffic",
  "ops-queues": "queues",
  "ops-dlq": "dlq",
  "ops-audit": "audit",
  "ops-evidence": "evidence",
  "ops-incidents": "incidents",
  "ops-system": "system",
} as const satisfies Readonly<Record<string, PlatformOpsResource>>;

type LivePlatformRoute = keyof typeof LIVE_PLATFORM_OPS_ROUTES;

export function isLivePlatformOpsRoute(routeId: string): routeId is LivePlatformRoute {
  return Object.hasOwn(LIVE_PLATFORM_OPS_ROUTES, routeId);
}

interface PageState {
  readonly status: "loading" | "ready" | "error";
  readonly items: readonly PlatformOpsItem[];
  readonly nextCursor?: string;
  readonly errorCode?: string;
  readonly errorStatus?: number;
}

export function PlatformOpsWorkspace({
  client,
  routeId,
}: {
  readonly client: ContractClient;
  readonly routeId: LivePlatformRoute;
}) {
  if (routeId === "ops-overview") {
    return <PlatformOverviewWorkspace client={client} />;
  }
  return <PlatformOpsCollectionWorkspace client={client} routeId={routeId} />;
}

type OverviewState =
  | { readonly status: "loading" }
  | { readonly status: "empty" }
  | { readonly status: "ready"; readonly item: PlatformOverviewItem }
  | {
      readonly status: "error";
      readonly errorCode: string;
      readonly errorStatus: number;
    };

function PlatformOverviewWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [state, setState] = useState<OverviewState>({ status: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    client.getPlatformOverview(controller.signal)
      .then((page) => {
        if (controller.signal.aborted) return;
        const item = page.items[0];
        setState(item === undefined ? { status: "empty" } : { status: "ready", item });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setState({
          status: "error",
          errorCode: error instanceof ContractApiError
            ? error.code
            : "ops_overview_unavailable",
          errorStatus: error instanceof ContractApiError ? error.status : 0,
        });
      });
    return () => controller.abort();
  }, [client]);

  return (
    <section
      className="operations-card operations-full"
      aria-labelledby="ops-overview-title"
      aria-busy={state.status === "loading"}
    >
      <div className="operations-card-heading">
        <h2 id="ops-overview-title">{l("Deployment operations overview", "Deployment operasyon özeti")}</h2>
        <span className="status-pill">{l("PII-free projection", "PII içermeyen projection")}</span>
      </div>
      {state.status === "loading" && <OpsState state="loading" />}
      {state.status === "empty" && (
        <OpsState
          state="empty"
          detail={l(
            "No deployment overview projection returned; missing counters are not assumed to be zero.",
            "Deployment overview projection dönmedi; eksik sayaçlar sıfır kabul edilmedi.",
          )}
        />
      )}
      {state.status === "error" && state.errorStatus === 403 && (
        <OpsState
          state="permission"
          detail={l(
            "platform.overview.read permission was not verified by the server.",
            "platform.overview.read izni sunucu tarafından doğrulanmadı.",
          )}
        />
      )}
      {state.status === "error" && state.errorStatus !== 403 && (
        <OpsState
          state="error"
          detail={l(
            `Unable to load operations overview. Error code: ${state.errorCode}`,
            `Operasyon özeti alınamadı. Hata kodu: ${state.errorCode}`,
          )}
        />
      )}
      {state.status === "ready" && (
        <>
          <div className="operations-card-heading">
            <div>
              <strong>{state.item.title}</strong>
              <p>{state.item.summary}</p>
            </div>
            <span
              className="status-pill"
              aria-label={l(`Deployment status: ${state.item.status}`, `Deployment durumu: ${state.item.status}`)}
            >
              {state.item.status}
            </span>
          </div>
          <dl className="metric-grid" aria-label={l("Deployment operations indicators", "Deployment operasyon göstergeleri")}>
            <div><dt>{l("Total tenants", "Toplam tenant")}</dt><dd>{state.item.facts.tenant_count}</dd></div>
            <div><dt>{l("Pending or under-review tenants", "Bekleyen veya incelemedeki tenant")}</dt><dd>{state.item.facts.pending_tenant_count}</dd></div>
            <div><dt>{l("Unpublished transactional outbox records", "Yayınlanmamış transactional outbox kaydı")}</dt><dd>{state.item.facts.queue_pending_count}</dd></div>
            <div><dt>{l("Unreplayed dead-letter records", "Replay edilmemiş dead-letter kaydı")}</dt><dd>{state.item.facts.dlq_unreplayed_count}</dd></div>
            <div><dt>{l("Recorded incident.opened events", "Kaydedilmiş incident.opened olayı")}</dt><dd>{state.item.facts.open_incident_count}</dd></div>
            <div><dt>{l("Projection timestamp", "Projection zamanı")}</dt><dd>{formatDate(state.item.occurred_at, locale)}</dd></div>
          </dl>
          <p className="dependency-note">
            {locale === "tr" ? (
              <>
                Outbox sayısı broker kuyruk derinliği veya gecikmesi değildir.
                <code> incident.opened </code> sayısı da halen açık olay sayısı değildir.
              </>
            ) : (
              <>
                The outbox count is not broker queue depth or lag.{" "}
                The <code>incident.opened</code> count is also not the number of currently open incidents.
              </>
            )}
          </p>
        </>
      )}
    </section>
  );
}

function PlatformOpsCollectionWorkspace({
  client,
  routeId,
}: {
  readonly client: ContractClient;
  readonly routeId: LivePlatformRoute;
}) {
  const { l, locale } = useLocale();
  const resource = LIVE_PLATFORM_OPS_ROUTES[routeId];
  const params = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const cursor = searchParams.get("cursor") ?? undefined;
  const tenantFilter = searchParams.get("tenant_id") ?? undefined;
  const [tenantDraft, setTenantDraft] = useState(tenantFilter ?? "");
  const backStackRef = useRef<readonly (string | undefined)[]>([]);
  const backStack = backStackRef.current;
  const [retryRevision, setRetryRevision] = useState(0);
  const [state, setState] = useState<PageState>({ status: "loading", items: [] });
  const generation = useRef(0);
  const navigationPending = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    const activeGeneration = ++generation.current;
    setState({ status: "loading", items: [] });
    const query = routeId === "ops-tenant-detail"
      ? client.getPlatformTenant(params.id ?? "", controller.signal)
          .then((item) => ({ resource, items: [item] as const }))
      : client.listPlatformOps(resource, {
          limit: 50,
          ...(cursor === undefined ? {} : { cursor }),
          ...(tenantFilter === undefined ? {} : { tenant_id: tenantFilter }),
        }, controller.signal);
    query.then((page) => {
      if (controller.signal.aborted || activeGeneration !== generation.current) return;
      navigationPending.current = false;
      const nextCursor = "next_cursor" in page ? page.next_cursor : undefined;
      if (nextCursor !== undefined &&
        (nextCursor === cursor || backStack.some((item) => item === nextCursor))) {
        setState({
          status: "error",
          items: [],
          errorCode: "invalid_cursor_chain",
          errorStatus: 502,
        });
        return;
      }
      setState({
        status: "ready",
        items: page.items,
        ...(nextCursor === undefined ? {} : { nextCursor }),
      });
    }).catch((error: unknown) => {
      if (controller.signal.aborted || activeGeneration !== generation.current) return;
      navigationPending.current = false;
      setState({
        status: "error",
        items: [],
        errorCode: error instanceof ContractApiError ? error.code : "ops_query_unavailable",
        errorStatus: error instanceof ContractApiError ? error.status : 0,
      });
    });
    return () => controller.abort();
  }, [backStack, client, cursor, params.id, resource, retryRevision, routeId, tenantFilter]);

  const busy = state.status === "loading" || navigationPending.current;

  function searchFor(target: string | undefined): URLSearchParams {
    const next = new URLSearchParams();
    if (target !== undefined) next.set("cursor", target);
    if (tenantFilter !== undefined) next.set("tenant_id", tenantFilter);
    return next;
  }

  function applyTenantFilter(event: FormEvent) {
    event.preventDefault();
    if (busy || navigationPending.current) return;
    navigationPending.current = true;
    backStackRef.current = [];
    const next = new URLSearchParams();
    if (tenantDraft !== "") next.set("tenant_id", tenantDraft);
    setSearchParams(next, { replace: true });
  }

  function navigateTo(target: string | undefined, nextBack: readonly (string | undefined)[]) {
    if (busy || navigationPending.current) return;
    navigationPending.current = true;
    backStackRef.current = nextBack;
    setSearchParams(searchFor(target));
  }

  function retry() {
    if (state.status !== "error" || navigationPending.current) return;
    navigationPending.current = true;
    setRetryRevision((value) => value + 1);
  }

  const review = reviewDefinition(routeId);
  return (
    <>
      {routeId !== "ops-tenant-detail" && resource !== "overview" && resource !== "system" && (
        <section className="operations-card operations-full" aria-labelledby="ops-filter-title">
          <h2 id="ops-filter-title">{l("Scope filter", "Kapsam filtresi")}</h2>
          <form className="filter-grid" onSubmit={applyTenantFilter}>
            <label htmlFor="ops-tenant-filter">{l("Tenant ID", "Tenant kimliği")}
              <input
                id="ops-tenant-filter"
                value={tenantDraft}
                onChange={(event) => setTenantDraft(event.target.value)}
                placeholder={l("UUID — leave blank for full authorized scope", "UUID — boş bırakılırsa tüm yetkili kapsam")}
                pattern="[0-9a-f-]{36}"
              />
            </label>
            <button className="secondary-button" type="submit" disabled={busy}>{l("Apply filter", "Filtreyi uygula")}</button>
          </form>
        </section>
      )}
      <section
        className="operations-card operations-full"
        aria-labelledby="ops-results-title"
        aria-busy={busy}
      >
        <div className="operations-card-heading">
          <h2 id="ops-results-title">{l("Live operations records", "Canlı operasyon kayıtları")}</h2>
          <span className="status-pill">{l("PII-free projection", "PII içermeyen izdüşüm")}</span>
        </div>
        {state.status === "loading" && <OpsState state="loading" />}
        {state.status === "error" && state.errorStatus === 403 && (
          <OpsState
            state="permission"
            detail={l(
              "Your active membership does not include the required platform permission for this resource.",
              "Bu kaynak için gereken platform izni etkin üyeliğinizde bulunmuyor.",
            )}
          />
        )}
        {state.status === "error" && state.errorStatus !== 403 && (
          <>
            <OpsState
              state="error"
              detail={l(
                `Unable to load records. Error code: ${state.errorCode ?? "ops_query_unavailable"}`,
                `Kayıtlar alınamadı. Hata kodu: ${state.errorCode ?? "ops_query_unavailable"}`,
              )}
            />
            <button className="secondary-button" type="button" disabled={busy} onClick={retry}>
              {l("Retry this page", "Bu sayfayı tekrar dene")}
            </button>
          </>
        )}
        {state.status === "ready" && state.items.length === 0 && <OpsState state="empty" />}
        {state.status === "ready" && state.items.length > 0 && (
          <div className="table-scroll" tabIndex={0} aria-label={l("Platform operations records", "Platform operasyon kayıtları")}>
            <table>
              <thead><tr><th scope="col">{l("Record", "Kayıt")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">Tenant</th><th scope="col">{l("Timestamp", "Zaman")}</th><th scope="col">{l("Safe details", "Güvenli ayrıntılar")}</th></tr></thead>
              <tbody>{state.items.map((item) => (
                <tr key={item.id}>
                  <td><strong>{item.title}</strong><br /><small>{item.summary}</small><br /><code>…{item.id.slice(-8)}</code></td>
                  <td><span className="status-pill">{item.status}</span></td>
                  <td>{item.tenant_id === undefined ? "Platform" : <code>…{item.tenant_id.slice(-8)}</code>}</td>
                  <td>{formatDate(item.occurred_at, locale)}</td>
                  <td><FactList facts={item.facts} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
        {routeId !== "ops-tenant-detail" && (
          <nav className="pagination-row" aria-label={l("Operations result pages", "Operasyon sonuç sayfaları")}>
            <button
              className="secondary-button"
              type="button"
              disabled={busy || cursor === undefined}
              onClick={() => navigateTo(undefined, [])}
            >{l("First page", "İlk sayfa")}</button>
            <button
              className="secondary-button"
              type="button"
              disabled={busy || backStack.length === 0}
              onClick={() => navigateTo(backStack.at(-1), backStack.slice(0, -1))}
            >{l("Previous", "Önceki")}</button>
            <span aria-current="page" aria-live="polite">
              {cursor === undefined
                ? l("First page", "İlk sayfa")
                : backStack.length === 0
                  ? l("Shared cursor page", "Paylaşılan cursor sayfası")
                  : l(`Page ${backStack.length + 1}`, `Sayfa ${backStack.length + 1}`)}
            </span>
            <button
              className="secondary-button"
              type="button"
              disabled={busy || state.status !== "ready" || state.nextCursor === undefined}
              onClick={() => {
                if (state.status !== "ready" || state.nextCursor === undefined) return;
                navigateTo(state.nextCursor, [...backStack, cursor]);
              }}
            >{l("Next", "Sonraki")}</button>
          </nav>
        )}
      </section>
      {review !== undefined && state.status === "ready" && state.items.length > 0 && (
        <PlatformReviewForm client={client} items={state.items} {...review} />
      )}
      {(routeId === "ops-providers" || routeId === "ops-routes" || routeId === "ops-queues" ||
        routeId === "ops-dlq" || routeId === "ops-incidents" || routeId === "ops-system") && (
        <section className="operations-card operations-full" aria-labelledby="ops-control-boundary-title">
          <h2 id="ops-control-boundary-title">{l("Control boundary", "Kontrol sınırı")}</h2>
          <p>{l("This screen displays live read-models only. Drain, replay, and kill-switch actions without a safe mutation contract cannot be triggered here.", "Bu ekranda yalnız gerçek read-model gösterilir. Güvenli mutation sözleşmesi bulunmayan drain, replay ve kill-switch işlemleri burada başlatılamaz.")}</p>
        </section>
      )}
    </>
  );
}

function FactList({
  facts,
}: {
  readonly facts: Readonly<Record<string, string | number | boolean | null>>;
}) {
  const { locale } = useLocale();
  const entries = useMemo(() => Object.entries(facts), [facts]);
  if (entries.length === 0) return <span>—</span>;
  return (
    <dl className="compact-facts">
      {entries.map(([key, value]) => (
        <div key={key}><dt>{key.replaceAll("_", " ")}</dt><dd>{formatFact(value, locale)}</dd></div>
      ))}
    </dl>
  );
}

function PlatformReviewForm({
  client,
  items,
  kind,
  permission,
}: {
  readonly client: ContractClient;
  readonly items: readonly PlatformOpsItem[];
  readonly kind: "application" | "header" | "domain";
  readonly permission: string;
}) {
  const { l } = useLocale();
  const [targetId, setTargetId] = useState(items[0]?.id ?? "");
  const [decision, setDecision] = useState<"start_review" | "request_correction" | "approve" | "reject" | "suspend">("start_review");
  const [reasonCode, setReasonCode] = useState("operator_review");
  const [reasonText, setReasonText] = useState("");
  const [policyVersion, setPolicyVersion] = useState("platform-review-v1");
  const [status, setStatus] = useState<"idle" | "submitting" | "success" | "error">("idle");
  const canSubmit = client.canMutate(permission);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canSubmit || targetId === "" || status === "submitting") return;
    setStatus("submitting");
    try {
      await client.review(kind, targetId, {
        decision, reason_code: reasonCode, reason_text: reasonText,
        policy_version: policyVersion,
      });
      setStatus("success");
    } catch {
      setStatus("error");
    }
  }

  return (
    <section className="operations-card operations-full" aria-labelledby="platform-review-title">
      <h2 id="platform-review-title">{l("Reasoned review decision", "Gerekçeli inceleme kararı")}</h2>
      {!canSubmit && <OpsState state="permission" detail={l("This session lacks the required permission or CSRF proof for mutations.", "Bu oturum mutation için permission veya CSRF kanıtı taşımıyor.")} />}
      <form className="filter-grid" onSubmit={submit}>
        <label htmlFor="platform-review-target">{l("Queued record", "Kuyruktan kayıt")}
          <select id="platform-review-target" value={targetId} onChange={(event) => setTargetId(event.target.value)}>
            {items.map((item) => <option key={item.id} value={item.id}>{item.title} · …{item.id.slice(-8)}</option>)}
          </select>
        </label>
        <label htmlFor="platform-review-decision">{l("Decision", "Karar")}
          <select id="platform-review-decision" value={decision} onChange={(event) => setDecision(event.target.value as typeof decision)}>
            <option value="start_review">{l("Start review", "İncelemeyi başlat")}</option>
            <option value="request_correction">{l("Request correction", "Düzeltme iste")}</option>
            <option value="approve">{l("Approve", "Onayla")}</option>
            <option value="reject">{l("Reject", "Reddet")}</option>
            {kind !== "application" && <option value="suspend">{l("Suspend", "Askıya al")}</option>}
          </select>
        </label>
        <label htmlFor="platform-review-reason-code">{l("Reason code", "Gerekçe kodu")}
          <input id="platform-review-reason-code" value={reasonCode} onChange={(event) => setReasonCode(event.target.value)} required pattern="[a-z][a-z0-9_]{1,62}" />
        </label>
        <label htmlFor="platform-review-policy">{l("Policy version", "Politika sürümü")}
          <input id="platform-review-policy" value={policyVersion} onChange={(event) => setPolicyVersion(event.target.value)} required maxLength={128} />
        </label>
        <label className="operations-full" htmlFor="platform-review-reason">{l("Decision rationale", "Karar açıklaması")}
          <textarea id="platform-review-reason" value={reasonText} onChange={(event) => setReasonText(event.target.value)} required maxLength={1000} />
        </label>
        <button className="primary-button" type="submit" disabled={!canSubmit || status === "submitting"}>{l("Record decision", "Kararı kaydet")}</button>
      </form>
      <div aria-live="polite">
        {status === "success" && <p>{l("Decision recorded with an immutable review entry and audit event.", "Karar immutable inceleme kaydı ve audit olayıyla kaydedildi.")}</p>}
        {status === "error" && <p role="alert">{l("Unable to record decision; the record state may have changed or your authorization may have expired.", "Karar kaydedilemedi; kayıt durumu değişmiş veya yetki süresi dolmuş olabilir.")}</p>}
      </div>
    </section>
  );
}

function reviewDefinition(routeId: LivePlatformRoute) {
  switch (routeId) {
    case "ops-onboarding":
      return { kind: "application" as const, permission: "platform.onboarding.review" };
    case "ops-header-reviews":
      return { kind: "header" as const, permission: "platform.compliance.review" };
    case "ops-content-reviews":
      return { kind: "domain" as const, permission: "platform.compliance.review" };
    default:
      return undefined;
  }
}

function OpsState({
  state,
  detail,
}: {
  readonly state: "loading" | "empty" | "error" | "permission";
  readonly detail?: string;
}) {
  const { l } = useLocale();
  const content = {
    loading: [l("Loading", "Yükleniyor"), l("Fetching live platform records from the secure API.", "Güncel platform kayıtları güvenli API üzerinden alınıyor.")],
    empty: [l("No records found", "Kayıt bulunamadı"), l("There are no records to display for this scope and cursor.", "Bu kapsam ve cursor için gösterilecek kayıt yok.")],
    error: [l("Unable to load records", "Kayıtlar alınamadı"), l("Check your connection and try again.", "Bağlantıyı denetleyip yeniden deneyin.")],
    permission: [l("Permission required", "Yetki gerekli"), l("This platform resource is not available to your current session.", "Bu platform kaynağı oturumunuza açık değil.")],
  }[state];
  return (
    <div
      className={`data-state data-state-${state}`}
      role={state === "error" || state === "permission" ? "alert" : "status"}
      aria-live="polite"
    >
      <strong>{content[0]}</strong><span>{detail ?? content[1]}</span>
    </div>
  );
}

function formatFact(value: string | number | boolean | null, locale: SupportedLocale): string {
  if (value === null) return "—";
  if (typeof value === "boolean") return value ? pickLocale("Yes", "Evet", locale) : pickLocale("No", "Hayır", locale);
  return String(value);
}

function formatDate(value: string, locale: SupportedLocale): string {
  return new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
    dateStyle: "short", timeStyle: "medium", timeZone: "Europe/Istanbul",
  }).format(new Date(value));
}
