import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";

import { useLocale, type SupportedLocale } from "../../i18n";
import {
  ContractApiError,
  type AuditEvidencePage,
  type CompanySettings,
  type ContractClient,
  type ESignSessionPage,
  type InboundPage,
  type IntegrationSettings,
  type OTPConfig,
  type OTPMetrics,
  type SecuritySettings,
  type TeamPage,
} from "./contract-client";

export const CUSTOMER_WORKSPACE_ROUTES = [
  "auth-esign", "otp", "inbound", "audit-evidence", "company-settings",
  "team-settings", "security-settings", "integration-settings",
] as const;

export type CustomerWorkspaceRoute = typeof CUSTOMER_WORKSPACE_ROUTES[number];

export function isCustomerWorkspaceRoute(value: string): value is CustomerWorkspaceRoute {
  return CUSTOMER_WORKSPACE_ROUTES.includes(value as CustomerWorkspaceRoute);
}

type LoadState<T> =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly code: string }
  | { readonly status: "ready"; readonly data: T };

function codeOf(error: unknown, fallback: string): string {
  return error instanceof ContractApiError ? error.code : fallback;
}

function State({ state, children }: { readonly state: "loading" | "empty" | "error" | "notice"; readonly children?: ReactNode }) {
  const { l } = useLocale();
  if (state === "loading") return <p className="state-panel" role="status">{l("Loading server-verified company data…", "Sunucu doğrulamalı firma verisi yükleniyor…")}</p>;
  if (state === "empty") return <p className="state-panel" role="status">{l("No records found for this company.", "Bu firma için kayıt bulunamadı.")}</p>;
  return <p className="state-panel" role={state === "error" ? "alert" : "status"}>{children}</p>;
}

function date(value: string | null | undefined, locale: SupportedLocale): string {
  if (value == null) return "—";
  return new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "UTC",
  }).format(new Date(value));
}

function shortHash(value: string | null | undefined): ReactNode {
  if (value == null) return "—";
  return <code title={value}>{value.slice(0, 16)}…</code>;
}

type CursorPage = {
  readonly items: readonly unknown[];
  readonly next_cursor?: string;
};

type CursorPageLoader<T extends CursorPage> = (
  client: ContractClient,
  cursor: string | undefined,
  signal: AbortSignal,
) => Promise<T>;

type CursorPager<T extends CursorPage> = {
  readonly state: LoadState<T>;
  readonly busy: boolean;
  readonly pageNumber: number;
  readonly hasPrevious: boolean;
  readonly nextCursor: string | undefined;
  readonly previous: () => void;
  readonly next: () => void;
  readonly retry: () => void;
};

const INVALID_CURSOR_CHAIN = "invalid_cursor_chain";

function inboundPage(client: ContractClient, cursor: string | undefined, signal: AbortSignal): Promise<InboundPage> {
  return client.listInbound({ limit: 50, ...(cursor === undefined ? {} : { cursor }) }, signal);
}

function auditPage(client: ContractClient, cursor: string | undefined, signal: AbortSignal): Promise<AuditEvidencePage> {
  return client.listAuditEvidence({ limit: 50, ...(cursor === undefined ? {} : { cursor }) }, signal);
}

function esignPage(client: ContractClient, cursor: string | undefined, signal: AbortSignal): Promise<ESignSessionPage> {
  return client.listESignSessions({ limit: 50, ...(cursor === undefined ? {} : { cursor }) }, signal);
}

function teamPage(client: ContractClient, cursor: string | undefined, signal: AbortSignal): Promise<TeamPage> {
  return client.listTeamSettings({ limit: 100, ...(cursor === undefined ? {} : { cursor }) }, signal);
}

function useCursorPager<T extends CursorPage>(
  client: ContractClient,
  load: CursorPageLoader<T>,
  fallbackCode: string,
): CursorPager<T> {
  const [cursor, setCursor] = useState<string>();
  const [back, setBack] = useState<readonly (string | undefined)[]>([]);
  const [retryRevision, setRetryRevision] = useState(0);
  const [state, setState] = useState<LoadState<T>>({ status: "loading" });
  const generation = useRef(0);
  const navigationPending = useRef(false);
  const previousClient = useRef(client);

  useEffect(() => {
    const controller = new AbortController();
    const activeGeneration = ++generation.current;

    if (previousClient.current !== client && (cursor !== undefined || back.length > 0)) {
      previousClient.current = client;
      navigationPending.current = true;
      setState({ status: "loading" });
      setBack([]);
      setCursor(undefined);
      return () => controller.abort();
    }
    previousClient.current = client;
    setState({ status: "loading" });
    load(client, cursor, controller.signal)
      .then((data) => {
        if (controller.signal.aborted || activeGeneration !== generation.current) return;
        navigationPending.current = false;
        if (data.next_cursor !== undefined &&
          (data.next_cursor === cursor || back.some((item) => item === data.next_cursor))) {
          setState({ status: "error", code: INVALID_CURSOR_CHAIN });
          return;
        }
        setState({ status: "ready", data });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted || activeGeneration !== generation.current) return;
        navigationPending.current = false;
        setState({ status: "error", code: codeOf(error, fallbackCode) });
      });
    return () => controller.abort();
  }, [back, client, cursor, fallbackCode, load, retryRevision]);

  const busy = state.status === "loading" || navigationPending.current;
  const nextCursor = state.status === "ready" ? state.data.next_cursor : undefined;

  function previous() {
    if (busy || back.length === 0 || navigationPending.current) return;
    navigationPending.current = true;
    const target = back.at(-1);
    setBack((items) => items.slice(0, -1));
    setCursor(target);
  }

  function next() {
    if (busy || nextCursor === undefined || navigationPending.current) return;
    navigationPending.current = true;
    setBack((items) => [...items, cursor]);
    setCursor(nextCursor);
  }

  function retry() {
    if (state.status !== "error" || navigationPending.current) return;
    navigationPending.current = true;
    setRetryRevision((value) => value + 1);
  }

  return {
    state,
    busy,
    pageNumber: back.length + 1,
    hasPrevious: back.length > 0,
    nextCursor,
    previous,
    next,
    retry,
  };
}

function CursorControls({ label, pager }: { readonly label: string; readonly pager: CursorPager<CursorPage> }) {
  const { l } = useLocale();
  return <nav className="button-row" aria-label={label}>
    <button type="button" className="secondary-button" disabled={pager.busy || !pager.hasPrevious} onClick={pager.previous}>{l("Previous", "Önceki")}</button>
    <span aria-current="page" aria-live="polite">{l(`Page ${pager.pageNumber}`, `Sayfa ${pager.pageNumber}`)}</span>
    <button type="button" className="secondary-button" disabled={pager.busy || pager.nextCursor === undefined} onClick={pager.next}>{l("Next", "Sonraki")}</button>
  </nav>;
}

function RetryPage({ pager }: { readonly pager: CursorPager<CursorPage> }) {
  const { l } = useLocale();
  return <button type="button" className="secondary-button" disabled={pager.busy} onClick={pager.retry}>{l("Retry this page", "Bu sayfayı tekrar dene")}</button>;
}

export function CustomerWorkspace({ routeId, client }: { readonly routeId: CustomerWorkspaceRoute; readonly client: ContractClient }) {
  switch (routeId) {
    case "auth-esign": return <ESignWorkspace client={client} />;
    case "otp": return <OTPWorkspace client={client} />;
    case "inbound": return <InboundWorkspace client={client} />;
    case "audit-evidence": return <AuditWorkspace client={client} />;
    case "company-settings": return <CompanyWorkspace client={client} />;
    case "team-settings": return <TeamWorkspace client={client} />;
    case "security-settings": return <SecurityWorkspace client={client} />;
    case "integration-settings": return <IntegrationsWorkspace client={client} />;
  }
}

function InboundWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const pager = useCursorPager(client, inboundPage, "inbound_unavailable");
  const { state } = pager;
  return (
    <section className="operations-card operations-full" aria-labelledby="inbound-live-title" aria-busy={pager.busy}>
      <h2 id="inbound-live-title">{l("Inbound message actions", "Gelen mesaj eylemleri")}</h2>
      <p className="dependency-note">
        {l(
          "This read model excludes message bodies and sender numbers; only server-derived actions and timestamps are displayed.",
          "Bu read model mesaj gövdesi ve kaynak numarası içermez; yalnız sunucunun türettiği eylem ve zamanlar gösterilir.",
        )}
      </p>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <>
          <State state="error">{l(`Query closed. Error code: ${state.code}`, `Sorgu kapalı. Hata kodu: ${state.code}`)}</State>
          <RetryPage pager={pager} />
        </>
      )}
      {state.status === "ready" && state.data.items.length === 0 && <State state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("Inbound message actions table", "Gelen mesaj eylemleri tablosu")}>
          <table>
            <thead>
              <tr>
                <th>{l("Action", "Eylem")}</th>
                <th>{l("Short code", "Kısa kod")}</th>
                <th>{l("Provider", "Provider")}</th>
                <th>{l("Received", "Alınma")}</th>
                <th>{l("Recorded", "Kayıt")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.items.map((item) => (
                <tr key={item.id}>
                  <td>{item.action}</td>
                  <td>{item.short_code ?? "—"}</td>
                  <td>{item.provider_id ?? "—"}</td>
                  <td>{date(item.received_at, locale)}</td>
                  <td>{date(item.created_at, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <CursorControls label={l("Inbound message pages", "Gelen mesaj sayfaları")} pager={pager} />
    </section>
  );
}

function AuditWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const pager = useCursorPager(client, auditPage, "audit_evidence_unavailable");
  const { state } = pager;
  return (
    <section className="operations-card operations-full" aria-labelledby="audit-evidence-live-title" aria-busy={pager.busy}>
      <h2 id="audit-evidence-live-title">{l("Append-only evidence chain", "Append-only delil zinciri")}</h2>
      <p className="dependency-note">
        {l(
          "Event payloads and PII are excluded from this projection. Chain hashes come from a tenant-scoped read-only RPC.",
          "Olay payload'u ve PII bu projeksiyona girmez. Zincir hash'leri tenant kapsamlı salt-okunur RPC'den gelir.",
        )}
      </p>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <>
          <State state="error">{l(`Evidence query closed. Error code: ${state.code}`, `Delil sorgusu kapalı. Hata kodu: ${state.code}`)}</State>
          <RetryPage pager={pager} />
        </>
      )}
      {state.status === "ready" && state.data.items.length === 0 && <State state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("Audit evidence table", "Denetim delilleri tablosu")}>
          <table>
            <thead>
              <tr>
                <th>{l("Sequence", "Sıra")}</th>
                <th>{l("Event", "Olay")}</th>
                <th>{l("Aggregate", "Aggregate")}</th>
                <th>{l("Payload hash", "Payload hash")}</th>
                <th>{l("Chain hash", "Zincir hash")}</th>
                <th>{l("Retention", "Saklama")}</th>
                <th>{l("Legal hold", "Legal hold")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.items.map((item) => (
                <tr key={item.id}>
                  <td>{item.sequence}</td>
                  <td>{item.event_type}<br /><small>{date(item.event_occurred_at, locale)}</small></td>
                  <td>{item.aggregate_type}<br /><code>{item.aggregate_id}</code></td>
                  <td>{shortHash(item.payload_sha256)}</td>
                  <td>{shortHash(item.chain_sha256)}</td>
                  <td>{date(item.retention_until, locale)}</td>
                  <td>{item.legal_hold ? l("Active", "Etkin") : l("No", "Hayır")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <CursorControls label={l("Audit evidence pages", "Denetim delili sayfaları")} pager={pager} />
    </section>
  );
}

function ESignWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const pager = useCursorPager(client, esignPage, "esign_sessions_unavailable");
  const { state } = pager;
  return (
    <section className="operations-card operations-full" aria-labelledby="esign-session-title" aria-busy={pager.busy}>
      <h2 id="esign-session-title">{l("E-sign step-up sessions", "E-imza step-up oturumları")}</h2>
      <p className="dependency-note">
        {l(
          "This surface reads expiration and status metadata only. Challenge/verify mutations stay closed without auth-review approval; certificates, signatures, and adapter credentials are never shown. Production fake adapters are always disabled.",
          "Bu yüzey yalnız süre ve durum metadatasını okur. Challenge/verify mutasyonu auth review onayı olmadan açılmaz; sertifika, imza ve adapter credential'ı gösterilmez. Production fake adapter her zaman kapalıdır.",
        )}
      </p>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <>
          <State state="error">{l(`Session query closed. Error code: ${state.code}`, `Oturum sorgusu kapalı. Hata kodu: ${state.code}`)}</State>
          <RetryPage pager={pager} />
        </>
      )}
      {state.status === "ready" && state.data.items.length === 0 && <State state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("E-sign sessions table", "E-imza oturumları tablosu")}>
          <table>
            <thead>
              <tr>
                <th>{l("Method", "Yöntem")}</th>
                <th>{l("Purpose", "Amaç")}</th>
                <th>{l("Status", "Durum")}</th>
                <th>{l("Verified", "Doğrulama")}</th>
                <th>{l("Expires", "Bitiş")}</th>
                <th>{l("Revoked", "İptal")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.items.map((item) => (
                <tr key={item.id}>
                  <td>{item.method}</td>
                  <td>{item.purpose}</td>
                  <td>{item.status}</td>
                  <td>{date(item.verified_at, locale)}</td>
                  <td>{date(item.expires_at, locale)}</td>
                  <td>{date(item.revoked_at, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <CursorControls label={l("E-sign session pages", "E-imza oturumu sayfaları")} pager={pager} />
    </section>
  );
}

function OTPWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const canManage = client.canMutate("otp.manage");
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<LoadState<{ readonly config: OTPConfig; readonly metrics: OTPMetrics }>>({ status: "loading" });
  useEffect(() => { const controller = new AbortController(); setState({ status: "loading" }); Promise.all([client.getOTPConfig(controller.signal), client.getOTPMetrics(controller.signal)])
    .then(([config, metrics]) => setState({ status: "ready", data: { config, metrics } })).catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: codeOf(error, "otp_store_unavailable") }); }); return () => controller.abort(); }, [client, revision]);
  return <>
    {state.status === "loading" && <State state="loading" />}
    {state.status === "error" && (
      <section className="operations-card operations-full">
        <h2>{l("OTP security status", "OTP güvenlik durumu")}</h2>
        <State state="error">
          {l(
            `Flow is fail-closed because no durable challenge/rate/idempotency store and bounded RPC adapter is configured. Error code: ${state.code}`,
            `Kalıcı challenge/rate/idempotency store ve bounded RPC adapter'ı kurulmadığı için akış fail-closed. Hata kodu: ${state.code}`,
          )}
        </State>
        <p className="dependency-note">
          {l(
            "Local environments never simulate sending codes without this DB store; /send and /verify return 503.",
            "Local ortam bu DB store olmadan kod üretip gönderilmiş gibi davranmaz; /send ve /verify 503 döndürür.",
          )}
        </p>
      </section>
    )}
    {state.status === "ready" && (
      <>
        <OTPPolicyEditor config={state.data.config} canManage={canManage} client={client} onSaved={() => setRevision((value) => value + 1)} />
        <section className="operations-card operations-full" aria-labelledby="otp-metrics-title">
          <h2 id="otp-metrics-title">{l("OTP delivery and store health", "OTP teslimat ve store sağlığı")}</h2>
          <dl className="metric-grid">
            <div><dt>{l("Submitted", "Gönderim")}</dt><dd>{state.data.metrics.submitted}</dd></div>
            <div><dt>{l("Delivered", "Teslim")}</dt><dd>{state.data.metrics.delivered}</dd></div>
            <div><dt>{l("Failed", "Başarısız")}</dt><dd>{state.data.metrics.failed}</dd></div>
            <div>
              <dt>{l("Delivery rate", "Teslim oranı")}</dt>
              <dd>
                {locale === "tr"
                  ? `%${(state.data.metrics.delivery_rate_basis_points / 100).toFixed(2)}`
                  : `${(state.data.metrics.delivery_rate_basis_points / 100).toFixed(2)}%`}
              </dd>
            </div>
            <div>
              <dt>{l("Challenge store", "Challenge store")}</dt>
              <dd>{state.data.metrics.challenge_store_ready ? l("Ready", "Hazır") : l("Closed", "Kapalı")}</dd>
            </div>
            <div>
              <dt>{l("Send / verify", "Send / verify")}</dt>
              <dd>{state.data.metrics.send_verify_available ? l("Ready", "Hazır") : l("Fail-closed", "Fail-closed")}</dd>
            </div>
          </dl>
          <p className="dependency-note">
            {l(
              "Codes, salts, digests, recipients, IP addresses, and device rate keys are never exposed on this metrics surface.",
              "Kod, salt, digest, recipient, IP ve device rate anahtarları bu metrik yüzeyinde hiçbir zaman gösterilmez.",
            )}
          </p>
        </section>
      </>
    )}
  </>;
}

function OTPPolicyEditor({ config, canManage, client, onSaved }: { readonly config: OTPConfig; readonly canManage: boolean; readonly client: ContractClient; readonly onSaved: () => void }) {
  const { l } = useLocale();
  const [codeLength, setCodeLength] = useState<6 | 8>(config.code_length); const [ttl, setTTL] = useState(config.ttl_seconds); const [attempts, setAttempts] = useState(config.max_attempts); const [minute, setMinute] = useState(config.per_recipient_minute); const [hour, setHour] = useState(config.per_recipient_hour); const [day, setDay] = useState(config.per_recipient_day); const [busy, setBusy] = useState(false); const [notice, setNotice] = useState("");
  async function save(event: FormEvent) { event.preventDefault(); setBusy(true); setNotice(""); try { await client.updateOTPConfig({ expected_version: config.version, code_length: codeLength, ttl_seconds: ttl, max_attempts: attempts, per_recipient_minute: minute, per_recipient_hour: hour, per_recipient_day: day, server_classification_required: true }); onSaved(); } catch (error: unknown) { setNotice(codeOf(error, "otp_policy_update_unavailable")); } finally { setBusy(false); } }
  return (
    <section className="operations-card operations-full" aria-labelledby="otp-policy-title">
      <h2 id="otp-policy-title">{l("Server OTP policy", "Sunucu OTP politikası")}</h2>
      {!canManage ? (
        <dl className="metric-grid">
          <div><dt>{l("Code length", "Kod uzunluğu")}</dt><dd>{config.code_length}</dd></div>
          <div><dt>{l("TTL", "TTL")}</dt><dd>{config.ttl_seconds} {l("s", "sn")}</dd></div>
          <div><dt>{l("Attempts", "Deneme")}</dt><dd>{config.max_attempts}</dd></div>
          <div><dt>{l("Minute / hour / day", "Dakika / saat / gün")}</dt><dd>{config.per_recipient_minute} / {config.per_recipient_hour} / {config.per_recipient_day}</dd></div>
        </dl>
      ) : (
        <form className="filter-grid" onSubmit={save}>
          <label>{l("Code length", "Kod uzunluğu")}<select value={codeLength} onChange={(event) => setCodeLength(Number(event.target.value) as 6 | 8)}><option value={6}>6</option><option value={8}>8</option></select></label>
          <label>{l("TTL (seconds)", "TTL (saniye)")}<input type="number" min={60} max={900} value={ttl} onChange={(event) => setTTL(event.target.valueAsNumber)} /></label>
          <label>{l("Max attempts", "Maksimum deneme")}<input type="number" min={1} max={10} value={attempts} onChange={(event) => setAttempts(event.target.valueAsNumber)} /></label>
          <label>{l("Recipient / minute", "Recipient / dakika")}<input type="number" min={1} max={10} value={minute} onChange={(event) => setMinute(event.target.valueAsNumber)} /></label>
          <label>{l("Recipient / hour", "Recipient / saat")}<input type="number" min={minute} max={100} value={hour} onChange={(event) => setHour(event.target.valueAsNumber)} /></label>
          <label>{l("Recipient / day", "Recipient / gün")}<input type="number" min={hour} max={500} value={day} onChange={(event) => setDay(event.target.valueAsNumber)} /></label>
          <button className="primary-button" type="submit" disabled={busy}>{busy ? l("Saving…", "Kaydediliyor…") : l("Save policy", "Politikayı kaydet")}</button>
        </form>
      )}
      {notice !== "" && <State state="error">{l(`Update rejected. Error code: ${notice}`, `Güncelleme reddedildi. Hata kodu: ${notice}`)}</State>}
      <p className="dependency-note">
        {l(
          "Server classification is mandatory and cannot be disabled from this screen. Templates, credentials, and code material never enter the settings payload.",
          "Server classification zorunludur ve bu ekrandan kapatılamaz. Template, credential ve kod materyali ayar payload'una girmez.",
        )}
      </p>
    </section>
  );
}

function CompanyWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<LoadState<CompanySettings>>({ status: "loading" });
  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    client.getCompanySettings(controller.signal)
      .then((data) => setState({ status: "ready", data }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setState({ status: "error", code: codeOf(error, "company_settings_unavailable") });
        }
      });
    return () => controller.abort();
  }, [client, revision]);
  if (state.status === "loading") return <State state="loading" />;
  if (state.status === "error") {
    return <State state="error">{l(`Company settings closed. Error code: ${state.code}`, `Firma ayarları kapalı. Hata kodu: ${state.code}`)}</State>;
  }
  return <CompanyEditor
    settings={state.data}
    client={client}
    canManage={client.canMutate("settings.company.manage")}
    onSaved={(settings) => setState({ status: "ready", data: settings })}
    onReload={() => setRevision((value) => value + 1)}
  />;
}

function CompanyEditor({ settings, client, canManage, onSaved, onReload }: {
  readonly settings: CompanySettings;
  readonly client: ContractClient;
  readonly canManage: boolean;
  readonly onSaved: (value: CompanySettings) => void;
  readonly onReload: () => void;
}) {
  const { l } = useLocale();
  const [timezone, setTimezone] = useState(settings.timezone);
  const [quietStart, setQuietStart] = useState(settings.quiet_start);
  const [quietEnd, setQuietEnd] = useState(settings.quiet_end);
  const [locale, setLocale] = useState(settings.locale);
  const [transliteration, setTransliteration] = useState(settings.default_transliteration);
  const [busy, setBusy] = useState(false);
  const [errorCode, setErrorCode] = useState("");
  const [saved, setSaved] = useState(false);
  const pending = useRef(false);
  const dirty = timezone !== settings.timezone || quietStart !== settings.quiet_start ||
    quietEnd !== settings.quiet_end || locale !== settings.locale ||
    transliteration !== settings.default_transliteration;

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!dirty || pending.current) return;
    pending.current = true;
    setBusy(true);
    setErrorCode("");
    setSaved(false);
    try {
      const updated = await client.updateCompanySettings({
        expected_updated_at: settings.updated_at,
        timezone,
        quiet_start: quietStart,
        quiet_end: quietEnd,
        default_transliteration: transliteration,
        locale,
      });
      setTimezone(updated.timezone);
      setQuietStart(updated.quiet_start);
      setQuietEnd(updated.quiet_end);
      setLocale(updated.locale);
      setTransliteration(updated.default_transliteration);
      onSaved(updated);
      setSaved(true);
    } catch (error: unknown) {
      setErrorCode(codeOf(error, "company_settings_update_unavailable"));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return <>
    <section className="operations-card operations-full" aria-labelledby="company-identity-title">
      <h2 id="company-identity-title">{l("Verified company identity", "Doğrulanmış firma kimliği")}</h2>
      <dl className="metric-grid">
        <div><dt>{l("Legal name", "Yasal unvan")}</dt><dd>{settings.legal_name}</dd></div>
        <div><dt>{l("Trade name", "Ticari unvan")}</dt><dd>{settings.trade_name}</dd></div>
        <div><dt>{l("Company code", "Firma kodu")}</dt><dd>{settings.tenant_code}</dd></div>
        <div><dt>{l("Type / status", "Tür / durum")}</dt><dd>{settings.tenant_type} / {settings.status}</dd></div>
        <div><dt>{l("Jurisdiction", "Yetki alanı")}</dt><dd>{settings.jurisdiction_profile}</dd></div>
      </dl>
      <p className="dependency-note">
        {l(
          "Legal identity, status, tax, and document fields cannot be modified via this endpoint.",
          "Yasal kimlik, statü, vergi ve belge alanları bu endpoint üzerinden değiştirilemez.",
        )}
      </p>
    </section>
    <section className="operations-card operations-full" aria-labelledby="company-policy-title">
      <h2 id="company-policy-title">{l("Messaging defaults", "Mesajlaşma varsayılanları")}</h2>
      {!canManage ? <>
        <State state="notice">{l("Read-only: missing settings.company.manage permission.", "Salt okunur: settings.company.manage izni yok.")}</State>
        <dl className="metric-grid">
          <div><dt>{l("Timezone", "Zaman dilimi")}</dt><dd>{settings.timezone}</dd></div>
          <div><dt>{l("Quiet hours", "Sessiz saat")}</dt><dd>{settings.quiet_start}–{settings.quiet_end}</dd></div>
          <div><dt>{l("Language", "Dil")}</dt><dd>{settings.locale}</dd></div>
          <div><dt>{l("Transliteration", "Transliterasyon")}</dt><dd>{settings.default_transliteration ? l("Enabled", "Açık") : l("Disabled", "Kapalı")}</dd></div>
        </dl>
      </> : <>
        <p className="dependency-note" id="company-policy-boundary">
          {l(
            "Saving enforces the settings.company.manage permission and a fresh step-up verification for settings.company.update on the server.",
            "Kaydetme işlemi sunucuda settings.company.manage iznini ve settings.company.update için güncel step-up doğrulamasını yeniden zorunlu tutar.",
          )}
        </p>
        <form className="filter-grid" aria-labelledby="company-policy-title" aria-describedby="company-policy-boundary" onSubmit={save}>
          <label htmlFor="company-timezone">{l("Timezone", "Zaman dilimi")}</label>
          <input id="company-timezone" required maxLength={64} autoComplete="off" value={timezone} onChange={(event) => setTimezone(event.target.value)} />
          <label htmlFor="company-quiet-start">{l("Quiet hours start", "Sessiz başlangıç")}</label>
          <input id="company-quiet-start" required type="time" value={quietStart} onChange={(event) => setQuietStart(event.target.value)} />
          <label htmlFor="company-quiet-end">{l("Quiet hours end", "Sessiz bitiş")}</label>
          <input id="company-quiet-end" required type="time" value={quietEnd} onChange={(event) => setQuietEnd(event.target.value)} />
          <label htmlFor="company-locale">{l("Language", "Dil")}</label>
          <select id="company-locale" value={locale} onChange={(event) => setLocale(event.target.value as "tr-TR" | "en-US")}>
            <option value="tr-TR">{l("Turkish", "Türkçe")}</option><option value="en-US">English</option>
          </select>
          <label htmlFor="company-transliteration">
            <input id="company-transliteration" type="checkbox" checked={transliteration} onChange={(event) => setTransliteration(event.target.checked)} /> {l("Default transliteration", "Varsayılan transliterasyon")}
          </label>
          <button className="primary-button" type="submit" disabled={busy || !dirty}>{busy ? l("Saving…", "Kaydediliyor…") : l("Save safe fields", "Güvenli alanları kaydet")}</button>
        </form>
      </>}
      {saved && <State state="notice">{l("Settings saved by the server.", "Ayarlar sunucu tarafından kaydedildi.")}</State>}
      {errorCode !== "" && <>
        <State state="error">{l(`Update rejected. Error code: ${errorCode}`, `Güncelleme reddedildi. Hata kodu: ${errorCode}`)}</State>
        {errorCode === "concurrent_update" && (
          <button type="button" className="secondary-button" onClick={onReload}>
            {l("Reload server values", "Sunucu değerlerini yeniden yükle")}
          </button>
        )}
      </>}
    </section>
  </>;
}

function TeamWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const pager = useCursorPager(client, teamPage, "team_settings_unavailable");
  const { state } = pager;
  return (
    <section className="operations-card operations-full" aria-labelledby="team-live-title" aria-busy={pager.busy}>
      <h2 id="team-live-title">{l("Active memberships and roles", "Etkin üyelik ve roller")}</h2>
      <p className="dependency-note">
        {l(
          "This release provides a read-only access projection; no UI actions are offered because no safe mutation contract is defined for invitations, role changes, or suspension.",
          "Bu release salt-okunur yetki projeksiyonu sunar; davet, rol değişikliği ve askıya alma için tanımlı güvenli mutasyon bulunmadığından ekranda işlem üretilmez.",
        )}
      </p>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <>
          <State state="error">{l(`Team query closed. Error code: ${state.code}`, `Ekip sorgusu kapalı. Hata kodu: ${state.code}`)}</State>
          <RetryPage pager={pager} />
        </>
      )}
      {state.status === "ready" && state.data.items.length === 0 && <State state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("Team roles table", "Ekip rolleri tablosu")}>
          <table>
            <thead>
              <tr>
                <th>{l("Member ID", "Üye kimliği")}</th>
                <th>{l("Role", "Rol")}</th>
                <th>{l("Status", "Durum")}</th>
                <th>{l("Starts", "Başlangıç")}</th>
                <th>{l("Ends", "Bitiş")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.items.map((item) => (
                <tr key={item.id}>
                  <td><code>{item.member_subject_id}</code></td>
                  <td>{item.role_name}<br /><small>{item.role_code}</small></td>
                  <td>{item.status}</td>
                  <td>{date(item.valid_from, locale)}</td>
                  <td>{date(item.valid_until, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <CursorControls label={l("Team member pages", "Ekip üyesi sayfaları")} pager={pager} />
    </section>
  );
}

function SecurityWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const [state, setState] = useState<LoadState<SecuritySettings>>({ status: "loading" });
  useEffect(() => { const controller = new AbortController(); client.getSecuritySettings(controller.signal).then((data) => setState({ status: "ready", data })).catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: codeOf(error, "security_settings_unavailable") }); }); return () => controller.abort(); }, [client]);
  return (
    <section className="operations-card operations-full" aria-labelledby="security-effective-title">
      <h2 id="security-effective-title">{l("Server-enforced security controls", "Sunucunun zorladığı güvenlik kontrolleri")}</h2>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <State state="error">{l(`Security policy could not be read. Error code: ${state.code}`, `Güvenlik politikası okunamadı. Hata kodu: ${state.code}`)}</State>
      )}
      {state.status === "ready" && (
        <dl className="metric-grid">
          <div><dt>MFA</dt><dd>{state.data.mfa.provider} / {state.data.mfa.required_assurance_level}</dd></div>
          <div>
            <dt>{l("BFF session", "BFF oturumu")}</dt>
            <dd>
              {l(
                `${state.data.bff_session.ttl_seconds / 3600} hours, HttpOnly/Secure/Strict`,
                `${state.data.bff_session.ttl_seconds / 3600} saat, HttpOnly/Secure/Strict`,
              )}
            </dd>
          </div>
          <div><dt>CSRF</dt><dd>Exact origin + double submit</dd></div>
          <div>
            <dt>{l("E-sign", "E-imza")}</dt>
            <dd>
              {l(
                `Max ${state.data.esign.maximum_session_ttl_seconds / 3600} hours; prod fake: no`,
                `Maks. ${state.data.esign.maximum_session_ttl_seconds / 3600} saat; prod fake: hayır`,
              )}
            </dd>
          </div>
          <div><dt>{l("OTP plaintext", "OTP plaintext")}</dt><dd>{l("Forbidden", "Yasak")}</dd></div>
          <div><dt>{l("OTP classification", "OTP sınıflandırma")}</dt><dd>{l("Server-enforced", "Sunucu zorunlu")}</dd></div>
        </dl>
      )}
      <p className="dependency-note">
        {l(
          "These are active fail-closed runtime controls, not tenant-editable preferences.",
          "Bunlar tenant tarafından değiştirilebilen tercih alanları değil, runtime'ın etkin ve fail-closed kontrolleridir.",
        )}
      </p>
    </section>
  );
}

function IntegrationsWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [state, setState] = useState<LoadState<IntegrationSettings>>({ status: "loading" });
  useEffect(() => { const controller = new AbortController(); client.listIntegrationSettings(controller.signal).then((data) => setState({ status: "ready", data })).catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: codeOf(error, "integration_settings_unavailable") }); }); return () => controller.abort(); }, [client]);
  return (
    <section className="operations-card operations-full" aria-labelledby="integration-live-title">
      <h2 id="integration-live-title">{l("Secret-free integration status", "Secret içermeyen entegrasyon durumu")}</h2>
      <p className="dependency-note">
        {l(
          "Credentials, tokens, webhook secrets, secret_ref values, and private endpoints are excluded from this projection. This release does not expose mutations.",
          "Credential, token, webhook secret, secret_ref ve private endpoint bu projeksiyona alınmaz. Bu release mutasyon sunmaz.",
        )}
      </p>
      {state.status === "loading" && <State state="loading" />}
      {state.status === "error" && (
        <State state="error">{l(`Integration query closed. Error code: ${state.code}`, `Entegrasyon sorgusu kapalı. Hata kodu: ${state.code}`)}</State>
      )}
      {state.status === "ready" && state.data.items.length === 0 && <State state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("Integration statuses table", "Entegrasyon durumları tablosu")}>
          <table>
            <thead>
              <tr>
                <th>{l("Kind", "Tür")}</th>
                <th>{l("Name", "Ad")}</th>
                <th>{l("Scope", "Scope")}</th>
                <th>{l("Status", "Durum")}</th>
                <th>{l("Last verified", "Son doğrulama")}</th>
                <th>{l("Updated", "Güncelleme")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.items.map((item) => (
                <tr key={`${item.kind}:${item.name}`}>
                  <td>{item.kind}</td>
                  <td>{item.name}</td>
                  <td>{item.scope}</td>
                  <td>{item.status}</td>
                  <td>{date(item.last_verified_at, locale)}</td>
                  <td>{date(item.updated_at, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
